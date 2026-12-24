// Package cloudflaredouble is an in-process fake of the part of the Cloudflare
// API the DNS provider uses: list zones, list/read/create/delete DNS records, with
// bearer authentication and faults. What passes against it proves the
// provider against these assumptions only. Every behaviour below that the real
// API may not share is marked UNVERIFIED with the number of the checklist in the
// package of the provider.
package cloudflaredouble

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// Token is the API token the double accepts.
const Token = "cf-test-token-0123456789"

// Faults are applied to the requests that follow.
type Faults struct {
	// Status answers every request with this status (401, 429, 503...), applying
	// nothing.
	Status     int
	RetryAfter string
	// LoseCreateAnswer applies the next create and then drops the connection
	// without an answer. It is used up by one create.
	LoseCreateAnswer bool
	// LoseDeleteAnswer drops the response to the next applied deletion.
	LoseDeleteAnswer bool
	// VanishBeforeDelete simulates another writer removing the record first.
	VanishBeforeDelete bool
	// EditAfterList changes a listed record before the client can use the ID.
	EditAfterList string
	// DeleteStatus answers deletes with this status, applying nothing.
	DeleteStatus int
	// NotJSON answers every GET with 200 and a body that is not JSON.
	NotJSON bool
	// BadTokenStatus is the status of the answer to a request with a wrong token;
	// 0 means 401. UNVERIFIED (7): the real API may use 400 with code 6003.
	BadTokenStatus int
	// HideFromListOnce makes the next listing of records come back empty though
	// they exist, so that a create is refused as a duplicate.
	HideFromListOnce bool
	// CreateStatus answers creates with this status and error code, applying
	// nothing.
	CreateStatus, CreateCode int
	// Slow holds back every answer, in real time.
	Slow time.Duration
}

type record struct{ ID, Zone, Name, Content string }

// Double is a running fake.
type Double struct {
	URL   string
	Token string

	mu       sync.Mutex
	zones    map[string]string // name -> id
	records  []record
	calls    []string
	faults   Faults
	nextID   int
	onChange func(name, value string, present bool)
	// zonePage and recordPage are the largest page of each listing. UNVERIFIED (2).
	zonePage, recordPage int
}

// Start launches the fake on loopback and stops it when the test ends.
func Start(t testing.TB) *Double {
	t.Helper()
	d := &Double{Token: Token, zones: map[string]string{}, zonePage: 50, recordPage: 100}
	srv := httptest.NewServer(http.HandlerFunc(d.serve))
	t.Cleanup(srv.Close)
	d.URL = srv.URL
	return d
}

// AddZone makes the token see a zone and returns its id.
func (d *Double) AddZone(name string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nextID++
	id := "zone" + strconv.Itoa(d.nextID)
	d.zones[strings.ToLower(name)] = id
	return id
}

// SetPageLimits sets the largest page the double serves for zones and for
// records (a larger per_page is served as this), so that a test can make
// listings span several pages.
func (d *Double) SetPageLimits(zones, records int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.zonePage, d.recordPage = zones, records
}

// AddRecord puts a TXT record in the zone as if somebody else had.
func (d *Double) AddRecord(zone, name, content string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nextID++
	d.records = append(d.records, record{ID: "rec" + strconv.Itoa(d.nextID), Zone: d.zones[strings.ToLower(zone)], Name: strings.TrimSuffix(strings.ToLower(name), "."), Content: content})
}

// OnChange registers a function told whenever a TXT record appears or goes, so
// a test can mirror the zone into a DNS server.
func (d *Double) OnChange(f func(name, value string, present bool)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onChange = f
}

// SetFaults replaces the faults.
func (d *Double) SetFaults(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

// Calls counts requests whose "METHOD path" starts with prefix.
func (d *Double) Calls(prefix string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// TXT returns the contents of the records at name.
func (d *Double) TXT(name string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for _, r := range d.records {
		if strings.EqualFold(r.Name, strings.TrimSuffix(name, ".")) {
			out = append(out, r.Content)
		}
	}
	return out
}

// Records is the number of records the zones hold.
func (d *Double) Records() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.records)
}

func reply(w http.ResponseWriter, status int, result any, errs ...string) {
	replyCode(w, status, result, 1004, nil, errs...) // a generic error, none of the codes the provider reads
}

func replyCode(w http.ResponseWriter, status int, result any, code int, info map[string]int, errs ...string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]any{"success": status < 300, "errors": []any{}, "messages": []any{}, "result": result}
	if len(errs) > 0 {
		body["errors"] = []any{map[string]any{"code": code, "message": errs[0]}}
	}
	if info != nil {
		body["result_info"] = info
	}
	_ = json.NewEncoder(w).Encode(body)
}

// page cuts one page out of n items as the query asks, with the result_info of
// the real API (UNVERIFIED, 2). A per_page above limit is served as limit, and
// result_info says so.
func page(w http.ResponseWriter, r *http.Request, n, limit int) (from, to int, info map[string]int, ok bool) {
	per, pg := 20, 1
	if v := r.URL.Query().Get("per_page"); v != "" {
		per, _ = strconv.Atoi(v)
	}
	if v := r.URL.Query().Get("page"); v != "" {
		pg, _ = strconv.Atoi(v)
	}
	if per < 1 || pg < 1 {
		reply(w, http.StatusBadRequest, nil, "invalid per_page or page")
		return 0, 0, nil, false
	}
	per = min(per, limit)
	from = min((pg-1)*per, n)
	to = min(from+per, n)
	pages := (n + per - 1) / per
	return from, to, map[string]int{"page": pg, "per_page": per, "count": to - from, "total_count": n, "total_pages": pages}, true
}

func (d *Double) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	slow := d.faults.Slow
	d.mu.Unlock()
	_ = clock.Real().Sleep(r.Context(), slow)
	d.mu.Lock()
	d.calls = append(d.calls, r.Method+" "+r.URL.Path)
	f := d.faults
	d.mu.Unlock()
	if f.Status != 0 {
		if f.RetryAfter != "" {
			w.Header().Set("Retry-After", f.RetryAfter)
		}
		reply(w, f.Status, nil, "fault")
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+d.Token {
		if f.BadTokenStatus == http.StatusBadRequest {
			replyCode(w, http.StatusBadRequest, nil, 6003, nil, "Invalid request headers")
		} else if f.BadTokenStatus != 0 {
			replyCode(w, f.BadTokenStatus, nil, 10000, nil, "Authentication error")
		} else {
			replyCode(w, http.StatusUnauthorized, nil, 10000, nil, "Authentication error")
		}
		return
	}
	if f.NotJSON && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>maintenance</html>"))
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/")
	switch {
	case r.Method == http.MethodGet && path == "zones":
		out := []map[string]string{}
		for name, id := range d.zones {
			if q := r.URL.Query().Get("name"); q == "" || strings.EqualFold(q, name) {
				out = append(out, map[string]string{"id": id, "name": name})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i]["name"] < out[j]["name"] })
		from, to, info, ok := page(w, r, len(out), d.zonePage)
		if ok {
			replyCode(w, http.StatusOK, out[from:to], 0, info)
		}
	case r.Method == http.MethodGet && strings.HasPrefix(path, "zones/") && strings.Count(path, "/") == 1:
		// UNVERIFIED (12): a zone can be read by its id.
		for name, id := range d.zones {
			if id == strings.TrimPrefix(path, "zones/") {
				reply(w, http.StatusOK, map[string]string{"id": id, "name": name})
				return
			}
		}
		reply(w, http.StatusNotFound, nil, "unknown zone")
	case strings.HasPrefix(path, "zones/") && strings.HasSuffix(path, "/dns_records") || strings.Contains(path, "/dns_records/"):
		d.records_(w, r, strings.Split(path, "/"))
	default:
		reply(w, http.StatusNotFound, nil, "no such route")
	}
}

// records_ serves zones/{zone}/dns_records[/{id}].
func (d *Double) records_(w http.ResponseWriter, r *http.Request, parts []string) {
	zoneID := parts[1]
	known := false
	zoneName := ""
	for name, id := range d.zones {
		if id == zoneID {
			known, zoneName = true, name
		}
	}
	if !known {
		reply(w, http.StatusNotFound, nil, "unknown zone")
		return
	}
	switch {
	case r.Method == http.MethodGet && len(parts) == 3:
		out := []map[string]any{}
		hide := d.faults.HideFromListOnce
		d.faults.HideFromListOnce = false
		for _, rec := range d.records {
			if rec.Zone != zoneID || hide {
				continue
			}
			if q := r.URL.Query().Get("name"); q != "" && !strings.EqualFold(q, rec.Name) {
				continue
			}
			// Content is returned in quotes, as the provider expects of TXT.
			out = append(out, map[string]any{"id": rec.ID, "type": "TXT", "name": rec.Name, "content": `"` + rec.Content + `"`})
		}
		from, to, info, ok := page(w, r, len(out), d.recordPage)
		if ok {
			replyCode(w, http.StatusOK, out[from:to], 0, info)
			if d.faults.EditAfterList != "" && from < to {
				for i, rec := range d.records {
					if rec.ID == out[from]["id"] {
						d.records[i].Content = d.faults.EditAfterList
						d.faults.EditAfterList = ""
						break
					}
				}
			}
		}
	case r.Method == http.MethodGet && len(parts) == 4:
		for _, rec := range d.records {
			if rec.ID == parts[3] && rec.Zone == zoneID {
				reply(w, http.StatusOK, map[string]string{"id": rec.ID, "type": "TXT", "name": rec.Name, "content": rec.Content})
				return
			}
		}
		reply(w, http.StatusNotFound, nil, "no such record")
	case r.Method == http.MethodPost && len(parts) == 3:
		var in struct{ Type, Name, Content string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Type != "TXT" || in.Name == "" || in.Content == "" {
			reply(w, http.StatusBadRequest, nil, "bad record")
			return
		}
		if !strings.HasSuffix(strings.ToLower(in.Name), zoneName) {
			reply(w, http.StatusBadRequest, nil, "the name is outside the zone")
			return
		}
		if d.faults.CreateStatus != 0 {
			if d.faults.RetryAfter != "" {
				w.Header().Set("Retry-After", d.faults.RetryAfter)
			}
			replyCode(w, d.faults.CreateStatus, nil, d.faults.CreateCode, nil, "fault")
			return
		}
		for _, rec := range d.records {
			// UNVERIFIED (5): an identical record is refused with code 81058.
			if rec.Zone == zoneID && strings.EqualFold(rec.Name, in.Name) && rec.Content == strings.Trim(in.Content, `"`) {
				replyCode(w, http.StatusBadRequest, nil, 81058, nil, "An identical record already exists.")
				return
			}
		}
		d.nextID++
		id := "rec" + strconv.Itoa(d.nextID)
		d.records = append(d.records, record{ID: id, Zone: zoneID, Name: strings.ToLower(in.Name), Content: strings.Trim(in.Content, `"`)})
		if d.onChange != nil {
			d.onChange(strings.ToLower(in.Name), strings.Trim(in.Content, `"`), true)
		}
		if d.faults.LoseCreateAnswer {
			d.faults.LoseCreateAnswer = false
			panic(http.ErrAbortHandler)
		}
		reply(w, http.StatusOK, map[string]string{"id": id, "type": "TXT", "name": in.Name, "content": in.Content})
	case r.Method == http.MethodDelete && len(parts) == 4:
		if d.faults.DeleteStatus != 0 {
			reply(w, d.faults.DeleteStatus, nil, "fault")
			return
		}
		for i, rec := range d.records {
			if rec.ID == parts[3] && rec.Zone == zoneID {
				d.records = append(d.records[:i], d.records[i+1:]...)
				if d.onChange != nil {
					d.onChange(rec.Name, rec.Content, false)
				}
				if d.faults.VanishBeforeDelete {
					d.faults.VanishBeforeDelete = false
					reply(w, http.StatusNotFound, nil, "no such record")
					return
				}
				if d.faults.LoseDeleteAnswer {
					d.faults.LoseDeleteAnswer = false
					panic(http.ErrAbortHandler)
				}
				reply(w, http.StatusOK, map[string]string{"id": rec.ID})
				return
			}
		}
		reply(w, http.StatusNotFound, nil, "no such record")
	default:
		reply(w, http.StatusMethodNotAllowed, nil, "no such route")
	}
}
