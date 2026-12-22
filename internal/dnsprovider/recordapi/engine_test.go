package recordapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

// Every special character is escaped exactly once on the wire. The request line
// is what the server receives, before any library decodes it.
func TestRequestLine(t *testing.T) {
	var line string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { line = r.RequestURI }))
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL + "/api")
	must(t, err)
	c := dial("Sample", *base, nil, simEnv("example.test"))
	for segment, want := range map[string]string{
		"a/b": "a%2Fb", "a+b": "a+b", "a=b": "a=b", "a%b": "a%25b", "a%2Fb": "a%252Fb", "a b": "a%20b", "a?b#c": "a%3Fb%23c",
		"/+=%": "%2F+=%25",
	} {
		_, err := c.do(t.Context(), call{path: []string{"zones", segment, "records"}})
		must(t, err)
		if line != "/api/zones/"+want+"/records" {
			t.Errorf("%q was sent as %s", segment, line)
		}
		_, err = c.do(t.Context(), call{path: []string{"zones", segment}, slash: true, query: values("name", segment)})
		must(t, err)
		if line != "/api/zones/"+want+"/?name="+url.QueryEscape(segment) {
			t.Errorf("%q with a query was sent as %s", segment, line)
		}
	}
	for _, segment := range []string{"", ".", ".."} {
		line = ""
		_, err := c.do(t.Context(), call{path: []string{"zones", segment}})
		checkError(t, err, remote.Terminal, cause.DNSUpdateRefused)
		if line != "" {
			t.Errorf("sent %q", segment)
		}
	}
}

// The data of an Infoblox reference is base64. Its slash separates path
// elements, as in the vendor's clients, and nothing is escaped twice.
func TestInfobloxReference(t *testing.T) {
	w := newWorld(t)
	p := simInfoblox().start(t, w, simEnv("example.test"))()
	must(t, p.Present(t.Context(), simFQDN, first))
	var deleted string
	w.trouble = func(e *exchange) {
		if strings.HasPrefix(e.text, "DELETE ") {
			deleted = strings.Fields(e.text)[1]
		}
	}
	id := w.zone("example.test").txt("_acme-challenge.shop")[0].id
	must(t, p.CleanUp(t.Context(), simFQDN, first))
	if deleted != "/wapi/v2.12/record:txt/"+simRef(id) || !strings.ContainsAny(deleted, "+=") {
		t.Error("deleted", deleted)
	}
	for ref, ok := range map[string]bool{
		"record:txt/ZG5zLmJpbmRfdHh0:name/view": true, "record:txt/a/b+c==:name/view": true, "record:txt/abc": true,
		"record:txt/:name/view": false, "record:txt//abc:name": false, "record:txt/a//b:name": false, "record:txt/a/:name": false, "record:txt/a%2Fb:name": false, "record:txt/a?b:name": false, "record:a/abc:name": false,
	} {
		if infobloxRef.MatchString(ref) != ok {
			t.Error(ref)
		}
	}
}

// After a change was sent, no failure to read it back may look like a request
// that did nothing. The caller removes only records it knows may exist.
func TestFailureAfterTheChange(t *testing.T) {
	for _, status := range []int{401, 403, 404, 429, 500} {
		for _, s := range []simulation{simHetzner(), simOVH()} {
			w := newWorld(t)
			wrote := false
			w.trouble = func(e *exchange) {
				if wrote {
					e.reply(status, "upstream-detail", nil)
				}
				wrote = wrote || e.write
			}
			err := s.start(t, w, simEnv("example.test"))().Present(t.Context(), simFQDN, first)
			if s.service.id == "hetzner-dns" && status == 404 {
				continue // the documented answer for a set that does not exist
			}
			e := checkError(t, err, remote.Unknown, cause.DNSWriteUnknown)
			if e.Host == "" || (status == 429) != (e.RetryAfter > 0) {
				t.Errorf("%s %d: host %q, pause %v", s.service.id, status, e.Host, e.RetryAfter)
			}
		}
	}
	// The publication at OVH fails after the record was stored.
	for _, status := range []int{401, 429, 400} {
		w := newWorld(t)
		w.trouble = func(e *exchange) {
			if strings.HasSuffix(strings.Fields(e.text)[1], "/refresh") {
				e.undo()
				e.reply(status, "upstream-detail", nil)
			}
		}
		p := simOVH().start(t, w, simEnv("example.test"))
		checkError(t, p().Present(t.Context(), simFQDN, first), remote.Unknown, cause.DNSWriteUnknown)
		// The record is there now, and it still needs the publication.
		checkError(t, p().Present(t.Context(), simFQDN, first), remote.Unknown, cause.DNSWriteUnknown)
		w.trouble = nil
		must(t, p().CleanUp(t.Context(), simFQDN, first))
	}
	// The service refuses the change, and the check whether the record exists
	// anyway fails too.
	w := newWorld(t)
	refused := false
	w.trouble = func(e *exchange) {
		if refused {
			e.reply(503, "upstream-detail", nil)
		} else if e.write {
			refused = true
			e.reply(400, "upstream-detail", nil)
		}
	}
	checkError(t, simHetzner().start(t, w, simEnv("example.test"))().Present(t.Context(), simFQDN, first), remote.Unknown, cause.DNSWriteUnknown)
}

func TestCancelledWait(t *testing.T) {
	p := simHetzner().start(t, newWorld(t), simEnv("example.test"))()
	o := owner{fqdn: simFQDN}
	unlock, err := p.lock(t.Context(), o)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = p.lock(ctx, o)
	checkError(t, err, remote.Retryable, cause.DNSProviderUnavailable)
	unlock()
	unlock, err = p.lock(t.Context(), o)
	must(t, err)
	unlock()
}

// mutate changes the JSON of an answer that lists rows and states how many
// there are. It reports whether the answer was one.
func mutate(e *exchange, empty bool) bool {
	d := json.NewDecoder(bytes.NewReader(e.answer.Body.Bytes()))
	d.UseNumber()
	var root any
	if d.Decode(&root) != nil {
		return false
	}
	rows, marks := false, e.answer.Header().Get("Total-Count") != ""
	var walk func(v any) any
	walk = func(v any) any {
		switch v := v.(type) {
		case []any:
			rows = rows || len(v) != 0
			if empty {
				return []any{}
			}
		case map[string]any:
			for k, inner := range v {
				switch k {
				case "total_count", "totalPages", "totalItems", "pages", "total", "results", "TotalCount", "count", "totalCount", "nextPage", "lastPage", "TotalItems", "HasMoreItems":
					marks = true
					if !empty {
						delete(v, k)
					}
				default:
					v[k] = walk(inner)
				}
			}
		}
		return v
	}
	root = walk(root)
	if !rows || !marks {
		return false
	}
	data, _ := json.Marshal(root)
	header := map[string]string{"Set-Cookie": e.answer.Header().Get("Set-Cookie")}
	if empty {
		header["Total-Count"] = e.answer.Header().Get("Total-Count")
	}
	e.reply(e.answer.Code, string(data), header)
	return true
}

// A listing that ends early, or that does not say whether it is complete, must
// not pass for a complete one. The value is already there, as the last of many.
// Missing it would create it twice or report a removal that did not happen.
func TestIncompleteListing(t *testing.T) {
	paged := map[string]bool{"scaleway": true, "godaddy": true, "infomaniak": true, "linode": true, "bunny": true, "alibaba-cloud-dns": true, "inwx": true, "gandi": true, "name-com": true}
	for _, s := range simulations(t) {
		if !paged[s.service.id] {
			continue
		}
		delete(paged, s.service.id)
		for _, empty := range []bool{true, false} {
			t.Run(s.service.id+map[bool]string{true: "/empty page", false: "/no total"}[empty], func(t *testing.T) {
				t.Parallel()
				failed := map[string]int{}
				for at := 1; ; at++ {
					w := newWorld(t)
					z := w.zone("example.test")
					for i := range 230 {
						w.insert(z, simRecord{name: "_acme-challenge.shop", typ: "TXT", value: "value-of-another-client-" + strings.Repeat("x", i+1)})
					}
					w.insert(z, simRecord{name: "_acme-challenge.shop", typ: "TXT", value: first})
					for i := range 230 {
						w.zones = append([]*simZone{{name: "z" + strings.Repeat("b", i%60) + string(rune('a'+i%26)) + ".test"}}, w.zones...)
					}
					z.stale, w.changes = false, 0
					full := w.texts()
					p := s.start(t, w, simEnv("example.test"))
					run := func(name string, call func(context.Context, string, string) error) (bool, error) {
						n, hit := 0, false
						w.trouble = func(e *exchange) {
							probe := *e
							if !e.write && !hit && mutate(&probe, empty) {
								if n++; n == at {
									hit, e.answer = true, probe.answer
								}
							}
						}
						err := call(t.Context(), simFQDN, first)
						if err != nil {
							failed[name]++
							checkError(t, err, remote.Retryable, cause.DNSResponseInvalid)
						}
						return hit, err
					}
					hit, _ := run("present", p().Present)
					expectWorld(t, w, full)
					also, err := run("clean up", p().CleanUp)
					if got := len(w.texts()); err == nil && got != len(full)-1 {
						t.Fatalf("answer %d: reported a removal that did not happen", at)
					}
					if !hit && !also {
						break
					}
				}
				if failed["present"] == 0 || failed["clean up"] == 0 {
					t.Error("no listing was refused", failed)
				}
			})
		}
	}
	if len(paged) != 0 {
		t.Error("not covered:", paged)
	}
	// Cloud DNS returns the one set asked for. A page token says it may still come.
	w := newWorld(t)
	w.trouble = func(e *exchange) {
		if strings.Contains(e.text, "/rrsets?") {
			e.reply(200, `{"rrsets":[],"nextPageToken":"more"}`, nil)
		}
	}
	p := simGoogle(t).start(t, w, simEnv("example.test"))
	checkError(t, p().Present(t.Context(), simFQDN, first), remote.Retryable, cause.DNSResponseInvalid)
	checkError(t, p().CleanUp(t.Context(), simFQDN, first), remote.Retryable, cause.DNSResponseInvalid)
}
