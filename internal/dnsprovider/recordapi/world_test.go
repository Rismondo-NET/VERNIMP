package recordapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// world is the account behind a simulated API: zones with records. Every
// provider is tested against the same world through the wire format of its own
// service, so the rules for foreign records are checked once for all of them.
type world struct {
	t        *testing.T
	mu       sync.Mutex
	zones    []*simZone
	lastID   int
	changes  int
	requests int
	trouble  func(*exchange) // may replace the answer of a request
	race     func()          // another writer acts right before the next change
	minTTL   int
	now      func() time.Time // the clock of the service, which ends sessions and tokens
	tokens   map[string]time.Time
}

// issue hands out a token that ends after life. Every token is a new one.
func (w *world) issue(life time.Duration) string {
	token := fmt.Sprintf("issued.token-%d", len(w.tokens))
	w.tokens[token] = w.now().Add(life)
	return token
}

// requireIssued rejects a token that the service did not issue or that ended.
func (w *world) requireIssued(next http.Handler) http.Handler {
	return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if end, ok := w.tokens[token]; !ok || !w.now().Before(end) {
			answer(out, http.StatusUnauthorized, map[string]string{"message": "unauthorized"})
			return
		}
		next.ServeHTTP(out, r)
	})
}

type simZone struct {
	name    string
	records []simRecord
	stale   bool // changed since the last publication, where the service has one
}

type simRecord struct {
	id               int
	name, typ, value string // name relative to the zone, "@" for the zone itself
	ttl              int
}

func (z *simZone) id() string { return "z" + strings.ReplaceAll(z.name, ".", "-") }

// number is the zone ID of services with numeric IDs.
func (w *world) number(z *simZone) int { return slices.Index(w.zones, z) + 4711 }

func newWorld(t *testing.T) *world {
	w := &world{t: t, lastID: 9000, tokens: map[string]time.Time{},
		now: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).Now}
	for _, name := range []string{"unrelated.test", "example.test", "validation.example.test"} {
		z := &simZone{name: name}
		w.zones = append(w.zones, z)
		for _, r := range []simRecord{
			{name: "@", typ: "TXT", value: "v=spf1 include:mail.example.test ~all"},
			{name: "shop", typ: "A", value: "192.0.2.10"},
			{name: "shop", typ: "TXT", value: "shop text"},
			{name: "_acme-challenge", typ: "TXT", value: "value-of-the-zone-itself"},
			{name: "_acme-challenge.shop2", typ: "TXT", value: "value-of-a-neighbour"},
			{name: "x_acme-challenge.shop", typ: "TXT", value: "value-of-a-lookalike"},
			{name: "x_acme-challenge.shop", typ: "TXT", value: first},
			// Somebody entered the full name where the service wants a relative
			// one. It is another name, whatever its value.
			{name: "_acme-challenge.shop." + name, typ: "TXT", value: first},
		} {
			w.insert(z, r)
		}
		z.stale = false
	}
	w.changes = 0
	return w
}

func (w *world) insert(z *simZone, r simRecord) int {
	w.lastID++
	r.id = w.lastID
	if r.ttl == 0 {
		r.ttl = 3600
	}
	z.records = append(z.records, r)
	w.changes++
	z.stale = true
	return r.id
}

func (w *world) zone(name string) *simZone {
	for _, z := range w.zones {
		if z.name == strings.TrimSuffix(name, ".") {
			return z
		}
	}
	return nil
}

func (w *world) zoneByID(id string) *simZone {
	for _, z := range w.zones {
		if z.id() == id || strconv.Itoa(w.number(z)) == id {
			return z
		}
	}
	return nil
}

// txt returns the TXT records at a relative name.
func (z *simZone) txt(name string) []simRecord {
	return slices.DeleteFunc(slices.Clone(z.records), func(r simRecord) bool { return r.typ != "TXT" || r.name != name })
}

func (z *simZone) record(id string) (simRecord, bool) {
	for _, r := range z.records {
		if strconv.Itoa(r.id) == id {
			return r, true
		}
	}
	return simRecord{}, false
}

func (w *world) delete(z *simZone, keep func(simRecord) bool) int {
	n := len(z.records)
	z.records = slices.DeleteFunc(z.records, func(r simRecord) bool { return !keep(r) })
	if n != len(z.records) {
		w.changes++
		z.stale = true
	}
	return n - len(z.records)
}

func (w *world) deleteID(z *simZone, id string) bool {
	return w.delete(z, func(r simRecord) bool { return strconv.Itoa(r.id) != id }) == 1
}

// replace sets the whole TXT value list of a name.
func (w *world) replace(z *simZone, name string, values []string, ttl int) {
	w.delete(z, func(r simRecord) bool { return r.typ != "TXT" || r.name != name })
	for _, v := range values {
		w.insert(z, simRecord{name: name, typ: "TXT", value: v, ttl: ttl})
	}
}

// texts lists everything in the world as comparable text.
func (w *world) texts() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, z := range w.zones {
		for _, r := range z.records {
			out = append(out, z.name+"|"+r.name+"|"+r.typ+"|"+r.value)
		}
	}
	slices.Sort(out)
	return out
}

func (w *world) stale() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.zones, func(z *simZone) bool { return z.stale })
}

func (w *world) count() (changes, requests int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.changes, w.requests
}

// exchange is one request with the answer the service would give.
type exchange struct {
	number int // from 1
	write  bool
	text   string // method, address and body of the request
	undo   func()
	answer *httptest.ResponseRecorder
	drop   bool // close the connection without an answer
}

func (e *exchange) reply(status int, body string, header map[string]string) {
	e.answer = httptest.NewRecorder()
	for k, v := range header {
		e.answer.Header().Set(k, v)
	}
	e.answer.WriteHeader(status)
	_, _ = e.answer.WriteString(body)
}

// serve answers one request at a time and lets a test change the outcome
// after the service has decided on it.
func (w *world) serve(api http.Handler) http.Handler {
	return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.requests++
		data := body(r)
		before := make([]simZone, len(w.zones))
		for i, z := range w.zones {
			before[i] = *z
			before[i].records = slices.Clone(z.records)
		}
		changes := w.changes
		e := &exchange{number: w.requests, text: r.Method + " " + r.URL.String() + " " + string(data)}
		e.undo = func() {
			for i := range before {
				*w.zones[i] = before[i]
			}
			w.changes = changes
		}
		run := func() {
			e.answer = httptest.NewRecorder()
			r.Body = io.NopCloser(bytes.NewReader(data))
			api.ServeHTTP(e.answer, r)
			e.write = w.changes != changes
		}
		run()
		if e.write && w.race != nil {
			e.undo()
			w.race()
			w.race = nil
			run()
		}
		if w.trouble != nil {
			w.trouble(e)
		}
		if e.drop {
			panic(http.ErrAbortHandler)
		}
		maps.Copy(out.Header(), e.answer.Header())
		out.WriteHeader(e.answer.Code)
		_, _ = out.Write(e.answer.Body.Bytes())
	})
}

func answer(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if body != nil {
		_ = json.NewEncoder(w).Encode(body)
	}
}

// read decodes a request strictly: a member the service does not document is a
// mistake in the client.
func read(r *http.Request, into any) bool {
	if r.Header.Get("Content-Type") != "application/json" {
		return false
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	return d.Decode(into) == nil
}

func quoted(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	return s[1 : len(s)-1], true
}

// bearerOnly rejects a request without the expected header.
func requireHeader(name, value string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(name) != value {
			answer(w, http.StatusUnauthorized, map[string]string{"message": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// section returns one page of a listing.
func section[T any](all []T, page, size int) []T {
	from := min((page-1)*size, len(all))
	return all[from:min(from+size, len(all))]
}

func atoi(s string, fallback int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return fallback
}

func body(r *http.Request) []byte {
	var b bytes.Buffer
	_, _ = b.ReadFrom(r.Body)
	return b.Bytes()
}

func (r simRecord) String() string { return fmt.Sprintf("%s %s %s", r.name, r.typ, r.value) }

func readCloser(b []byte) io.ReadCloser { return io.NopCloser(bytes.NewReader(b)) }
