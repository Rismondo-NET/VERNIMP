// Package acmednsdouble is an in-process fake of an acme-dns server: its HTTP
// API (POST /update, authenticated by X-Api-User and X-Api-Key) and the DNS
// side that serves the values (TXT questions over TCP on loopback). It
// reproduces the behaviour the provider depends on: an account holds at most two
// values and an update replaces the one updated least recently, even when the
// new value is one the account already serves.
//
// It is a double: it behaves as the provider's authors read acme-dns's README
// and source, not as a server was observed to. No request has been made to a
// real acme-dns. The assumptions are numbered in the provider's package comment.
package acmednsdouble

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// Account is what acme-dns's register call answers.
type Account struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	Subdomain  string `json:"subdomain"`
	FullDomain string `json:"fulldomain"`
}

// Faults are applied to the updates that follow.
type Faults struct {
	// Status answers every update with this status and applies nothing.
	Status int
	// LoseAnswer applies the next update and then drops the connection without an
	// answer. Used up by one update.
	LoseAnswer bool
	// DropBeforeApplying drops the connection on the next update without applying
	// it. Used up by one update.
	DropBeforeApplying bool
}

type slot struct {
	value string
	seq   int
}

// Double is a running fake.
type Double struct {
	URL     string // base URL of the API, plain http on loopback
	DNSAddr string // host:port of the DNS side, TCP
	Zone    string // the zone acme-dns serves, without the final dot

	mu       sync.Mutex
	accounts map[string]*accountState // by subdomain
	faults   Faults
	seq      int
	updates  int
	posted   []string // every txt sent to /update, in order, accepted or not
	onChange func(fulldomain string, values []string)
}

type accountState struct {
	Account
	slots []slot // at most two
}

// Start launches the fake and stops it when the test ends.
func Start(t testing.TB, zone string) *Double {
	t.Helper()
	d := &Double{Zone: strings.TrimSuffix(strings.ToLower(zone), "."), accounts: map[string]*accountState{}}
	api := httptest.NewServer(http.HandlerFunc(d.serveAPI))
	t.Cleanup(api.Close)
	d.URL = api.URL
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.DNSAddr = ln.Addr().String()
	started := make(chan struct{})
	srv := &dns.Server{Listener: ln, Net: "tcp", Handler: dns.HandlerFunc(d.serveDNS), NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return d
}

func random(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Register makes an account as acme-dns's register call does.
func (d *Double) Register() Account {
	d.mu.Lock()
	defer d.mu.Unlock()
	sub := random(8) + "-" + random(4)
	a := Account{Username: random(8), Password: random(20), Subdomain: sub, FullDomain: sub + "." + d.Zone}
	d.accounts[sub] = &accountState{Account: a}
	return a
}

// SetFaults replaces the faults.
func (d *Double) SetFaults(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

// OnChange registers a function told, with the values the account serves, after
// every update that was applied; it lets a test mirror the zone into another DNS
// server. It runs under the double's lock and must not call back into it.
func (d *Double) OnChange(f func(fulldomain string, values []string)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onChange = f
}

// Updates counts the updates that were applied.
func (d *Double) Updates() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.updates
}

// Posted lists every value sent to /update, in order, applied or not.
func (d *Double) Posted() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.posted)
}

// Values returns the values an account serves, by its full domain.
func (d *Double) Values(fulldomain string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.valuesLocked(fulldomain)
}

func (d *Double) valuesLocked(fulldomain string) []string {
	name := strings.TrimSuffix(strings.ToLower(fulldomain), ".")
	for _, a := range d.accounts {
		if a.FullDomain == name {
			var out []string
			for _, s := range a.slots {
				out = append(out, s.value)
			}
			return out
		}
	}
	return nil
}

func (d *Double) serveAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/update" {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	var in struct {
		Subdomain string `json:"subdomain"`
		Txt       string `json:"txt"`
	}
	_ = json.Unmarshal(body, &in)
	d.mu.Lock()
	d.posted = append(d.posted, in.Txt)
	f := d.faults
	if f.Status != 0 {
		d.mu.Unlock()
		http.Error(w, `{"error":"fault"}`, f.Status)
		return
	}
	a, ok := d.accounts[in.Subdomain]
	if !ok || a.Username != r.Header.Get("X-Api-User") || a.Password != r.Header.Get("X-Api-Key") {
		d.mu.Unlock()
		http.Error(w, `{"error":"forbidden"}`, http.StatusUnauthorized)
		return
	}
	if len(in.Txt) != 43 {
		d.mu.Unlock()
		http.Error(w, `{"error":"bad_txt"}`, http.StatusBadRequest)
		return
	}
	if f.DropBeforeApplying {
		d.faults.DropBeforeApplying = false
		d.mu.Unlock()
		drop(w)
		return
	}
	d.seq++
	if len(a.slots) < 2 {
		a.slots = append(a.slots, slot{in.Txt, d.seq})
	} else {
		// The one updated least recently is replaced, whatever the new value is.
		oldest := 0
		if a.slots[1].seq < a.slots[0].seq {
			oldest = 1
		}
		a.slots[oldest] = slot{in.Txt, d.seq}
	}
	d.updates++
	if d.onChange != nil {
		d.onChange(a.FullDomain+".", d.valuesLocked(a.FullDomain))
	}
	if f.LoseAnswer {
		d.faults.LoseAnswer = false
		d.mu.Unlock()
		drop(w)
		return
	}
	d.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"txt": in.Txt})
}

// drop closes the connection without an answer.
func drop(w http.ResponseWriter) {
	if h, ok := w.(http.Hijacker); ok {
		if conn, _, err := h.Hijack(); err == nil {
			_ = conn.Close()
		}
	}
}

func (d *Double) serveDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeTXT {
		d.mu.Lock()
		for _, v := range d.valuesLocked(r.Question[0].Name) {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{v}})
		}
		d.mu.Unlock()
	}
	_ = w.WriteMsg(m)
}
