// Package rfc2136double is an in-process authoritative DNS server on loopback
// that takes dynamic updates (RFC 2136) signed with a TSIG key, over TCP. It
// verifies the signature the way a real server does (unknown key, wrong secret
// and a time outside the window are each answered as BIND answers them: NOTAUTH
// with the TSIG error BADKEY, BADSIG or BADTIME), applies adds and exact-value
// deletes of TXT records to what it serves, and answers TXT and NS questions
// from that state.
//
// It is a double: it behaves as the provider's authors read RFC 2136 and
// RFC 8945, not as a particular server was observed to. No real server was
// involved.
package rfc2136double

import (
	"crypto/rand"
	"encoding/base64"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// Options configure a double. Zones and the key are what a test needs; the rest
// has defaults.
type Options struct {
	// Zones are the zones the server is authoritative for (the apex names).
	Zones []string
	// KeyName and Algorithm of the one TSIG key; defaults key.test. and hmac-sha256.
	KeyName, Algorithm string
	// Now is the clock the server judges TSIG times with and signs answers with;
	// the real clock when nil.
	Now func() time.Time
	// ChallengeOnly refuses (REFUSED) an update of a name that does not start with
	// _acme-challenge., as an update policy that grants only those names does.
	ChallengeOnly bool
}

// Faults are applied to the updates that follow.
type Faults struct {
	// Rcode answers every update with this rcode and applies nothing (REFUSED,
	// NOTAUTH, SERVFAIL...).
	Rcode int
	// LoseAnswer applies the next update and then closes the connection without
	// an answer. It is used up by one update.
	LoseAnswer bool
	// DropBeforeApplying closes the connection on the next update without
	// applying it. Used up by one update.
	DropBeforeApplying bool

	// ChangeSignedQueryReply changes a signed read-back before signing.
	// Returning false leaves the reply unsigned.
	ChangeSignedQueryReply func(*dns.Msg) bool
}

// Double is a running server.
type Double struct {
	Addr      string // host:port, TCP
	KeyName   string // with the final dot
	Algorithm string // as "hmac-sha256"
	Secret    string // base64

	opts Options
	now  func() time.Time

	mu       sync.Mutex
	records  map[string][]string // lower-case fqdn -> TXT values, in the order added
	ns       map[string][]string // zone -> name server names
	faults   Faults
	updates  int
	queries  int
	adds     []string // "name value" of every add that changed something
	onChange func(name, value string, present bool)
}

// Start launches the server and stops it when the test ends.
func Start(t testing.TB, opts Options) *Double {
	t.Helper()
	if opts.KeyName == "" {
		opts.KeyName = "key.test."
	}
	if opts.Algorithm == "" {
		opts.Algorithm = "hmac-sha256"
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	d := &Double{
		KeyName: dns.CanonicalName(opts.KeyName), Algorithm: opts.Algorithm, Secret: base64.StdEncoding.EncodeToString(raw),
		opts: opts, now: opts.Now, records: map[string][]string{}, ns: map[string][]string{},
	}
	if d.now == nil {
		d.now = clock.Real().Now
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d.Addr = ln.Addr().String()
	started := make(chan struct{})
	srv := &dns.Server{
		Listener:          ln,
		Net:               "tcp",
		Handler:           dns.HandlerFunc(d.serve),
		TsigSecret:        map[string]string{d.KeyName: d.Secret},
		MsgAcceptFunc:     acceptUpdates,
		NotifyStartedFunc: func() { close(started) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return d
}

// SetFaults replaces the faults.
func (d *Double) SetFaults(f Faults) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.faults = f
}

// OnChange registers a function told whenever a TXT value appears or goes, so a
// test can mirror the zone into another DNS server.
func (d *Double) OnChange(f func(name, value string, present bool)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.onChange = f
}

// AddTXT puts a TXT value at name as if another tool had.
func (d *Double) AddTXT(name, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.add(dns.Fqdn(strings.ToLower(name)), value)
}

// SetNS declares the name servers of a zone, served for NS questions.
func (d *Double) SetNS(zone string, servers ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ns[dns.Fqdn(strings.ToLower(zone))] = servers
}

// TXT returns the values served at name.
func (d *Double) TXT(name string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.records[dns.Fqdn(strings.ToLower(name))])
}

// Updates counts the update messages that carried a valid signature and reached
// the zone check.
func (d *Double) Updates() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.updates
}

// Queries counts the questions answered.
func (d *Double) Queries() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.queries
}

// Adds lists "name value" of every add that changed what is served.
func (d *Double) Adds() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.adds)
}

// Records counts the TXT values served in all.
func (d *Double) Records() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, v := range d.records {
		n += len(v)
	}
	return n
}

func (d *Double) add(name, value string) bool {
	if slices.Contains(d.records[name], value) {
		return false
	}
	d.records[name] = append(d.records[name], value)
	d.adds = append(d.adds, name+" "+value)
	if d.onChange != nil {
		d.onChange(name, value, true)
	}
	return true
}

func (d *Double) remove(name, value string) {
	have := d.records[name]
	i := slices.Index(have, value)
	if i < 0 {
		return
	}
	d.records[name] = slices.Delete(slices.Clone(have), i, i+1)
	if len(d.records[name]) == 0 {
		delete(d.records, name)
	}
	if d.onChange != nil {
		d.onChange(name, value, false)
	}
}

func (d *Double) zoneOf(name string) string {
	best := ""
	for _, z := range d.opts.Zones {
		z = dns.Fqdn(strings.ToLower(z))
		if (name == z || strings.HasSuffix(name, "."+z)) && len(z) > len(best) {
			best = z
		}
	}
	return best
}

func (d *Double) serve(w dns.ResponseWriter, r *dns.Msg) {
	if r.Opcode == dns.OpcodeUpdate {
		d.update(w, r)
		return
	}
	d.query(w, r)
}

func (d *Double) query(w dns.ResponseWriter, r *dns.Msg) {
	d.mu.Lock()
	d.queries++
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		d.mu.Unlock()
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	name := dns.Fqdn(strings.ToLower(q.Name))
	if d.zoneOf(name) == "" {
		m.Rcode = dns.RcodeRefused
		d.mu.Unlock()
		_ = w.WriteMsg(m)
		return
	}
	switch q.Qtype {
	case dns.TypeTXT:
		for _, v := range d.records[name] {
			m.Answer = append(m.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{v}})
		}
	case dns.TypeNS:
		for _, s := range d.ns[name] {
			m.Answer = append(m.Answer, &dns.NS{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: dns.Fqdn(s)})
		}
	}
	if len(m.Answer) == 0 && len(d.records[name]) == 0 && q.Qtype != dns.TypeNS {
		m.Rcode = dns.RcodeNameError
	}
	change := d.faults.ChangeSignedQueryReply
	d.mu.Unlock()
	if tsig := r.IsTsig(); tsig != nil && (q.Qtype == dns.TypeTXT || q.Qtype == dns.TypeSOA) {
		// As for updates, judge the verified signature against the test clock.
		status := w.TsigStatus()
		if (status == nil || status == dns.ErrTime) && within(d.now(), tsig) && (change == nil || change(m)) {
			m.SetTsig(d.KeyName, dns.CanonicalName(d.Algorithm), 300, d.now().Unix())
		}
	}
	if err := w.WriteMsg(m); err != nil {
		_ = w.Close()
	}
}

// reply answers an update with rcode, signed with the key.
func (d *Double) reply(w dns.ResponseWriter, r *dns.Msg, rcode int) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Opcode = dns.OpcodeUpdate
	m.Rcode = rcode
	m.SetTsig(d.KeyName, dns.CanonicalName(r.IsTsig().Algorithm), 300, d.now().Unix())
	_ = w.WriteMsg(m)
}

// tsigError answers a message whose TSIG could not be accepted: NOTAUTH, with the
// error in the TSIG record and no signature.
func (d *Double) tsigError(w dns.ResponseWriter, r *dns.Msg, code uint16) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Opcode = dns.OpcodeUpdate
	m.Rcode = dns.RcodeNotAuth
	t := r.IsTsig()
	m.SetTsig(t.Hdr.Name, t.Algorithm, 300, d.now().Unix())
	m.IsTsig().Error = code
	_ = w.WriteMsg(m)
}

func (d *Double) update(w dns.ResponseWriter, r *dns.Msg) {
	t := r.IsTsig()
	if t == nil {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Opcode = dns.OpcodeUpdate
		m.Rcode = dns.RcodeRefused
		_ = w.WriteMsg(m)
		return
	}
	if dns.CanonicalName(t.Algorithm) != dns.CanonicalName(d.Algorithm) {
		// A key is for one algorithm; another is a key the server does not know.
		d.tsigError(w, r, dns.RcodeBadKey)
		return
	}
	switch status := w.TsigStatus(); {
	case status == nil:
	case status == dns.ErrSecret:
		d.tsigError(w, r, dns.RcodeBadKey)
		return
	case status == dns.ErrTime:
		// The library judged the time with the real clock, after the signature
		// was found right; this server judges it with its own.
		if !within(d.now(), t) {
			d.tsigError(w, r, dns.RcodeBadTime)
			return
		}
	default:
		d.tsigError(w, r, dns.RcodeBadSig)
		return
	}
	if status := w.TsigStatus(); status == nil && !within(d.now(), t) {
		d.tsigError(w, r, dns.RcodeBadTime)
		return
	}
	d.mu.Lock()
	d.updates++
	f := d.faults
	if len(r.Question) != 1 || r.Question[0].Qtype != dns.TypeSOA {
		d.mu.Unlock()
		d.reply(w, r, dns.RcodeFormatError)
		return
	}
	zone := dns.Fqdn(strings.ToLower(r.Question[0].Name))
	if !slices.ContainsFunc(d.opts.Zones, func(z string) bool { return dns.Fqdn(strings.ToLower(z)) == zone }) {
		d.mu.Unlock()
		d.reply(w, r, dns.RcodeNotAuth)
		return
	}
	switch {
	case f.Rcode != 0:
		d.mu.Unlock()
		d.reply(w, r, f.Rcode)
		return
	case f.DropBeforeApplying:
		d.faults.DropBeforeApplying = false
		d.mu.Unlock()
		_ = w.Close()
		return
	}
	for _, rr := range r.Ns {
		name := dns.Fqdn(strings.ToLower(rr.Header().Name))
		if d.zoneOf(name) != zone {
			d.mu.Unlock()
			d.reply(w, r, dns.RcodeNotZone)
			return
		}
		if d.opts.ChallengeOnly && !strings.HasPrefix(name, "_acme-challenge.") {
			d.mu.Unlock()
			d.reply(w, r, dns.RcodeRefused)
			return
		}
	}
	for _, rr := range r.Ns {
		name := dns.Fqdn(strings.ToLower(rr.Header().Name))
		txt, ok := rr.(*dns.TXT)
		if !ok {
			if _, any := rr.(*dns.ANY); !any {
				d.mu.Unlock()
				d.reply(w, r, dns.RcodeNotImplemented)
				return
			}
			// Delete an RRset or all of a name (class ANY): the whole set goes, which is
			// what a client that wants one value gone must not ask for.
			for _, v := range slices.Clone(d.records[name]) {
				d.remove(name, v)
			}
			continue
		}
		switch rr.Header().Class {
		case dns.ClassINET:
			d.add(name, strings.Join(txt.Txt, ""))
		case dns.ClassNONE:
			d.remove(name, strings.Join(txt.Txt, ""))
		}
	}
	if f.LoseAnswer {
		d.faults.LoseAnswer = false
		d.mu.Unlock()
		_ = w.Close()
		return
	}
	d.mu.Unlock()
	d.reply(w, r, dns.RcodeSuccess)
}

func within(now time.Time, t *dns.TSIG) bool {
	diff := now.Unix() - int64(t.TimeSigned)
	if diff < 0 {
		diff = -diff
	}
	return diff <= int64(t.Fudge)
}

// acceptUpdates is the library's default accept function with the one change a
// server that takes dynamic updates makes: an update message may carry records
// in its sections.
func acceptUpdates(dh dns.Header) dns.MsgAcceptAction {
	if dh.Bits&(1<<15) != 0 { // a response
		return dns.MsgIgnore
	}
	opcode := int(dh.Bits>>11) & 0xF
	if opcode != dns.OpcodeQuery && opcode != dns.OpcodeUpdate {
		return dns.MsgRejectNotImplemented
	}
	if dh.Qdcount != 1 {
		return dns.MsgReject
	}
	return dns.MsgAccept
}
