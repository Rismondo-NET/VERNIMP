package workerchan

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// rootedHost is one host of the tenant beta, served over both roots.
type rootedHost struct {
	t    *testing.T
	c    *Channel
	r    *AgentRoots
	clk  *clock.Fake
	ca   *internalca.CA
	csr  []byte
	fp   string
	leaf *x509.Certificate // what the agent holds
}

const (
	rootedID      = "wrk_1111111111111111"
	rootedAddress = "192.0.2.41"
)

func newRootedHost(t *testing.T) *rootedHost {
	t.Helper()
	platform, index := splitAgentIndex(t)
	clk := platform.Clock.(*clock.Fake)
	ca, _, err := index.ca.Ensure(t.Context(), "fixture")
	check(t, err)
	index.Roots = &AgentRoots{DB: platform.DB, CA: index.ca, Clock: clk}
	check(t, index.Roots.Refresh(t.Context()))
	c, _, _ := newTestChannel(t)
	c.CA, c.Clock, c.Audit, c.Started = index.ca, clk, audit.New(c.DB, clk), clk.Now()
	private, err := pki.GenerateKey(pki.ECDSAP256)
	check(t, err)
	csr, err := pki.NewCSR(private, []string{"worker.example.test"})
	check(t, err)
	leaf, err := ca.IssueWorker(rootedID, csr, clk.Now())
	check(t, err)
	h := &rootedHost{t: t, c: c, r: index.Roots, clk: clk, ca: ca, csr: csr, fp: spki(leaf.RawSubjectPublicKeyInfo), leaf: leaf}
	h.exec(`UPDATE worker_hosts SET state='revoked'`)
	h.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,certificate,serial,expires_ms,mode) VALUES(?,'worker.example.test',?,'lab',?,'active',?,?,?,?,?,'deliver')`,
		rootedID, rootedAddress, h.fp, store.Ms(clk.Now()), csr, leaf.Raw, leaf.SerialNumber.Text(16), store.Ms(leaf.NotAfter))
	check(t, index.Bind(t.Context(), c, "beta", func() bool { return true }))
	return h
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (h *rootedHost) exec(q string, args ...any) {
	h.t.Helper()
	_, err := h.c.DB.SQL().ExecContext(h.t.Context(), q, args...)
	check(h.t, err)
}

// renew asks with the identity leaf and gives what the server answered, without
// the agent having received it.
func (h *rootedHost) renew(leaf *x509.Certificate, own bool) (*x509.Certificate, error) {
	h.t.Helper()
	p, err := h.c.AuthenticateAgent(h.t.Context(), leaf, rootedAddress, own, true)
	if err != nil {
		return nil, err
	}
	got, err := h.c.Renew(h.t.Context(), p, h.clk.Now())
	if err != nil {
		return nil, err
	}
	next, err := x509.ParseCertificate(got.DER)
	check(h.t, err)
	return next, nil
}

func (h *rootedHost) poll(leaf *x509.Certificate, own bool, said string) (Lease, error) {
	p, err := h.c.AuthenticateAgent(h.t.Context(), leaf, rootedAddress, own, false)
	if err != nil {
		return Lease{}, err
	}
	return h.c.PollBinary(h.t.Context(), p, "1.2.2", "", AgentPoll{Root: said})
}

func (h *rootedHost) want(err, want error) {
	h.t.Helper()
	if !errors.Is(err, want) {
		h.t.Fatalf("got %v, want %v", err, want)
	}
}

func (h *rootedHost) host() Host {
	h.t.Helper()
	v, err := get(h.t.Context(), h.c.DB.SQL(), rootedID)
	check(h.t, err)
	return v.Host
}

func (h *rootedHost) trouble(want string) {
	h.t.Helper()
	if got := h.c.Trouble(h.host()); got != want {
		h.t.Fatalf("trouble %q, want %q", got, want)
	}
}

// alert is what the open alert says, or "".
func (h *rootedHost) alert(condition string) string {
	h.t.Helper()
	var said string
	if err := h.c.DB.SQL().QueryRow(`SELECT message FROM alerts WHERE state='open' AND object_id=? AND condition=?`, rootedID, condition).Scan(&said); !errors.Is(err, sql.ErrNoRows) {
		check(h.t, err)
	}
	return said
}

func (h *rootedHost) count(q string, args ...any) (n int) {
	h.t.Helper()
	check(h.t, h.c.DB.SQL().QueryRow(q, args...).Scan(&n))
	return n
}

func (h *rootedHost) reinstate() error {
	_, err := h.c.Reinstate(h.t.Context(), "admin", rootedID, h.fp, func(*sql.Tx, Host) error { return nil })
	return err
}

// audited looks at the last entry of an action.
func (h *rootedHost) audited(action string, want map[string]any) {
	h.t.Helper()
	var raw string
	check(h.t, h.c.DB.SQL().QueryRow(`SELECT detail FROM audit_log WHERE action=? ORDER BY rowid DESC LIMIT 1`, action).Scan(&raw))
	got := map[string]any{}
	check(h.t, json.Unmarshal([]byte(raw), &got))
	for k, v := range want {
		if got[k] != v {
			h.t.Fatalf("%s: %s is %v, want %v", action, k, got[k], v)
		}
	}
}

func (h *rootedHost) root() *x509.Certificate { return h.r.root("beta").Certificate() }

func signedBy(leaf, root *x509.Certificate) bool { return leaf.CheckSignatureFrom(root) == nil }

// The whole change: offered, tried with the old identity, committed by the
// first use. An interruption at any point leaves the agent with a root and an
// identity that work.
func TestAgentChangesToItsTenantsRoot(t *testing.T) {
	h := newRootedHost(t)
	first := h.leaf
	// A server that an update may still roll back offers nothing.
	got, err := h.poll(first, false, AgentRootReady)
	check(t, err)
	if got.AgentRoot != nil {
		t.Fatal("offered a root right after the start")
	}
	h.clk.Advance(rootOfferDelay)
	for said, offered := range map[string]bool{"": false, AgentRootReady: true, "connection": true} {
		got, err := h.poll(first, false, said)
		check(t, err)
		if (got.AgentRoot != nil) != offered || h.host().AgentRoot != said {
			t.Fatalf("%q: offered %t, stored %q", said, got.AgentRoot != nil, h.host().AgentRoot)
		}
		if offered && string(got.AgentRoot) != string(h.root().Raw) {
			t.Fatal("offered another root")
		}
	}
	_, err = h.poll(first, false, "invented")
	h.want(err, ErrInvalid)

	// The old identity gets a new one over the new root and nothing else.
	_, err = h.poll(first, true, "")
	h.want(err, ErrAuth)
	own, err := h.renew(first, true)
	check(t, err)
	if !signedBy(own, h.root()) || signedBy(own, h.ca.Certificate()) {
		t.Fatal("not issued by the tenant's root")
	}
	// The answer was lost: the agent works on, asks again and gets the same.
	_, err = h.poll(first, false, "connection")
	check(t, err)
	again, err := h.renew(first, true)
	check(t, err)
	if !again.Equal(own) {
		t.Fatal("a repeated change issued another identity")
	}
	// It came back but the agent could not store it, and then has to renew over
	// the installation's root.
	shared, err := h.renew(first, false)
	check(t, err)
	if !signedBy(shared, h.ca.Certificate()) {
		t.Fatal("an identity of the wrong root")
	}
	if own, err = h.renew(first, true); err != nil || !signedBy(own, h.root()) {
		t.Fatal(err)
	}
	_, err = h.poll(own, false, "")
	h.want(err, ErrAuth) // each root accepts only its own
	got, err = h.poll(own, true, "")
	check(t, err)
	if got.AgentRoot != nil || h.host().AgentRoot != AgentRootOwn {
		t.Fatal("the change is not recorded")
	}
	_, err = h.poll(first, false, "")
	h.want(err, ErrAuth) // the first use ended the old one
	h.trouble("")

	// The other tenant's root does not vouch for this host.
	other, err := h.r.root("alpha").IssueWorker(rootedID, h.csr, h.clk.Now())
	check(t, err)
	for _, own := range []bool{true, false} {
		_, err = h.poll(other, own, "")
		h.want(err, ErrAuth)
		_, err = h.renew(other, own)
		h.want(err, ErrAuth)
		if id := h.c.routes.index.Host(t.Context(), other, "beta", own); id != "" {
			t.Fatalf("routed to %q", id)
		}
	}
	if h.c.routes.index.Host(t.Context(), own, "beta", false) != "beta" || h.c.routes.index.Host(t.Context(), own, "", false) != "" ||
		h.c.routes.index.Host(t.Context(), own, "gamma", true) != "" {
		t.Fatal("routing does not follow the root")
	}
}

func TestExpiredIdentity(t *testing.T) {
	for _, own := range []bool{false, true} {
		h := newRootedHost(t)
		leaf := h.leaf
		if own {
			next, err := h.renew(leaf, true)
			check(t, err)
			_, err = h.poll(next, true, "")
			check(t, err)
			leaf = next
		}
		h.clk.Set(leaf.NotAfter.Add(IdentityGrace - time.Second))
		_, err := h.poll(leaf, own, "")
		h.want(err, ErrAuth) // expired is good for renewal only
		h.trouble(map[bool]string{false: "setup", true: "returns"}[own])
		h.want(h.reinstate(), ErrConflict)
		check(t, h.c.Sweep(t.Context()))
		next, err := h.renew(leaf, own)
		check(t, err)
		_, err = h.poll(next, own, "")
		check(t, err)
		check(t, h.c.Sweep(t.Context()))
		if openHostAlerts(t, h.c, cause.HostIdentityExpired) != 0 {
			t.Fatal("the alert stays open")
		}
		// It went on by itself, and somebody is told: a stolen image does the same.
		var said string
		check(t, h.c.DB.SQL().QueryRow(`SELECT message FROM alerts WHERE state='open' AND condition=?`, cause.HostIdentityReturned).Scan(&said))
		if !strings.Contains(said, "from "+rootedAddress) || !strings.Contains(said, "30 days after") || !strings.Contains(said, "remove it") {
			t.Fatalf("said %q", said)
		}
		h.audited("worker.renewed", map[string]any{"outdated": true, "shown_serial": leaf.SerialNumber.Text(16), "serial": next.SerialNumber.Text(16)})
		h.exec(`UPDATE alerts SET state='closed'`)

		// Away for longer: a person decides, and the agent takes it from there.
		leaf = next
		h.clk.Set(leaf.NotAfter.Add(IdentityGrace))
		_, err = h.renew(leaf, own)
		h.want(err, ErrSuspended)
		h.trouble("reinstate")
		check(t, h.reinstate())
		h.audited("worker.reinstated", map[string]any{"reason": "reinstate", "serial": leaf.SerialNumber.Text(16), "identity_until": h.clk.Now().Add(IdentityGrace).UTC().Format(time.RFC3339)})
		h.trouble("returns")
		if next, err = h.renew(leaf, own); err != nil {
			t.Fatal(err)
		}
		if openHostAlerts(t, h.c, cause.HostIdentityReturned) != 0 {
			t.Fatal("asks about a return that an administrator approved")
		}
		// The answer was lost once more.
		if next, err = h.renew(leaf, own); err != nil {
			t.Fatal(err)
		}
		_, err = h.poll(next, own, "")
		check(t, err)
		if got := h.host(); got.Mode != ModeInspect {
			t.Fatalf("mode %q", got.Mode)
		}
	}
}

// The last answer was lost and the host then stayed away: what counts is the
// identity that was issued last, not the older one the agent holds.
func TestLostAnswerBeforeALongAbsence(t *testing.T) {
	h := newRootedHost(t)
	h.clk.Set(h.leaf.NotAfter.Add(-RenewWindow / 2))
	_, err := h.renew(h.leaf, false)
	check(t, err)
	h.clk.Set(h.leaf.NotAfter.Add(IdentityGrace + 24*time.Hour))
	h.trouble("returns")
	next, err := h.renew(h.leaf, false)
	check(t, err)
	_, err = h.poll(next, false, "")
	check(t, err)
}

// A host whose own identity ended gets the one that was issued before, whose
// answer it never got. That is a return like any other, and is told once.
func TestReturnWithAStoredAnswer(t *testing.T) {
	h := newRootedHost(t)
	h.clk.Set(h.leaf.NotAfter.Add(-24 * time.Hour))
	stored, err := h.renew(h.leaf, false)
	check(t, err)
	if h.alert(cause.HostIdentityReturned) != "" {
		t.Fatal("a renewal in time is no return")
	}
	h.clk.Set(h.leaf.NotAfter.Add(time.Hour))
	for range 3 { // the answer can be lost again
		next, err := h.renew(h.leaf, false)
		check(t, err)
		if !next.Equal(stored) {
			t.Fatal("issued another identity")
		}
		h.clk.Advance(time.Minute)
	}
	if said := h.alert(cause.HostIdentityReturned); !strings.Contains(said, "from "+rootedAddress) || !strings.Contains(said, "60 minutes after") {
		t.Fatalf("said %q", said)
	}
	h.audited("worker.renewed", map[string]any{"outdated": true, "shown_serial": h.leaf.SerialNumber.Text(16), "serial": stored.SerialNumber.Text(16)})
	if n := h.count(`SELECT count(*) FROM audit_log WHERE action='worker.renewed'`); n != 2 {
		t.Fatalf("%d entries for one renewal and one return", n)
	}
	if n := h.count(`SELECT occurrences FROM alerts WHERE condition=?`, cause.HostIdentityReturned); n != 1 {
		t.Fatalf("told %d times", n)
	}
	_, err = h.poll(stored, false, AgentRootReady)
	check(t, err)
}

// No number of lost answers locks a host out, and each return is told.
func TestRepeatedlyLostAnswers(t *testing.T) {
	h := newRootedHost(t)
	for i, day := range []int{29, 87, 145} {
		h.clk.Set(h.leaf.NotAfter.Add(time.Duration(day) * 24 * time.Hour))
		_, err := h.renew(h.leaf, false)
		check(t, err)
		if n := h.count(`SELECT occurrences FROM alerts WHERE condition=?`, cause.HostIdentityReturned); n != i+1 {
			t.Fatalf("day %d: told %d times", day, n)
		}
	}
}

func TestCopiedIdentity(t *testing.T) {
	h := newRootedHost(t)
	old := h.leaf
	h.clk.Set(old.NotAfter.Add(-RenewWindow / 2))
	current, err := h.renew(old, false)
	check(t, err)
	_, err = h.poll(current, false, "")
	check(t, err)

	// The copy waits and is reported; the host goes on.
	_, err = h.renew(old, false)
	h.want(err, ErrSuspended)
	h.trouble("copied")
	_, err = h.poll(current, false, "")
	check(t, err)
	if h.host().Mode != ModeDeliver || openHostAlerts(t, h.c, cause.HostIdentityCopied) != 1 {
		t.Fatal("the copy stopped the host or was not reported")
	}
	var said string
	check(t, h.c.DB.SQL().QueryRow(`SELECT message FROM alerts WHERE condition=?`, cause.HostIdentityCopied).Scan(&said))
	if !strings.Contains(said, "Two computers use one key, both from the address "+rootedAddress) {
		t.Fatalf("said %q", said)
	}
	// It closes after a quiet day.
	h.clk.Set(current.NotAfter.Add(-RenewWindow / 2))
	check(t, h.c.Sweep(t.Context()))
	if openHostAlerts(t, h.c, cause.HostIdentityCopied) != 0 {
		t.Fatal("the alert stays open although the copy is gone")
	}
	h.trouble("silent")

	// The host itself was reset to an older state. After Reinstate its old
	// identity gets a new one, once.
	_, err = h.renew(old, false)
	h.want(err, ErrSuspended)
	check(t, h.reinstate())
	next, err := h.renew(old, false)
	check(t, err)
	_, err = h.poll(next, false, "")
	check(t, err)
	for _, leaf := range []*x509.Certificate{old, current} {
		_, err = h.renew(leaf, false)
		h.want(err, ErrSuspended)
	}
	// While the host itself uses the current identity, Reinstate gives a copy
	// nothing.
	check(t, h.reinstate())
	_, err = h.poll(next, false, "")
	check(t, err)
	_, err = h.renew(old, false)
	h.want(err, ErrSuspended)
}

// Two computers with one key are the first thing to look at: not that the
// identity ended meanwhile, and the next renewal does not settle it.
func TestCopiedIdentityThatEnded(t *testing.T) {
	h := newRootedHost(t)
	current, err := h.renew(h.leaf, true)
	check(t, err)
	_, err = h.poll(current, true, "")
	check(t, err)
	h.clk.Set(current.NotAfter.Add(time.Hour))
	_, err = h.renew(h.leaf, false)
	h.want(err, ErrSuspended)
	still := func() {
		t.Helper()
		h.trouble("copied")
		check(t, h.c.Sweep(t.Context()))
		if h.alert(cause.HostIdentityCopied) == "" || h.alert(cause.HostIdentityExpired) != "" {
			t.Fatal("the key used twice is not the open alert")
		}
	}
	still()
	if said := h.alert(SilentCondition); strings.Contains(said, "by itself") || !strings.Contains(said, "Two computers") {
		t.Fatalf("silent: %q", said)
	}
	current, err = h.renew(current, true)
	check(t, err)
	_, err = h.poll(current, true, "")
	check(t, err)
	still()
	h.clk.Advance(copiedNotice)
	_, err = h.poll(current, true, "")
	check(t, err)
	check(t, h.c.Sweep(t.Context()))
	h.trouble("")
	if h.alert(cause.HostIdentityCopied) != "" {
		t.Fatal("open after a quiet day")
	}
}

// A restored server knows an identity from before the ones the agent used
// since, and possibly one of the other root.
func TestIdentityAfterRestore(t *testing.T) {
	h := newRootedHost(t)
	var before [5]any
	check(t, h.c.DB.SQL().QueryRow(`SELECT certificate,serial,previous_serial,expires_ms,agent_root FROM worker_hosts WHERE id=?`, rootedID).Scan(&before[0], &before[1], &before[2], &before[3], &before[4]))
	own, err := h.renew(h.leaf, true)
	check(t, err)
	_, err = h.poll(own, true, "")
	check(t, err)
	for _, away := range []time.Duration{0, own.NotAfter.Sub(h.clk.Now()) + 2*IdentityGrace} {
		check(t, h.c.Audit.RaiseAlert(t.Context(), h.c.DB.SQL(), "worker_host", rootedID, cause.HostSuspended, "restored"))
		h.exec(`UPDATE worker_hosts SET certificate=?,serial=?,previous_serial=?,expires_ms=?,agent_root=?,suspension_reason=? WHERE id=?`, append(before[:], cause.HostSuspended, rootedID)...)
		h.clk.Advance(away)
		_, err = h.poll(own, true, "")
		h.want(err, ErrAuth)
		_, err = h.renew(own, true)
		h.want(err, ErrSuspended)
		h.trouble("restore")
		check(t, h.c.Sweep(t.Context()))
		if h.alert(cause.HostIdentityExpired)+h.alert(cause.HostIdentityExpiring) != "" {
			t.Fatal("another alert than the one about the restore")
		}
		check(t, h.reinstate())
		if own, err = h.renew(own, true); err != nil {
			t.Fatal(err)
		}
		_, err = h.poll(own, true, "")
		check(t, err)
	}
	// While it is paused, its identity comes near its end and ends.
	h.exec(`UPDATE worker_hosts SET suspension_reason=? WHERE id=?`, cause.HostSuspended, rootedID)
	check(t, h.c.Audit.RaiseAlert(t.Context(), h.c.DB.SQL(), "worker_host", rootedID, cause.HostSuspended, "restored"))
	for _, at := range []time.Time{own.NotAfter.Add(-time.Hour), own.NotAfter.Add(time.Hour)} {
		h.clk.Set(at)
		check(t, h.c.Sweep(t.Context()))
		h.trouble("restore")
		if h.alert(cause.HostSuspended) == "" || h.alert(cause.HostIdentityExpired)+h.alert(cause.HostIdentityExpiring) != "" {
			t.Fatal("not the one alert about the restore")
		}
	}
	check(t, h.reinstate())
	own, err = h.renew(own, true)
	check(t, err)
	// Nobody fetched it in time: it takes another decision.
	h.exec(`UPDATE worker_hosts SET serial='1',suspension_reason=? WHERE id=?`, cause.HostSuspended, rootedID)
	check(t, h.reinstate())
	h.clk.Advance(IdentityGrace)
	_, err = h.renew(own, true)
	h.want(err, ErrSuspended)
}

// What only a person with the key and the address can do stays that way.
func TestOutdatedIdentityNeedsTheHost(t *testing.T) {
	h := newRootedHost(t)
	ctx := t.Context()
	h.clk.Set(h.leaf.NotAfter.Add(time.Hour))
	ask := func(ctx context.Context, leaf *x509.Certificate, address string) error {
		_, err := h.c.AuthenticateAgent(ctx, leaf, address, false, true)
		return err
	}
	h.want(ask(ctx, h.leaf, "192.0.2.42"), ErrSource)
	private, err := pki.GenerateKey(pki.ECDSAP256)
	check(t, err)
	csr, err := pki.NewCSR(private, []string{"worker.example.test"})
	check(t, err)
	stranger, err := h.ca.IssueWorker(rootedID, csr, h.clk.Now())
	check(t, err)
	h.want(ask(ctx, stranger, rootedAddress), ErrAuth) // another key
	server, err := h.ca.IssueServer([]string{"console.example.test"}, h.clk.Now(), 30*24*time.Hour)
	check(t, err)
	certs, err := pki.ParseCertificatesPEM(server.CertPEM)
	server.Key.Zero()
	check(t, err)
	h.want(ask(ctx, certs[0], rootedAddress), ErrAuth) // no agent identity
	h.want(ask(ctx, h.ca.Certificate(), rootedAddress), ErrAuth)
	// A peer for renewal does nothing else.
	p, err := h.c.AuthenticateAgent(ctx, h.leaf, rootedAddress, false, true)
	check(t, err)
	_, err = h.c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{})
	h.want(err, ErrAuth)
	check(t, h.c.Disable(ctx, "admin", rootedID, false))
	h.want(ask(ctx, h.leaf, rootedAddress), ErrAuth) // removed for good
	_, err = h.c.Renew(ctx, p, h.clk.Now())
	h.want(err, ErrAuth)
}

// An agent from before this release does not ask with an ended identity, so an
// administrator who reinstates its host waits for nothing. One that does ask
// can be reinstated, whatever the server knew about it.
func TestExpiredIdentityOfAnOlderAgent(t *testing.T) {
	for _, contact := range []bool{true, false} {
		for _, away := range []time.Duration{time.Hour, IdentityGrace + time.Hour} {
			h := newRootedHost(t)
			h.trouble("")
			if contact {
				_, err := h.poll(h.leaf, false, "")
				check(t, err)
			}
			h.clk.Set(h.leaf.NotAfter.Add(away))
			h.trouble("setup")
			h.want(h.reinstate(), ErrConflict)
			check(t, h.c.Sweep(t.Context()))
			var message string
			check(t, h.c.DB.SQL().QueryRow(`SELECT message FROM alerts WHERE state='open' AND condition=?`, cause.HostIdentityExpired).Scan(&message))
			if !strings.Contains(message, "Run the current setup on the computer") || strings.Contains(message, "resume") {
				t.Fatalf("alert %q", message)
			}
			var parked *engine.Parked
			if err := CheckHostIdentity(t.Context(), h.c.DB.SQL(), "", h.clk.Now()); err != nil {
				t.Fatal(err) // no worker
			}
			h.exec(`UPDATE worker_hosts SET connection_id=NULL WHERE id<>?`, rootedID)
			h.exec(`UPDATE worker_hosts SET connection_id='con_test' WHERE id=?`, rootedID)
			if err := CheckHostIdentity(t.Context(), h.c.DB.SQL(), "con_test", h.clk.Now()); !errors.As(err, &parked) || parked.Reason != message {
				t.Fatalf("delivery: %v", err)
			}

			// It was a newer agent after all, or it is one now.
			p, err := h.c.AuthenticateAgent(t.Context(), h.leaf, rootedAddress, false, true)
			check(t, err)
			_, err = h.c.Renew(t.Context(), p, h.clk.Now())
			if away < IdentityGrace {
				check(t, err)
				h.trouble("silent") // until it uses the new one
				continue
			}
			h.want(err, ErrSuspended)
			h.trouble("reinstate")
			check(t, h.c.Sweep(t.Context()))
			if said := h.alert(cause.HostIdentityExpired); !strings.Contains(said, "compare and resume the computer") || strings.Contains(said, "by itself") {
				t.Fatalf("alert %q", said)
			}
			check(t, h.reinstate())
			_, err = h.c.Renew(t.Context(), p, h.clk.Now())
			check(t, err)
		}
	}
	// Paused by a restore comes first. The setup is the next step after it.
	h := newRootedHost(t)
	h.exec(`UPDATE worker_hosts SET suspension_reason=? WHERE id=?`, cause.HostSuspended, rootedID)
	h.clk.Set(h.leaf.NotAfter)
	h.trouble("restore")
	check(t, h.reinstate())
	h.trouble("setup")
}

// The installation's own CA ends long before the roots that come from its key.
// Agents that changed go on, because only that key counts.
func TestAgentRootOutlivesTheInstallation(t *testing.T) {
	h := newRootedHost(t)
	own, err := h.renew(h.leaf, true)
	check(t, err)
	_, err = h.poll(own, true, "")
	check(t, err)
	root := h.root()
	h.clk.Set(h.ca.Certificate().NotAfter.Add(24 * time.Hour))
	check(t, h.r.Refresh(t.Context())) // as after a restart
	if !h.root().Equal(root) {
		t.Fatal("another root")
	}
	check(t, h.reinstate()) // away for years
	next, err := h.renew(own, true)
	check(t, err)
	_, err = h.poll(next, true, "")
	check(t, err)
	h.clk.Set(next.NotAfter.Add(-RenewWindow / 2))
	if next, err = h.renew(next, true); err != nil || next.NotAfter.Sub(h.clk.Now()) != internalca.WorkerValidity {
		t.Fatalf("%v", err)
	}
	// Its identity of the installation still proves the key, but that CA signs
	// nothing any more.
	h.exec(`UPDATE worker_hosts SET identity_open_ms=?`, store.Ms(h.clk.Now().Add(time.Hour)))
	if _, err = h.renew(h.leaf, false); err == nil {
		t.Fatal("the installation's CA signs after its end")
	}
	_, err = h.renew(h.leaf, true)
	check(t, err)
}

// Nobody is counted as changed who did not say so.
func TestAgentRootCountsNameUnknownHosts(t *testing.T) {
	h := newRootedHost(t)
	want := func(own int, left map[string]int) {
		t.Helper()
		got, err := h.c.AgentRootCounts(t.Context())
		check(t, err)
		if got.Own != own || !maps.Equal(got.Left, left) {
			t.Fatalf("got %+v, want %d %v", got, own, left)
		}
	}
	want(0, map[string]int{"unknown": 1})
	_, err := h.poll(h.leaf, false, "")
	check(t, err)
	want(0, map[string]int{"version": 1})
	_, err = h.poll(h.leaf, false, AgentRootReady)
	check(t, err)
	want(0, map[string]int{"ready": 1})
	own, err := h.renew(h.leaf, true)
	check(t, err)
	_, err = h.poll(own, true, "")
	check(t, err)
	want(1, map[string]int{})
	h.exec(`UPDATE worker_hosts SET state='pending' WHERE id=?`, rootedID)
	want(0, map[string]int{})
}

// What an agent says about its time is a fact about the host, and nothing else
// depends on it.
func TestHostClock(t *testing.T) {
	h := newRootedHost(t)
	off := func(want time.Duration) {
		t.Helper()
		if got := h.host().ClockOff; got != want {
			t.Fatalf("off by %v, want %v", got, want)
		}
	}
	poll := func(at time.Time) {
		t.Helper()
		p, err := h.c.AuthenticateAgent(t.Context(), h.leaf, rootedAddress, false, false)
		check(t, err)
		_, err = h.c.PollBinary(t.Context(), p, "1.2.2", "", AgentPoll{Root: AgentRootReady, Time: at})
		check(t, err)
	}
	poll(time.Time{})
	off(0)
	poll(h.clk.Now().Add(-internalca.WorkerBackdate + time.Second)) // within what identities allow for
	off(0)
	poll(h.clk.Now().Add(-2 * time.Hour))
	off(-2 * time.Hour)
	poll(h.clk.Now())
	off(0)
	// Its identity ended and the new one is not valid at its time: it asks again
	// and gets the same, until the time is right.
	h.clk.Set(h.leaf.NotAfter.Add(time.Hour))
	p, err := h.c.AuthenticateAgent(t.Context(), h.leaf, rootedAddress, false, true)
	check(t, err)
	var first []byte
	for range 3 {
		got, err := h.c.Renew(t.Context(), p, h.clk.Now().Add(-3*time.Hour))
		check(t, err)
		if first == nil {
			first = got.DER
		}
		if !bytes.Equal(got.DER, first) {
			t.Fatal("another identity for every attempt")
		}
		off(-3 * time.Hour)
		h.clk.Advance(5 * time.Minute)
	}
	h.clk.Advance(time.Hour)
	check(t, h.c.Sweep(t.Context()))
	var message string
	check(t, h.c.DB.SQL().QueryRow(`SELECT message FROM alerts WHERE state='open' AND condition=?`, SilentCondition).Scan(&message))
	if !strings.Contains(message, "clock of the computer is 3 hours behind") {
		t.Fatalf("alert %q", message)
	}
}
