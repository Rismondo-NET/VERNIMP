package scep

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"net/http"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const day = 24 * time.Hour

func (d *client) poll() answer {
	return d.send(d.message(wire.CertPoll, []byte{0x30, 0x00}, wrapping{}))
}

// known starts a device with a certificate, which it uses for every message
// from now on.
func (w *world) known(p Profile, slot int, challenge, name string) (*client, *x509.Certificate) {
	w.t.Helper()
	d := w.device(p, slot, challenge, name)
	a := d.enroll()
	if a.cert == nil {
		w.t.Fatalf("enrollment of %s = %v", name, a)
	}
	d.signer = a.cert
	return d, a.cert
}

// A device that keeps its key and transaction ID polls for its last request.
func TestAPollAnswersWithTheRequestNobodyDecided(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 5, store.EnvLab, nil)
	p, _ := w.profile("Manual", AuthManual, nil)
	d := w.device(p, 1, "", "device.example.test")
	d.enroll()
	list, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	if f := list[0].Subject; len(f) != 1 || f[0] != (attribute{"CN", "device.example.test"}) {
		t.Fatalf("the person who approves sees the subject %v", f)
	}
	w.ok(w.s.Approve(w.ctx, "admin", p.ID, list[0].ID))
	if a := d.poll(); a.cert == nil {
		t.Fatalf("poll after the approval = %v", a)
	}
	w.clk.Advance(31 * day)
	if a, b := d.enroll(), d.poll(); a.status != wire.PENDING || b.status != wire.PENDING {
		t.Fatalf("after the certificate expired: %v, poll %v", a, b)
	}
	w.clk.Advance(8 * day)
	w.ok(w.s.Sweep(w.ctx))
	if a := d.poll(); a.status != wire.FAILURE || a.info != wire.BadRequest {
		t.Fatalf("poll after nobody decided = %v", a)
	}
	// Newer refusals push the record of that request out of the history.
	for i := range 200 {
		_, err := w.s.db().ExecContext(w.ctx, `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,fail_info,cause,created_ms,updated_ms)
			VALUES(?1,?2,?1,'19','','','{"subject":[]}','','refused','2','name',?3,?3)`, fmt.Sprint("newer", i), p.ID, store.Ms(w.clk.Now()))
		w.ok(err)
	}
	w.ok(w.s.Sweep(w.ctx))
	if a := d.poll(); a.status != wire.FAILURE || a.cert != nil {
		t.Fatalf("poll after the record was deleted = %v", a)
	}
}

// An old request comes again after its certificate expired, although the device
// already has the next one.
func TestAnOldRequestGetsTheNewerCertificate(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 60, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, nil)
	d := w.device(p, 1, challenge, "printer.example.test")
	old := d.message(wire.PKCSReq, d.csr(), wrapping{})
	first := d.send(old)
	w.clk.Advance(31 * day)
	d.template.SignatureAlgorithm = x509.SHA512WithRSA // the same key and names, but other bytes
	second := d.enroll()
	if first.cert == nil || second.cert == nil || second.cert.Equal(first.cert) {
		t.Fatalf("enrollments = %v, %v", first, second)
	}
	for range 2 {
		if a := d.send(old); a.cert == nil || !a.cert.Equal(second.cert) {
			t.Fatalf("the old request = %v", a)
		}
	}
	if n := w.count("SELECT count(*) FROM versions"); n != 2 {
		t.Fatalf("%d certificates", n)
	}
}

func TestAnOldESTRequestGetsTheNewerCertificate(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 60, store.EnvLab)
	p := w.estProfile("Switches", nil)
	d := w.estDevice(p, "switch.example.test")
	spent, _ := w.secret(p, 1, "switch.example.test")
	old := d.csr("")
	if a := d.send(d.client(), "simpleenroll", spent, old); a.cert == nil {
		t.Fatalf("simpleenroll = %d %s", a.status, a.text)
	}
	w.clk.Advance(31 * day)
	open, _ := w.secret(p, 5)
	second := d.enroll(open)
	if second.cert == nil {
		t.Fatalf("the second simpleenroll = %d %s", second.status, second.text)
	}
	if a := d.send(d.client(), "simpleenroll", open, old); a.cert == nil || !a.cert.Equal(second.cert) {
		t.Fatalf("the old request = %d %s", a.status, a.text)
	}
	// The spent secret did not authorize the newer certificate.
	d.want(d.send(d.client(), "simpleenroll", spent, old), http.StatusUnauthorized, causeChallengeUsed)
	if n := w.count("SELECT count(*) FROM versions"); n != 2 {
		t.Fatalf("%d certificates", n)
	}
}

// Two nodes of a cluster have the same names, and one server can have a
// certificate for each kind of key.
func TestDevicesThatShareTheirNamesRenew(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 25, store.EnvLab, nil)
	p, challenge := w.profile("Nodes", AuthStatic, func(in *ProfileInput) { in.RenewalDays = 29 })
	a, first := w.known(p, 1, challenge, "cluster.example.test")
	b := w.device(p, 2, challenge, "cluster.example.test")
	b.id = "second node"
	second := b.enroll()
	w.clk.Advance(2 * day)
	for i, d := range []*client{a, b} {
		d.renewal([]*x509.Certificate{first, second.cert}[i], 3+i)
		d.id, d.challenge = fmt.Sprint("renewal ", i), ""
		if r := d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})); r.status != wire.SUCCESS {
			t.Fatalf("node %d renews with %v", i, r)
		}
	}
}

func TestAServerRenewsItsCertificatesForBothKinds(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 25, store.EnvLab)
	p := w.estProfile("Web servers", func(in *ProfileInput) { in.RenewalDays = 29 })
	secret, _ := w.secret(p, 2)
	curve, classic := w.estDevice(p, "web.example.test"), w.estDevice(p, "web.example.test")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	w.ok(err)
	classic.key = key
	for _, d := range []*estDevice{curve, classic} {
		a := d.enroll(secret)
		if a.cert == nil {
			t.Fatalf("simpleenroll = %d %s", a.status, a.text)
		}
		d.use(a.cert)
	}
	w.clk.Advance(2 * day)
	for _, d := range []*estDevice{curve, classic} {
		if a := d.reenroll(); a.cert == nil {
			t.Fatalf("simplereenroll = %d %s", a.status, a.text)
		}
	}
}

// The administrator tidies up after a renewal of a device that keeps its key.
func TestSupersededLeavesTheKeyOfTheDevice(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 25, store.EnvLab, nil)
	p, challenge := w.profile("Servers", AuthStatic, func(in *ProfileInput) { in.RenewalDays = 29 })
	d, first := w.known(p, 1, challenge, "server.example.test")
	d.challenge = ""
	next := func(cert *x509.Certificate) answer {
		w.clk.Advance(2 * day)
		d.signer = cert
		return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{}))
	}
	second := next(first)
	w.revokeFor(w.version(first).ID, 4)
	third := next(second.cert)
	if third.cert == nil || third.cert.Equal(second.cert) {
		t.Fatalf("renewal after the old certificate was superseded = %v", third)
	}
	// The certificate itself is revoked all the same.
	w.revokeFor(w.version(third.cert).ID, 4)
	d.wantRefusal(next(third.cert), wire.BadRequest, causeRevoked)

	// Any other reason ends the use of the key.
	e, lost := w.known(p, 2, challenge, "lost.example.test")
	e.challenge = ""
	w.clk.Advance(2 * day)
	after := e.send(e.message(wire.RenewalReq, e.csr(), wrapping{}))
	w.revokeFor(w.version(lost).ID, 1)
	w.clk.Advance(2 * day)
	e.signer = after.cert
	e.wantRefusal(e.send(e.message(wire.RenewalReq, e.csr(), wrapping{})), wire.BadRequest, causeRevoked)
}

// Many clients sign every message with the certificate they have. With a valid
// challenge the request is an enrollment, whatever became of that certificate.
func TestAChallengeEnrollsWithAnOldCertificate(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 5, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, nil)
	d, first := w.known(p, 1, challenge, "printer.example.test")
	anew := func(what string, slot int) {
		t.Helper()
		e := *d
		e.renewal(first, slot)
		e.signerKey = deviceKey(t, 1)
		e.id, e.challenge = what, "wrong"
		if a := e.enroll(); a.status != wire.FAILURE {
			t.Fatalf("%s, with a wrong challenge: %v", what, a)
		}
		e.challenge = challenge
		raw := e.message(wire.PKCSReq, e.csr(), wrapping{})
		a := e.send(raw)
		if a.cert == nil || !e.key.PublicKey.Equal(a.cert.PublicKey) {
			t.Fatalf("%s: %v", what, a)
		}
		if b, c := e.send(raw), e.poll(); b.cert == nil || !b.cert.Equal(a.cert) || c.cert == nil || !c.cert.Equal(a.cert) {
			t.Fatalf("%s, repeated: %v, poll %v", what, b, c)
		}
	}
	anew("too early", 2)
	w.clk.Advance(25 * day)
	r := *d
	r.renewal(first, 3)
	r.id, r.challenge = "renewal", ""
	if a := r.send(r.message(wire.RenewalReq, r.csr(), wrapping{})); a.status != wire.SUCCESS {
		t.Fatalf("renewal = %v", a)
	}
	anew("replaced", 4)
	w.clk.Advance(6 * day)
	anew("expired", 5)

	// A revoked key authorizes nothing, whatever the request carries.
	w.revoke(w.version(first).ID)
	d.renewal(first, 6)
	d.id = "revoked"
	d.wantRefusal(d.enroll(), wire.BadRequest, causeRevoked)
}

// A one-time challenge is a decision of an administrator about this device. It
// leads to a new certificate even if the device keeps its key and has a valid
// one, and to no more than one.
func TestANewChallengeGivesANewCertificate(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 25, store.EnvLab, nil)
	const name = "printer.example.test"
	p, _ := w.profile("Printers", AuthOneTime, func(in *ProfileInput) { in.RenewalDays = 29 })
	create := func() string {
		_, secret, err := w.s.CreateChallenge(w.ctx, "admin", p.ID, []string{name}, 1, 0)
		w.ok(err)
		return string(secret.Reveal())
	}
	d := w.device(p, 1, create(), name)
	last := d.enroll()
	step := func(what string) {
		t.Helper()
		d.challenge = create()
		raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
		a := d.send(raw)
		if a.cert == nil || a.cert.Equal(last.cert) {
			t.Fatalf("%s: %v", what, a)
		}
		if b := d.send(raw); b.cert == nil || !b.cert.Equal(a.cert) {
			t.Fatalf("%s, repeated: %v", what, b)
		}
		last = a
	}
	step("signed by the device itself")
	d.signer = last.cert
	step("signed by a certificate that is not due")
	w.clk.Advance(2 * day)
	d.signer = last.cert
	step("signed by a certificate that is due")
	if open := w.count("SELECT count(*) FROM scep_challenges WHERE used_ms IS NULL"); open != 0 {
		t.Fatalf("%d challenges are still open", open)
	}
	// The spent challenge stays in the request of many clients.
	w.clk.Advance(2 * day)
	d.signer = last.cert
	if a := d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})); a.cert == nil || a.cert.Equal(last.cert) {
		t.Fatalf("the ordinary renewal = %v", a)
	}
}

func TestANewSecretGivesANewCertificate(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 5, store.EnvLab)
	p := w.estProfile("Switches", nil)
	d := w.estDevice(p, "switch.example.test")
	shared, _ := w.secret(p, 5)
	fresh, _ := w.secret(p, 5)
	first, again := d.enroll(shared), d.enroll(shared)
	second, repeated := d.enroll(fresh), d.enroll(fresh)
	if first.cert == nil || again.cert == nil || !again.cert.Equal(first.cert) {
		t.Fatalf("one secret = %d, %d", first.status, again.status)
	}
	if second.cert == nil || second.cert.Equal(first.cert) || repeated.cert == nil || !repeated.cert.Equal(second.cert) {
		t.Fatalf("a new secret = %d, %d", second.status, repeated.status)
	}
}

// Intune decides about each challenge, so a new one that it accepts counts even
// before the renewal window.
func TestANewIntuneChallengeGivesANewCertificate(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 5)
	const name = "laptop.example.test"
	service.Issue("first", name)
	d, first := w.known(p, 1, "first", name)
	d.id = "txn-" + name
	d.challenge = "invented"
	d.wantRefusal(d.enroll(), wire.BadRequest, "intune:ChallengeDecryptionError")
	service.Issue("second", name)
	d.challenge = "second"
	second := d.enroll()
	if second.cert == nil || second.cert.Equal(first) {
		t.Fatalf("a new challenge = %v", second)
	}
	calls := service.Calls(validated)
	d.template.SignatureAlgorithm = x509.SHA512WithRSA // the same challenge in another request
	if a := d.enroll(); a.cert == nil || !a.cert.Equal(second.cert) || service.Calls(validated) != calls {
		t.Fatalf("the same challenge again = %v", a)
	}
}
