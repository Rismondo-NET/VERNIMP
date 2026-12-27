package scep

import (
	"crypto/x509"
	"encoding/asn1"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func withheldAs(reason string) func(*x509.Certificate, string, []byte) string {
	return func(*x509.Certificate, string, []byte) string { return reason }
}

// A renewal whose certificate is withheld ends there. It is not tried again as
// a new enrollment, and the profile stays stopped.
func TestAWithheldRenewalSignsOnce(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 26, store.EnvLab, nil)
	d := w.asking(p, service, 1, "first", identityRequest(deviceOne))
	first := d.enroll()
	if first.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", first)
	}
	w.clk.Advance(25 * 24 * time.Hour)
	checks := 0
	w.s.leafCheck = func(*x509.Certificate, string, []byte) string { checks++; return "usage" }
	d.renewal(first.cert, 2)
	d.id, d.challenge = "renewal", "second"
	service.Issue("second", w.mark(p)+"-"+deviceOne)
	raw := d.message(wire.RenewalReq, d.csr(), wrapping{})
	for range 2 {
		d.wantRefusal(d.send(raw), wire.BadRequest, causeDeviceID+":certificate:usage")
	}
	if n := w.count("SELECT count(*) FROM versions"); checks != 1 || n != 2 {
		t.Fatalf("%d certificates checked, %d stored", checks, n)
	}
	if w.count("SELECT count(*) FROM scep_requests WHERE state='refused' AND certificate_id IS NOT NULL") != 1 || w.load(p).Status != "stopped" {
		t.Fatalf("the withheld certificate is not recorded, or the profile goes on: %s", w.load(p).Status)
	}
}

// The refusal answers the request whose certificate was withheld, however often
// it comes. Once the cause is gone, a new challenge is decided anew, also for
// the same key and transaction.
func TestAWithheldRefusalAnswersOnlyItsRequest(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 0, store.EnvLab, nil)
	w.s.leafCheck = withheldAs("usage")
	d := w.asking(p, service, 1, "withheld", identityRequest(deviceOne))
	old := d.message(wire.PKCSReq, d.csr(), wrapping{})
	d.wantRefusal(d.send(old), wire.BadRequest, causeDeviceID+":certificate:usage")
	w.ok(w.s.Sweep(w.ctx))
	w.s.leafCheck = nil
	w.ok(w.s.Resume(w.ctx, "admin", p.ID))
	d.wantRefusal(d.send(old), wire.BadRequest, causeDeviceID+":certificate:usage")
	// The same challenge in a request with a new signature is a repetition too.
	d.template.ExtraExtensions = append(d.template.ExtraExtensions, extension(t, oidKeyUsage, asn1.BitString{Bytes: []byte{0x80}, BitLength: 1}))
	d.wantRefusal(d.enroll(), wire.BadRequest, causeDeviceID+":certificate:usage")
	if n := w.count("SELECT count(*) FROM versions"); n != 1 {
		t.Fatalf("%d certificates after the repetitions", n)
	}
	d.challenge = "new"
	service.Issue("new", w.mark(p)+"-"+deviceOne)
	if got := d.enroll(); got.status != wire.SUCCESS || got.cert.Subject.CommonName != deviceOne {
		t.Fatalf("with a new challenge: %+v", got)
	}
	if got := d.poll(); got.status != wire.SUCCESS {
		t.Fatalf("poll: %+v", got)
	}
}

// A key that was revoked as compromised is not certified again, also when its
// certificate never reached the device. Another reason says nothing against it.
func TestAWithheldKeyRevokedAsCompromisedStaysBlocked(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		reason int
		issued bool
	}{"key compromise": {1, false}, "superseded": {4, true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := devices(t, 0, store.EnvLab, nil)
			w.s.leafCheck = withheldAs("usage")
			d := w.asking(p, service, 1, "withheld", identityRequest(deviceOne))
			d.wantRefusal(d.enroll(), wire.BadRequest, causeDeviceID+":certificate:usage")
			var version string
			w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT id FROM versions").Scan(&version))
			w.revokeFor(version, c.reason)
			w.s.leafCheck = nil
			w.ok(w.s.Resume(w.ctx, "admin", p.ID))
			d.id, d.challenge = "new transaction", "new"
			service.Issue("new", w.mark(p)+"-"+deviceOne)
			if c.issued {
				if got := d.enroll(); got.status != wire.SUCCESS {
					t.Fatalf("answer = %+v", got)
				}
				return
			}
			d.wantRefusal(d.enroll(), wire.BadRequest, causeRevoked)
			if n := w.count("SELECT count(*) FROM versions"); n != 1 {
				t.Fatalf("%d certificates", n)
			}
		})
	}
}

// Turning a stopped profile off and on is no decision about the stop.
func TestOffAndOnKeepsTheStop(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 0, store.EnvLab, nil)
	w.s.leafCheck = withheldAs("usage")
	d := w.asking(p, service, 1, "withheld", identityRequest(deviceOne))
	d.wantRefusal(d.enroll(), wire.BadRequest, causeDeviceID+":certificate:usage")
	w.s.leafCheck = nil
	for _, enabled := range []bool{false, true} {
		_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings, Enabled: &enabled})
		w.ok(err)
	}
	if got := w.load(p); got.Status != "stopped" || w.count("SELECT count(*) FROM alerts WHERE condition=? AND state='open'", stopCondition) != 1 {
		t.Fatalf("status = %s, or the alert is gone", got.Status)
	}
	e := w.asking(p, service, 2, "next", identityRequest(deviceTwo))
	e.wantRefusal(e.enroll(), wire.BadRequest, causeDeviceID+":stopped")
	w.ok(w.s.Resume(w.ctx, "admin", p.ID))
	f := w.asking(p, service, 3, "after", identityRequest(deviceTwo))
	if got := f.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("after going on: %+v", got)
	}
}
