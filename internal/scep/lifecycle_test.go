package scep

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (w *world) revoke(version string) {
	w.t.Helper()
	w.revokeFor(version, 1)
}

func (w *world) revokeFor(version string, reason int) {
	w.t.Helper()
	target, err := store.GetIssuingRevocationTarget(w.ctx, w.s.db(), version)
	w.ok(err)
	w.ok(store.RecordIssuingRevocation(w.ctx, w.s.db(), store.IssuingRevocation{IssuingRevocationTarget: target, ReasonCode: reason, Revoked: w.clk.Now()}))
}

func (w *world) version(cert *x509.Certificate) store.Version {
	w.t.Helper()
	var id string
	w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT id FROM versions WHERE serial=?", cert.SerialNumber.Text(16)).Scan(&id))
	v, err := store.GetVersion(w.ctx, w.s.db(), id)
	w.ok(err)
	return v
}

func (d *client) renewal(cert *x509.Certificate, slot int) {
	d.signer, d.signerKey = cert, d.key
	d.key = deviceKey(d.w.t, slot)
}

func TestRenewalWithTheExistingCertificate(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 100, store.EnvLab, func(p *issuingca.Policy) { p.LeafValidityDays = 200 })
	p, challenge := w.profile("Renewals", AuthStatic, func(in *ProfileInput) { in.ValidityDays, in.RenewalDays = 200, 190 })
	d := w.device(p, 1, challenge, "device.example.test")
	first := d.enroll()
	if first.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", first)
	}
	send := func() answer { return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})) }
	d.challenge, d.id = "", "renewal-1"
	d.renewal(first.cert, 2)
	d.wantRefusal(send(), wire.BadTime, causeTooEarly)
	w.clk.Advance(11 * 24 * time.Hour)
	d.template.DNSNames = []string{"device.example.test", "admin.example.test"}
	d.wantRefusal(send(), wire.BadRequest, causeRenewalName)
	d.template.DNSNames = []string{"device.example.test"}
	second := send()
	if second.status != wire.SUCCESS || second.cert.Equal(first.cert) || !d.key.PublicKey.Equal(second.cert.PublicKey) {
		t.Fatalf("renewal = %+v", second)
	}
	if again := send(); again.cert == nil || !again.cert.Equal(second.cert) {
		t.Fatal("a repeated renewal was issued again")
	}
	if w.version(first.cert).CertificateID != w.version(second.cert).CertificateID {
		t.Fatal("a renewal must become a version of the same certificate")
	}
	// A device that keeps its key and transaction ID renews too.
	w.clk.Advance(11 * 24 * time.Hour)
	d.renewal(second.cert, 2)
	third := send()
	if third.status != wire.SUCCESS || third.cert.Equal(second.cert) {
		t.Fatalf("renewal with the same key = %+v", third)
	}
	if again := send(); again.cert == nil || !again.cert.Equal(third.cert) {
		t.Fatal("the renewal with the same key was issued again")
	}

	w.revoke(w.version(third.cert).ID)
	w.clk.Advance(11 * 24 * time.Hour)
	d.renewal(third.cert, 3)
	d.id = "renewal-3"
	d.wantRefusal(send(), wire.BadRequest, causeRevoked)
	// The revoked key is not certified again, not even with a valid challenge.
	back := w.device(p, 2, challenge, "device.example.test")
	back.id = "after revocation"
	back.wantRefusal(back.enroll(), wire.BadRequest, causeRevoked)

	e := w.device(p, 4, challenge, "late.example.test")
	late := e.enroll()
	w.clk.Advance(201 * 24 * time.Hour)
	e.renewal(late.cert, 5)
	e.id, e.challenge = "too late", ""
	e.wantRefusal(e.send(e.message(wire.RenewalReq, e.csr(), wrapping{})), wire.BadCertID, causeExpired)
	// After expiry the device enrolls again with the challenge and its old key.
	e.key = deviceKey(t, 4)
	e.self()
	e.id, e.challenge = "txn-late.example.test", "wrong"
	e.wantRefusal(e.enroll(), wire.BadRequest, causeChallenge)
	e.challenge = challenge
	if a := e.enroll(); a.status != wire.SUCCESS || a.cert.Equal(late.cert) {
		t.Fatalf("new enrollment after expiry = %+v", a)
	}
}

func TestRetentionForgetsNamesAndKeepsTheProtection(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 100, store.EnvLab, func(p *issuingca.Policy) { p.LeafValidityDays = 200 })
	p, challenge := w.profile("Retention", AuthStatic, func(in *ProfileInput) { in.ValidityDays, in.RenewalDays = 200, 190 })
	d := w.device(p, 1, challenge, "device.example.test")
	first := d.enroll()
	bad := w.device(p, 4, challenge, "revoked.example.test")
	revoked := bad.enroll()
	w.revoke(w.version(revoked.cert).ID)
	w.clk.Advance(150 * 24 * time.Hour)
	renewed := *d
	renewed.challenge, renewed.id = "", "renewal"
	renewed.renewal(first.cert, 2)
	second := renewed.send(renewed.message(wire.RenewalReq, renewed.csr(), wrapping{}))
	if first.status != wire.SUCCESS || second.status != wire.SUCCESS {
		t.Fatalf("answers = %+v, %+v", first, second)
	}
	w.clk.Advance(60 * 24 * time.Hour)
	old, blocked := w.version(first.cert), w.version(revoked.cert)
	holds, err := retention.RecordHolds(w.ctx, w.s.db(), adapters.NewRegistry(), []string{old.ID, blocked.ID})
	w.ok(err)
	if holds[old.ID] != "" || holds[blocked.ID] == "" {
		t.Fatalf("holds = %v", holds)
	}
	expired, err := retention.ExpiredVersions(w.ctx, w.s.db(), old.CertificateID, w.clk.Now())
	w.ok(err)
	if len(expired) != 1 || expired[0].ID != old.ID {
		t.Fatalf("expired = %+v", expired)
	}
	w.ok(w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		_, err := retention.DeleteRecord(w.ctx, tx, expired[0], "")
		return err
	}))

	list, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	n := slices.IndexFunc(list, func(r Request) bool { return r.State == stateDeleted })
	if n < 0 || len(list[n].Names) != 0 || list[n].VersionID != "" || list[n].NotAfter != nil {
		t.Fatalf("requests = %+v", list)
	}
	// Polling finds no certificate, and the same message needs a new authorization.
	if got := d.send(d.message(wire.CertPoll, []byte{0x30, 0x00}, wrapping{})); got.status != wire.FAILURE || got.info != wire.BadCertID {
		t.Fatalf("poll = %+v", got)
	}
	d.challenge = "wrong"
	d.wantRefusal(d.enroll(), wire.BadRequest, causeChallenge)
	d.challenge = challenge
	again := d.enroll()
	if again.status != wire.SUCCESS || again.cert.Equal(first.cert) {
		t.Fatalf("new enrollment = %+v", again)
	}
	if repeated := d.enroll(); repeated.cert == nil || !repeated.cert.Equal(again.cert) {
		t.Fatal("the repeated enrollment was issued again")
	}
	bad.id = "after revocation"
	bad.wantRefusal(bad.enroll(), wire.BadRequest, causeRevoked)
}

func TestRenewalCanBeSwitchedOffAndStaysInItsProfile(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 26, store.EnvLab, nil)
	p, challenge := w.profile("Source", AuthStatic, func(in *ProfileInput) { in.AllowRenewal = false })
	d := w.device(p, 1, challenge, "device.example.test")
	first := d.enroll()
	w.clk.Advance(25 * 24 * time.Hour)
	d.renewal(first.cert, 2)
	d.id, d.challenge = "renewal", ""
	d.wantRefusal(d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})), wire.BadRequest, causeRenewalOff)
	other, _ := w.profile("Target", AuthStatic, nil)
	d.profile, d.ra = other, w.caCerts(other)
	d.wantRefusal(d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})), wire.BadCertID, causeUnknownSigner)
}

func TestManualApproval(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Manual", AuthManual, nil)
	d := w.device(p, 1, "typed by somebody", "device.example.test")
	if a := d.enroll(); a.status != wire.PENDING {
		t.Fatalf("answer = %+v", a)
	}
	if a := d.enroll(); a.status != wire.PENDING {
		t.Fatalf("repeated request = %+v", a)
	}
	poll := func(d *client) answer { return d.send(d.message(wire.CertPoll, []byte{0x30, 0x00}, wrapping{})) }
	if a := poll(d); a.status != wire.PENDING {
		t.Fatalf("poll = %+v", a)
	}
	list, err := w.s.Requests(w.ctx, p.ID)
	if err != nil || len(list) != 1 || list[0].State != statePending || w.count("SELECT count(*) FROM versions") != 0 {
		t.Fatalf("history = %+v, %v", list, err)
	}
	if n := w.count("SELECT count(*) FROM scep_requests WHERE instr(material,'typed')>0 OR instr(material,'dHlwZW')>0"); n != 0 {
		t.Fatal("the challenge password of a waiting request was stored")
	}
	// Another key cannot collect or observe the request.
	thief := w.device(p, 2, "", "device.example.test")
	if a := poll(thief); a.status != wire.FAILURE || a.info != wire.BadCertID {
		t.Fatalf("poll with another key = %+v", a)
	}
	w.ok(w.s.Approve(w.ctx, "admin", p.ID, list[0].ID))
	w.ok(w.s.Approve(w.ctx, "admin", p.ID, list[0].ID))
	a := poll(d)
	if a.status != wire.SUCCESS || w.count("SELECT count(*) FROM versions") != 1 {
		t.Fatalf("poll after approval = %+v", a)
	}
	if b := d.enroll(); b.cert == nil || !b.cert.Equal(a.cert) {
		t.Fatal("the repeated request got another certificate")
	}
	if err := w.s.Deny(w.ctx, "admin", p.ID, list[0].ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("denying an issued request: %v", err)
	}

	no := w.device(p, 3, "", "denied.example.test")
	no.enroll()
	list, err = w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	w.ok(w.s.Deny(w.ctx, "admin", p.ID, list[0].ID))
	no.wantRefusal(no.enroll(), wire.BadRequest, causeDenied)
	// The profile changed while a request waited.
	wait := w.device(p, 4, "", "waiting.example.test")
	wait.enroll()
	list, err = w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	in := ProfileInput{Name: p.Name, Settings: p.Settings}
	in.Names.DNS = []string{"*.other.example.test"}
	if _, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Approve(w.ctx, "admin", p.ID, list[0].ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("approval outside the current policy: %v", err)
	}
	w.clk.Advance(8 * 24 * time.Hour)
	w.ok(w.s.Sweep(w.ctx))
	if n := w.count("SELECT count(*) FROM scep_requests WHERE state='pending' OR (state IN ('refused','denied') AND material IS NOT NULL)"); n != 0 {
		t.Fatalf("%d abandoned requests are still open", n)
	}
	other, _ := w.profile("Elsewhere", AuthManual, nil)
	if err := w.s.Approve(w.ctx, "admin", other.ID, list[0].ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("approval through another profile: %v", err)
	}
}

func TestGetCertReturnsOwnCertificateOnly(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Lookup", AuthStatic, nil)
	d := w.device(p, 1, challenge, "device.example.test")
	cert := d.enroll().cert
	query := func(serial *big.Int) []byte {
		der, err := asn1.Marshal(struct {
			Issuer asn1.RawValue
			Serial *big.Int
		}{asn1.RawValue{FullBytes: cert.RawIssuer}, serial})
		w.ok(err)
		return der
	}
	if a := d.send(d.message(wire.GetCert, query(cert.SerialNumber), wrapping{})); a.cert == nil || !a.cert.Equal(cert) {
		t.Fatalf("GetCert = %+v", a)
	}
	if a := d.send(d.message(wire.GetCert, query(big.NewInt(7)), wrapping{})); a.info != wire.BadCertID {
		t.Fatalf("unknown serial = %+v", a)
	}
	other := w.device(p, 2, challenge, "other.example.test")
	if a := other.send(other.message(wire.GetCert, query(cert.SerialNumber), wrapping{})); a.info != wire.BadCertID {
		t.Fatalf("GetCert with another key = %+v", a)
	}
}

// userSAN is a subject alternative name extension with a user principal name.
func userSAN(t *testing.T, upn string) pkix.Extension {
	t.Helper()
	type other struct {
		Type  asn1.ObjectIdentifier
		Value string `asn1:"explicit,tag:0,utf8"`
	}
	der, err := asn1.Marshal(struct {
		Name other `asn1:"tag:0"`
	}{other{oidUPN, upn}})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidSAN, Value: der}
}

func TestUserAndDeviceIdentities(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Users", AuthStatic, func(in *ProfileInput) {
		in.Names = Names{CommonNames: []string{"*"}, UPNSuffixes: []string{"example.test"}, EmailDomains: []string{"example.test"},
			URIPrefixes: []string{"urn:device:"}, IPRanges: []string{"192.0.2.0/24"}, DNS: []string{"host.example.test"}}
		in.ExtendedUsage = []string{"client_auth"}
	})
	user := w.device(p, 1, challenge, "Alex Example")
	user.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example"}, ExtraExtensions: []pkix.Extension{userSAN(t, "alex@example.test")}}
	a := user.enroll()
	if a.status != wire.SUCCESS || !slices.Equal(a.cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) {
		t.Fatalf("user certificate = %+v", a)
	}
	i := slices.IndexFunc(a.cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidSAN) })
	if i < 0 || !slices.Equal(a.cert.Extensions[i].Value, userSAN(t, "alex@example.test").Value) {
		t.Fatal("the user principal name is missing in the certificate")
	}
	c, err := store.GetCertificate(w.ctx, w.s.db(), w.version(a.cert).CertificateID)
	if err != nil || !slices.Equal(c.Names, []string{"alex@example.test"}) || c.Identity == nil || c.Identity.CommonName != "Alex Example" || !c.Paused {
		t.Fatalf("inventory = %+v, %v", c, err)
	}
	foreign := w.device(p, 2, challenge, "Alex Example")
	foreign.id = "foreign"
	foreign.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example"}, ExtraExtensions: []pkix.Extension{userSAN(t, "alex@example.invalid")}}
	foreign.wantRefusal(foreign.enroll(), wire.BadRequest, causeName)

	uri, err := url.Parse("urn:device:42")
	w.ok(err)
	mixed := w.device(p, 3, challenge, "Device 42")
	mixed.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "Device 42"}, URIs: []*url.URL{uri}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 9)}, EmailAddresses: []string{"box@example.test"}}
	if b := mixed.enroll(); b.status != wire.SUCCESS || len(b.cert.URIs) != 1 || len(b.cert.IPAddresses) != 1 || len(b.cert.EmailAddresses) != 1 {
		t.Fatalf("mixed names = %+v", b)
	}
	// Only a common name: a DNS name becomes an alternative name as well.
	plain := w.device(p, 4, challenge, "host.example.test")
	plain.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "host.example.test"}}
	if b := plain.enroll(); b.status != wire.SUCCESS || !slices.Equal(b.cert.DNSNames, []string{"host.example.test"}) {
		t.Fatalf("common name only = %+v", b)
	}
}

func TestIssuingCAStaysTheOuterLimit(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, func(p *issuingca.Policy) {
		p.AllowedNamePatterns = []string{"*.example.test"}
		p.PermittedDNSDomains = []string{"example.test"}
		p.LeafValidityDays = 40
	})
	for name, change := range map[string]func(*ProfileInput){
		"validity":     func(in *ProfileInput) { in.ValidityDays = 41 },
		"common names": func(*ProfileInput) {},
		"email field":  func(in *ProfileInput) { in.Names.Subject = map[string][]string{"EMAILADDRESS": {"*"}} },
		"no names":     func(in *ProfileInput) { in.Names = Names{} },
		"static key":   func(in *ProfileInput) { in.KeyTypes = []string{"ecdsa-p256"} },
		"usage":        func(in *ProfileInput) { in.ExtendedUsage = []string{"code_signing"} },
		"other CA":     func(in *ProfileInput) { in.CAID = "missing" },
	} {
		in := ProfileInput{Name: name, CAID: w.ca, Settings: Settings{Authorization: AuthStatic, ValidityDays: 30, Names: Names{DNS: []string{"*.example.test"}, CommonNames: []string{"Printer *"}}}}
		if name != "common names" {
			in.Names.CommonNames = nil
		}
		change(&in)
		if _, _, err := w.s.CreateProfile(w.ctx, "admin", in); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	p, challenge := w.profile("Wide", AuthStatic, func(in *ProfileInput) { in.Names = Names{DNS: []string{"*.example.test", "*.example.invalid"}} })
	d := w.device(p, 1, challenge, "host.example.invalid")
	d.wantRefusal(d.enroll(), wire.BadRequest, causeIssuer)
	if n := w.count("SELECT (SELECT count(*) FROM versions)+(SELECT count(*) FROM certificates)"); n != 0 {
		t.Fatal("a refused issuance left rows behind")
	}
}

func TestRegistrationAuthorityRenewal(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 345, store.EnvLab, func(p *issuingca.Policy) { p.CAValidityDays = 3000 })
	p, challenge := w.profile("Long lived", AuthStatic, nil)
	d := w.device(p, 1, challenge, "device.example.test")
	old := d.ra[0]
	w.clk.Advance(340 * 24 * time.Hour)
	w.ok(w.s.Sweep(w.ctx))
	fresh := w.caCerts(p)
	if fresh[0].Equal(old) || fresh[0].CheckSignatureFrom(fresh[1]) != nil || !fresh[0].NotAfter.After(old.NotAfter) {
		t.Fatal("the registration authority was not renewed")
	}
	// A device that cached the previous certificate still gets through.
	d.self()
	if a := d.enroll(); a.status != wire.SUCCESS {
		t.Fatalf("request for the previous registration authority = %+v", a)
	}
	w.clk.Advance(26 * 24 * time.Hour)
	w.ok(w.s.Sweep(w.ctx))
	if keys, secrets := w.count("SELECT count(*) FROM scep_credentials WHERE kind='ra'"), w.count("SELECT count(*) FROM secrets WHERE purpose=?", purposeRA); keys != 1 || secrets != 1 {
		t.Fatalf("%d credentials and %d keys remain", keys, secrets)
	}
}

// The list of a former CA certificate is signed until the registration
// authority that it signed ends, also after its renewal and without any device.
func TestRegistrationAuthorityKeepsTheRevocationList(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 800, store.EnvLab, func(p *issuingca.Policy) { p.CAValidityDays = 3000 })
	p, _ := w.profile("No device", AuthStatic, nil)
	w.clk.Advance(340 * 24 * time.Hour)
	w.ok(w.s.Sweep(w.ctx))
	renewed := w.caCerts(p)[0]
	policy, err := w.s.ca.Policy(w.ctx, w.ca)
	w.ok(err)
	key, err := w.s.ca.PrepareCAKey(policy.KeyPolicy)
	w.ok(err)
	w.ok(w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		_, err := w.s.ca.Renew(w.ctx, tx, w.ca, issuingca.Renewal{ExpectedGeneration: 1}, key, func() error { return nil })
		return err
	}))
	number := func() int {
		w.t.Helper()
		w.ok(w.s.ca.RefreshCRLs(w.ctx))
		return w.count("SELECT crl_number FROM issuing_ca_generations WHERE id=?", w.ca+"-g1")
	}
	first := number()
	w.clk.Set(renewed.NotAfter.Add(-time.Hour))
	last := number()
	if last <= first {
		t.Fatal("the list ended while the certificate was valid")
	}
	w.clk.Set(renewed.NotAfter.Add(6 * 24 * time.Hour))
	if number() != last {
		t.Fatal("the list goes on although every certificate has ended")
	}
	if served := w.count("SELECT count(*) FROM issuing_ca_generations WHERE id=? AND active=0 AND serve_until_ms>?", w.ca+"-g1", store.Ms(w.clk.Now())); served != 1 {
		t.Fatal("the last list is not served until it ends")
	}
}

func TestDeleteOnlyUnusedProfiles(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Used", AuthStatic, nil)
	unused, _ := w.profile("Unused", AuthStatic, nil)
	d := w.device(p, 1, challenge, "device.example.test")
	d.enroll()
	if err := w.s.DeleteProfile(w.ctx, "admin", p.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("deleting a used profile: %v", err)
	}
	w.ok(w.s.DeleteProfile(w.ctx, "admin", unused.ID))
	if n := w.count("SELECT count(*) FROM secrets WHERE purpose IN (?,?)", purposeRA, purposeChallenge); n != 2 {
		t.Fatalf("%d secrets remain", n)
	}
	w.ok(w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error { _, err := w.s.ca.Audit.Verify(w.ctx); return err }))
}

// F139: a device shows badTime both for a renewal that comes too early and for
// a wrong clock. The server says which one it was, and when renewal opens.
func TestEarlyRenewalIsToldApartFromAWrongClock(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 100, store.EnvLab, func(p *issuingca.Policy) { p.LeafValidityDays = 200 })
	p, challenge := w.profile("Early", AuthStatic, func(in *ProfileInput) { in.ValidityDays, in.RenewalDays = 200, 190 })
	d := w.device(p, 1, challenge, "early.example.test")
	first := d.enroll()
	if first.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", first)
	}
	d.challenge, d.id = "", "renewal-early"
	d.renewal(first.cert, 2)
	if a := d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})); a.status != wire.FAILURE || a.info != wire.BadTime || a.cert != nil {
		t.Fatalf("early renewal = %+v", a)
	}
	list, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	opens := first.cert.NotAfter.Add(-190 * 24 * time.Hour).UTC().Format("2 January 2006")
	var early *Request
	for i := range list {
		if list[i].Renewal && list[i].State != "issued" {
			early = &list[i]
		}
	}
	if early == nil || early.Cause != causeTooEarly || early.CertificateID != "" || !strings.Contains(early.Message, opens) || !strings.Contains(early.Message, "badTime") || !strings.Contains(early.Message, "not the cause") {
		t.Fatalf("early renewal = %+v, want the date %s", early, opens)
	}
	if clock := causeText(causeClock); !strings.Contains(clock, "badTime") || !strings.Contains(clock, "clock of the device") {
		t.Errorf("clock = %q", clock)
	}
}
