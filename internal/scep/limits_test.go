package scep

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Revoking the certificate a device uses now has to stop the device, although
// the certificate before it is still valid and inside its renewal window.
func TestAReplacedCertificateDoesNotRenewAgain(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 26, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, nil)
	d := w.device(p, 1, challenge, "device.example.test")
	first := d.enroll()
	twin := w.device(p, 4, challenge, "twin.example.test")
	twinFirst := twin.enroll()
	w.clk.Advance(25 * 24 * time.Hour)
	renew := func(d *client, cert *x509.Certificate, signer, key int, id, challenge string) answer {
		d.signer, d.signerKey = cert, deviceKey(t, signer)
		d.key, d.id, d.challenge = deviceKey(t, key), id, challenge
		return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{}))
	}
	second := renew(d, first.cert, 1, 2, "renewal", "")
	if second.status != wire.SUCCESS {
		t.Fatalf("renewal = %+v", second)
	}
	// The reply was lost, and the device asks for the same key in a new way.
	if again := renew(d, first.cert, 1, 2, "renewal again", "other request"); again.cert == nil || !again.cert.Equal(second.cert) {
		t.Fatalf("the same key got %+v", again)
	}
	d.wantRefusal(renew(d, first.cert, 1, 3, "another key", ""), wire.BadRequest, causeReplaced)
	w.revoke(w.version(second.cert).ID)
	d.wantRefusal(renew(d, first.cert, 1, 3, "after the revocation", ""), wire.BadRequest, causeReplaced)

	// With the challenge the device comes back, and it renews like any other.
	back := w.device(p, 3, challenge, "device.example.test")
	back.id = "back"
	third := back.enroll()
	if third.status != wire.SUCCESS || w.version(third.cert).CertificateID != w.version(first.cert).CertificateID {
		t.Fatalf("new enrollment = %+v", third)
	}
	w.clk.Advance(21 * 24 * time.Hour)
	if a := renew(back, third.cert, 3, 5, "renewal of the new one", ""); a.status != wire.SUCCESS {
		t.Fatalf("renewal after a new enrollment = %+v", a)
	}

	// Requests at the same time do not get one certificate each.
	w.clk.StepBack(21 * 24 * time.Hour)
	twin.challenge = ""
	var raw [][]byte
	for i := range 4 {
		twin.signer, twin.signerKey = twinFirst.cert, deviceKey(t, 4)
		twin.key, twin.id = deviceKey(t, 10+i), fmt.Sprint("parallel ", i)
		raw = append(raw, twin.message(wire.RenewalReq, twin.csr(), wrapping{}))
	}
	before := w.count("SELECT count(*) FROM versions")
	var wg sync.WaitGroup
	for _, m := range raw {
		wg.Go(func() {
			resp, err := w.http.Client().Post(p.URL+"?operation=PKIOperation", pkiType, bytes.NewReader(m))
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		})
	}
	wg.Wait()
	if n := w.count("SELECT count(*) FROM versions") - before; n != 1 {
		t.Fatalf("%d certificates replace the same one", n)
	}
}

// The key of the signing certificate counts too, not only the requested one.
func TestTheHolderOfARevokedKeyDoesNotRenew(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 26, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, nil)
	d := w.device(p, 1, challenge, "one.example.test")
	first := d.enroll()
	other := w.device(p, 1, challenge, "two.example.test")
	second := other.enroll()
	if first.cert == nil || second.cert == nil {
		t.Fatal("one key could not enroll two names")
	}
	w.revoke(w.version(second.cert).ID)
	w.clk.Advance(25 * 24 * time.Hour)
	d.renewal(first.cert, 2)
	d.id = "renewal"
	d.wantRefusal(d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})), wire.BadRequest, causeRevoked)
}

// A device that lost its certificate enrolls again, which is no renewal. Revoking
// the certificate it has now must stop every older one of the same identity.
func TestAnOlderCertificateStopsWithTheNewestOne(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 26, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, func(in *ProfileInput) { in.RenewalDays = 30 })
	names := []string{"a.example.test", "b.example.test"}
	enroll := func(slot int, names ...string) (*client, *x509.Certificate) {
		t.Helper()
		d := w.device(p, slot, challenge, names...)
		d.template.Subject.CommonName, d.id = "a.example.test", fmt.Sprint("enrollment ", slot)
		a := d.enroll()
		if a.status != wire.SUCCESS {
			t.Fatalf("enrollment %d = %v", slot, a)
		}
		return d, a.cert
	}
	renew := func(d *client, cert *x509.Certificate, slot int) answer {
		t.Helper()
		d.renewal(cert, slot)
		d.challenge, d.id = "", fmt.Sprint("renewal ", slot)
		return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{}))
	}
	d, first := enroll(1, names...)
	second := renew(d, first, 2)
	if second.status != wire.SUCCESS {
		t.Fatalf("renewal = %v", second)
	}
	slices.Reverse(names) // still the same identity
	_, third := enroll(3, names...)
	w.revoke(w.version(third).ID)
	slices.Reverse(d.template.DNSNames)
	d.wantRefusal(renew(d, second.cert, 4), wire.BadRequest, causeRevoked)
	// Enrolled again after the revocation, the device renews.
	back, fourth := enroll(5, names...)
	if a := renew(back, fourth, 6); a.status != wire.SUCCESS {
		t.Fatalf("renewal after a new enrollment = %v", a)
	}
}

// Many clients derive the transaction ID from the key. A second name under the
// same key then has the same ID, and must neither block nor multiply a renewal.
func TestTwoNamesUnderOneKeyRenewOnceEach(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 26, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, func(in *ProfileInput) { in.RenewalDays = 30 })
	d := w.device(p, 1, challenge, "one.example.test")
	d.id = "from the key"
	first := d.enroll()
	other := w.device(p, 1, challenge, "two.example.test")
	other.id = d.id
	if second := other.enroll(); first.status != wire.SUCCESS || second.status != wire.SUCCESS {
		t.Fatalf("enrollments = %v, %v", first, second)
	}
	d.renewal(first.cert, 1)
	d.challenge = ""
	raw := d.message(wire.RenewalReq, d.csr(), wrapping{})
	next := d.send(raw)
	if next.status != wire.SUCCESS || next.cert.Equal(first.cert) {
		t.Fatalf("renewal = %v", next)
	}
	for i := range 3 {
		if again := d.send(raw); again.cert == nil || !again.cert.Equal(next.cert) {
			t.Fatalf("the repeated renewal = %v", again)
		}
		d.id = fmt.Sprint("another ", i)
		raw = d.message(wire.RenewalReq, d.csr(), wrapping{})
	}
	d.renewal(first.cert, 2)
	d.id = "another key"
	d.wantRefusal(d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})), wire.BadRequest, causeReplaced)
	if n := w.count("SELECT count(*) FROM versions"); n != 3 {
		t.Fatalf("%d certificates", n)
	}
}

func TestApprovalChecksTheKeyAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Manual", AuthManual, nil)
	d := w.device(p, 1, "", "one.example.test")
	d.enroll()
	other := w.device(p, 1, "", "two.example.test")
	other.enroll()
	list, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	w.ok(w.s.Approve(w.ctx, "admin", p.ID, list[0].ID))
	var version string
	w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT version_id FROM scep_requests WHERE id=?", list[0].ID).Scan(&version))
	w.revoke(version)
	if err := w.s.Approve(w.ctx, "admin", p.ID, list[1].ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("approval for a revoked key: %v", err)
	}
}

func TestURIPrefixesEndAtAName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		prefix, uri string
		want        bool
	}{
		{"https://example.test", "https://example.test", true},
		{"https://example.test", "https://EXAMPLE.test/a/b", true},
		{"https://example.test", "https://example.test.evil.invalid/x", false},
		{"https://example.test", "https://example.test@evil.invalid/", false},
		{"https://example.test", "https://user@example.test/", false},
		{"https://example.test", "https://example.test:8443/", false},
		{"https://example.test:8443", "https://example.test:8443/a", true},
		{"https://example.test", "http://example.test/", false},
		{"https://example.test/printers", "https://example.test/printers", true},
		{"https://example.test/printers", "https://example.test/printers/7", true},
		{"https://example.test/printers/", "https://example.test/printers/7", true},
		{"https://example.test/printers", "https://example.test/printers-of-others", false},
		{"https://example.test/printers", "https://example.test/printers/../admin", false},
		{"https://example.test/printers", "https://example.test/printers/%2e%2e/admin", false},
		{"https://example.test/printers", "https://example.test/printers/..%2fadmin", false},
		{"https://example.test/printers", "https://example.test/printers%2f7", false},
		{"spiffe://corp.example", "spiffe://corp.example/device", true},
		{"spiffe://corp.example", "spiffe://corp.example.invalid/device", false},
		{"IntuneDeviceId://", "IntuneDeviceId://device-7", true},
		{"IntuneDeviceId://", "https://example.test", false},
		{"urn:device:", "urn:device:42", true},
		{"urn:device", "urn:device:42", true},
		{"urn:device", "urn:devices:42", false},
		{"urn:device:", "urn://device:42", false},
		{"tag:example.test,2022-09-14:sid:", "tag:example.test,2022-09-14:sid:S-1-5-21", true},
	} {
		if got := uriWithin(c.prefix, c.uri); got != c.want {
			t.Errorf("%s allows %s = %v", c.prefix, c.uri, got)
		}
	}
	for prefix, ok := range map[string]bool{"https://example.test/a": true, "IntuneDeviceId://": true, "urn:device:": true, "example.test": false,
		"https://user@example.test": false, "https://example.test?a=b": false, "https://example.test#a": false, "https://example.test/a/../b": false} {
		if err := (Names{URIPrefixes: []string{prefix}}).validate(); (err == nil) != ok {
			t.Errorf("prefix %s: %v", prefix, err)
		}
	}
}

func TestURIPrefixNamesAnIncompleteWindowsSID(t *testing.T) {
	t.Parallel()
	for _, prefix := range []string{sidURI + "S-1-5-21-1-2-3-", strings.ToUpper(sidURI) + "s-1-"} {
		err := (Names{URIPrefixes: []string{"urn:device:", prefix}}).validate()
		if err == nil || !strings.Contains(err.Error(), prefix) || !strings.Contains(err.Error(), "complete SID") {
			t.Errorf("prefix %s: %v", prefix, err)
		}
	}
	for _, prefix := range []string{sidURI, sidURI + "S-1-5-21-1-2-3-500", "urn:device:S-1-", "https://example.test/a-"} {
		if err := (Names{URIPrefixes: []string{prefix}}).validate(); err != nil {
			t.Errorf("prefix %s: %v", prefix, err)
		}
	}
}

func TestAddressesHaveOneAtSign(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]bool{"alex@example.test": true, "Alex.O'Neil+1@EXAMPLE.test": true, "@example.test": false, "example.test": false,
		"admin@evil.invalid@example.test": false, "admin @example.test": false, "admin\uff20evil.invalid@example.test": false, "<admin>@example.test": false, `"a"@example.test`: false,
		"alex@example.test.": false, "alex@evil.invalid": false} {
		if got := atDomain([]string{"example.test"}, value); got != want {
			t.Errorf("%s = %v", value, got)
		}
	}
}

// A device decides about its names, not about the bytes the CA signs.
func TestTheCertificateHoldsOnlyWhatWasChecked(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Users", AuthStatic, func(in *ProfileInput) {
		in.Names = Names{CommonNames: []string{"*"}, UPNSuffixes: []string{"example.test"}, DNS: []string{"*.example.test"}, URIPrefixes: []string{"urn:device:", "IntuneDeviceId://"}}
	})
	type smuggled struct {
		Type  asn1.ObjectIdentifier
		Value string `asn1:"explicit,tag:0,utf8"`
		Extra string `asn1:"utf8"`
	}
	type text struct {
		Type  asn1.ObjectIdentifier
		Value string `asn1:"explicit,tag:0,printable"`
	}
	for i, value := range []any{
		struct {
			Name smuggled `asn1:"tag:0"`
		}{smuggled{oidUPN, "alex@example.test", "more"}},
		struct {
			Name text `asn1:"tag:0"`
		}{text{oidUPN, "alex example.test"}},
	} {
		der, err := asn1.Marshal(value)
		w.ok(err)
		d := w.device(p, 1, challenge, "Alex")
		d.id = fmt.Sprint("smuggled ", i)
		d.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex"}, ExtraExtensions: []pkix.Extension{{Id: oidSAN, Value: der}}}
		d.wantRefusal(d.enroll(), wire.BadRequest, causeSAN)
	}

	for i, change := range []func(*x509.CertificateRequest){
		func(r *x509.CertificateRequest) {
			r.ExtraExtensions = []pkix.Extension{userSAN(t, "al\u200bex@example.test")}
		},
		func(r *x509.CertificateRequest) {
			r.ExtraExtensions = []pkix.Extension{userSAN(t, "\u202eal@example.test")}
		},
	} {
		d := w.device(p, 1, challenge, "Alex")
		d.id = fmt.Sprint("invisible ", i)
		d.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex"}}
		change(&d.template)
		d.wantRefusal(d.enroll(), wire.BadRequest, causeSAN)
	}
	hollow := w.device(p, 1, challenge, "Alex")
	hollow.id = "empty part of a subject"
	hollow.template = x509.CertificateRequest{RawSubject: []byte{0x30, 0x02, 0x31, 0x00}, DNSNames: []string{"pc.example.test"}}
	hollow.wantRefusal(hollow.enroll(), wire.BadRequest, causeSubject)

	// The old T61String type leaves the reader to guess the character set.
	name := []byte{0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x14, 0x04, 'A', 'l', 'e', 'x'}
	d := w.device(p, 2, challenge, "Alex")
	d.template = x509.CertificateRequest{RawSubject: name, DNSNames: []string{"PC.example.test"}, URIs: []*url.URL{{Scheme: "urn", Opaque: "device:7"}}}
	a := d.enroll()
	want, err := asn1.Marshal(pkix.Name{CommonName: "Alex"}.ToRDNSequence())
	w.ok(err)
	if a.status != wire.SUCCESS || !bytes.Equal(a.cert.RawSubject, want) || !slices.Equal(a.cert.DNSNames, []string{"pc.example.test"}) || len(a.cert.URIs) != 1 {
		t.Fatalf("answer = %+v", a)
	}

	// Programs compare the text of a URI, so its spelling stays.
	uri, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte("IntuneDeviceId://1234-5")}})
	w.ok(err)
	managed := w.device(p, 4, challenge, "Phone")
	managed.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "Phone"}, ExtraExtensions: []pkix.Extension{{Id: oidSAN, Value: uri}}}
	if c := managed.enroll(); c.status != wire.SUCCESS || !slices.ContainsFunc(c.cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidSAN) && bytes.Equal(e.Value, uri) }) {
		t.Fatalf("a device ID = %v", c)
	}

	// Without a subject the alternative names are critical, and a user principal
	// name is one that Go does not know.
	user := w.device(p, 3, challenge, "user")
	user.template = x509.CertificateRequest{ExtraExtensions: []pkix.Extension{userSAN(t, "alex@example.test")}}
	b := user.enroll()
	if b.status != wire.SUCCESS || !bytes.Equal(b.cert.RawSubject, []byte{0x30, 0x00}) {
		t.Fatalf("a request with only a user principal name = %+v", b)
	}
	i := slices.IndexFunc(b.cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidSAN) })
	if i < 0 || !b.cert.Extensions[i].Critical || !bytes.Equal(b.cert.Extensions[i].Value, userSAN(t, "alex@example.test").Value) {
		t.Fatal("the user principal name is missing or not critical")
	}
}

// A repeated envelope that cannot be decrypted fails the same way each time.
func TestADamagedEnvelopeAlwaysLooksTheSame(t *testing.T) {
	t.Parallel()
	for _, lengths := range [][]int{aesLengths(), tripleDESLengths()} {
		key := raKey{deviceKey(t, 1), lengths}
		broken := bytes.Repeat([]byte{7}, 256)
		first, err := key.Decrypt(nil, broken, &rsa.PKCS1v15DecryptOptions{})
		if err != nil || len(first) != lengths[0] {
			t.Fatalf("content key = %x, %v", first, err)
		}
		again, _ := key.Decrypt(nil, broken, &rsa.PKCS1v15DecryptOptions{})
		broken[9] = 8
		other, _ := key.Decrypt(nil, broken, &rsa.PKCS1v15DecryptOptions{})
		foreign, _ := raKey{deviceKey(t, 2), lengths}.Decrypt(nil, broken, &rsa.PKCS1v15DecryptOptions{})
		if !bytes.Equal(first, again) || bytes.Equal(first, other) || bytes.Equal(other, foreign) {
			t.Fatal("the replacement key depends on something else than the key and the message")
		}
	}
}

// Microsoft may answer slowly, and anyone can send requests that make VERNIMP
// ask. Printers of another profile must not notice.
func TestSlowIntuneDoesNotStopOtherProfiles(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 0)
	printers, challenge := w.profile("Printers", AuthStatic, nil)
	release := service.Hold()
	defer release()
	var raw [][]byte
	for i := range 2 * intuneCalls {
		d := w.device(p, 1, "invented", "phone.example.test")
		d.id = fmt.Sprint("flood ", i)
		raw = append(raw, d.message(wire.PKCSReq, d.csr(), wrapping{}))
	}
	status := make(chan int, len(raw))
	for _, m := range raw {
		go func() {
			resp, err := w.http.Client().Post(p.URL+"?operation=PKIOperation", pkiType, bytes.NewReader(m))
			if err != nil {
				status <- 0
				return
			}
			resp.Body.Close()
			status <- resp.StatusCode
		}()
	}
	// The requests beyond the limit are answered at once, the others wait.
	for range intuneCalls {
		if got := <-status; got != http.StatusServiceUnavailable {
			t.Fatalf("a request beyond the limit gets %d", got)
		}
	}
	d := w.device(printers, 2, challenge, "printer.example.test")
	if a := d.enroll(); a.status != wire.SUCCESS {
		t.Fatalf("printer = %+v", a)
	}
	release()
	for range intuneCalls {
		if got := <-status; got != http.StatusOK {
			t.Fatalf("a waiting request gets %d", got)
		}
	}
	service.Issue("real", "phone.example.test")
	d = w.device(p, 3, "real", "phone.example.test")
	if a := d.enroll(); a.status != wire.SUCCESS {
		t.Fatalf("after the flood = %+v", a)
	}
}

// Reports that Microsoft cannot process do not hold back the next ones.
func TestFailingReportsDoNotStopTheOthers(t *testing.T) {
	t.Parallel()
	w, service, p := managed(t, 0)
	service.Fail(succeeded, http.StatusBadGateway)
	for i := range reportFailures + 1 {
		name := fmt.Sprintf("device%d.example.test", i)
		service.Issue(name, name)
		if a := w.device(p, i+1, name, name).enroll(); a.status != wire.PENDING {
			t.Fatalf("answer = %v", a)
		}
		if i < reportFailures {
			service.Fail(succeeded+" txn-"+name, http.StatusBadGateway)
		}
	}
	service.Fail(succeeded, 0)
	w.ok(w.s.Sweep(w.ctx))
	w.ok(w.s.Sweep(w.ctx))
	if n := w.count("SELECT count(*) FROM scep_requests WHERE report_state='sent'"); n != 1 {
		t.Fatalf("%d reports arrived", n)
	}
	for i := range reportFailures {
		service.Fail(fmt.Sprintf("%s txn-device%d.example.test", succeeded, i), 0)
	}
	w.ok(w.s.Sweep(w.ctx))
	if n := w.count("SELECT count(*) FROM scep_requests WHERE report_state='sent'"); n != reportFailures+1 {
		t.Fatalf("%d reports arrived in the end", n)
	}
}

// leak reports a key at another certificate than that of the device.
func (w *world) leak(key crypto.PublicKey) {
	w.t.Helper()
	c := store.Certificate{ID: store.NewID("cert"), Name: "other", Names: []string{"other.example.test"}, CAProfileID: w.ca,
		KeyPolicy: string(pki.ECDSAP256), RenewBeforeDays: 30, Environment: store.EnvLab, Created: w.clk.Now()}
	w.ok(store.CreateCertificate(w.ctx, w.s.db(), c))
	print, err := pki.PublicKeyFingerprint(key)
	w.ok(err)
	w.ok(store.MarkLeaked(w.ctx, w.s.db(), c.ID, print, "admin", w.clk.Now()))
}

// A key that was reported as leaked is not certified, whoever asks, and does not
// authorize a renewal either: whoever found it could sign one.
func TestALeakedKeyIsNotCertified(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 26, store.EnvLab, nil)
	p, challenge := w.profile("Printers", AuthStatic, nil)
	d := w.device(p, 1, challenge, "one.example.test")
	first := d.enroll()
	if first.status != wire.SUCCESS {
		t.Fatalf("enrollment = %v", first)
	}
	waiting, _ := w.profile("By hand", AuthManual, nil)
	asked := w.device(waiting, 1, "", "two.example.test")
	if a := asked.enroll(); a.status != wire.PENDING {
		t.Fatalf("request = %v", a)
	}
	w.leak(d.key.Public())
	versions := w.count("SELECT count(*) FROM versions")
	again := w.device(p, 1, challenge, "three.example.test")
	again.wantRefusal(again.enroll(), wire.BadRequest, causeKeyLeaked)
	list, err := w.s.Requests(w.ctx, waiting.ID)
	w.ok(err)
	if err := w.s.Approve(w.ctx, "admin", waiting.ID, list[0].ID); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), causeText(causeKeyLeaked)) {
		t.Fatalf("approval = %v", err)
	}
	w.clk.Advance(25 * 24 * time.Hour)
	d.renewal(first.cert, 2)
	d.id = "renewal"
	d.wantRefusal(d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})), wire.BadRequest, causeKeyLeaked)
	if n := w.count("SELECT count(*) FROM versions"); n != versions {
		t.Fatalf("%d certificates after the report", n-versions)
	}
}

func TestESTSaysThatAKeyLeaked(t *testing.T) {
	t.Parallel()
	w := estWorld(t, 0, store.EnvLab)
	p := w.estProfile("Servers", nil)
	secret, _ := w.secret(p, 1, "node.example.test")
	d := w.estDevice(p, "node.example.test")
	w.leak(d.key.Public())
	a := d.enroll(secret)
	d.want(a, http.StatusBadRequest, causeKeyLeaked)
	if !strings.Contains(a.text, causeText(causeKeyLeaked)) {
		t.Fatalf("the device hears %q", a.text)
	}
	// The secret still works with a new key.
	if a := w.estDevice(p, "node.example.test").enroll(secret); a.status != http.StatusOK {
		t.Fatalf("with a new key = %d %s", a.status, a.text)
	}
}
