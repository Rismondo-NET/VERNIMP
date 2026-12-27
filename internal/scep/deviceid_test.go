package scep

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

// Invented Entra device IDs.
const (
	deviceOne   = "0dc7b83d-1f2e-4a5b-9c8d-7e6f5a4b3c2d"
	deviceTwo   = "5a1e9f00-2b3c-4d5e-8f60-718293a4b5c6"
	deviceThree = "c0ffee00-1111-4222-8333-444455556666"
)

// devices is a world with a device identity profile that lists deviceOne and
// deviceTwo, connected to the Intune double.
func devices(t *testing.T, daysAgo int, environment string, policy func(*issuingca.Policy)) (*world, *intunedouble.Double, Profile) {
	t.Helper()
	w := newWorldAt(t, daysAgo, environment, policy)
	service := intunedouble.Start(t, w.clk)
	w.s.opts.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: w.clk, Test: service.Network()}
	p, _ := w.profile("Device sign-in", AuthIntune, func(in *ProfileInput) {
		in.Kind, in.Names = KindDeviceIdentity, Names{CommonNames: []string{deviceOne, strings.ToUpper(deviceTwo)}}
		in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	})
	if environment == store.EnvProduction {
		w.approveGrantFor(p.ID, 90)
		_, err := w.s.Grant(w.ctx, "admin", p.ID, 90)
		w.ok(err)
	}
	p, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	service.Register(p.IntuneCertificate.PEM)
	return w, service, p
}

// asking is a device whose request has the given content. Intune expects its
// subject as given.
func (w *world) asking(p Profile, service *intunedouble.Double, slot int, challenge string, content x509.CertificateRequest) *client {
	w.t.Helper()
	mark := w.mark(p)
	content.Subject.CommonName = strings.ReplaceAll(content.Subject.CommonName, markHere, mark)
	content.RawSubject = bytes.ReplaceAll(content.RawSubject, []byte(markHere), []byte(mark))
	d := w.device(p, slot, challenge, "device")
	d.id, d.template = "txn-"+challenge, content
	subject := []string{}
	for _, a := range content.Subject.ToRDNSequence() {
		for _, v := range a {
			subject = append(subject, map[string]string{"2.5.4.3": "CN", "2.5.4.10": "O"}[v.Type.String()]+"="+v.Value.(string))
		}
	}
	service.Expect(challenge, intunedouble.Names{Subject: subject})
	return d
}

// markHere stands for the mark of the profile until asking puts it there.
const markHere = "MARKMARKMARKMARKMARKMARKMA"

func identityRequest(id string) x509.CertificateRequest { return only(markHere + "-" + id) }

func (w *world) mark(p Profile) string {
	w.t.Helper()
	var mark string
	w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT mark FROM scep_device_proofs WHERE profile_id=?", p.ID).Scan(&mark))
	return mark
}

func extension(t *testing.T, oid asn1.ObjectIdentifier, value any) pkix.Extension {
	t.Helper()
	return pkix.Extension{Id: oid, Value: marshal(t, value)}
}

func TestADeviceIdentityCertificateNamesTheDeviceAlone(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 0, store.EnvLab, nil)
	if p.Kind != KindDeviceIdentity || p.ExtendedUsage[0] != "client_auth" || len(p.ExtendedUsage) != 1 || len(p.KeyUsages) != 1 || p.KeyUsages[0] != "digital_signature" ||
		p.Names.CommonNames[1] != deviceTwo {
		t.Fatalf("stored settings = %+v", p.Settings)
	}
	// Intune profiles often ask for key encipherment too. The certificate only signs.
	content := identityRequest(deviceOne)
	content.ExtraExtensions = []pkix.Extension{extension(t, oidKeyUsage, asn1.BitString{Bytes: []byte{0xa0}, BitLength: 3})}
	d := w.asking(p, service, 1, "one", content)
	got := d.enroll()
	if got.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", got)
	}
	c := got.cert
	if string(c.RawSubject) != string(marshal(t, pkix.Name{CommonName: deviceOne}.ToRDNSequence())) || len(c.Subject.Names) != 1 ||
		len(c.DNSNames)+len(c.URIs)+len(c.EmailAddresses)+len(c.IPAddresses) != 0 || c.IsCA ||
		len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(c.UnknownExtKeyUsage) != 0 || c.KeyUsage != x509.KeyUsageDigitalSignature ||
		digestOf(c.RawSubjectPublicKeyInfo) != digestOf(d.csrKey()) {
		t.Fatalf("certificate: subject %s, SANs %v %v, CA %v, uses %v %v %v", c.Subject, c.DNSNames, c.URIs, c.IsCA, c.ExtKeyUsage, c.UnknownExtKeyUsage, c.KeyUsage)
	}
	if reason := checkDeviceLeaf(c, digestOf(d.csrKey()), c.RawSubject); reason != "" {
		t.Fatalf("the check refuses what the CA signs: %s", reason)
	}
	if len(service.Reports()) != 1 || !service.Reports()[0].Success {
		t.Fatalf("reports = %+v", service.Reports())
	}
	// The subject is built new from the ID: another encoding of the same CN by
	// the device does not reach the certificate.
	cn := asn1.ObjectIdentifier{2, 5, 4, 3}
	own := marshal(t, pkix.RDNSequence{{{Type: cn, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(markHere + "-" + deviceThree)}}}})
	built, err := deviceSubject(deviceThree)
	w.ok(err)
	if string(own) == string(built) {
		t.Fatal("the test needs an encoding of its own")
	}
	listed := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	listed.Names.CommonNames = append(slices.Clone(p.Names.CommonNames), deviceThree)
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, listed)
	w.ok(err)
	e := w.asking(p, service, 2, "own encoding", x509.CertificateRequest{RawSubject: own})
	service.Expect("own encoding", intunedouble.Names{Subject: []string{"CN=" + w.mark(p) + "-" + deviceThree}})
	if got := e.enroll(); got.status != wire.SUCCESS || string(got.cert.RawSubject) != string(built) || got.cert.Subject.CommonName != deviceThree {
		t.Fatalf("with the device's encoding: %+v", got)
	}
}

func (d *client) csrKey() []byte {
	d.w.t.Helper()
	der, err := x509.MarshalPKIXPublicKey(d.key.Public())
	d.w.ok(err)
	return der
}

func TestARequestOfADeviceIdentityProfileIsRefusedWithItsReason(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 0, store.EnvLab, nil)
	serverAuth := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	withSubject := func(names ...[]field) x509.CertificateRequest {
		return x509.CertificateRequest{RawSubject: subjectOf(t, names...)}
	}
	with := func(extensions ...pkix.Extension) x509.CertificateRequest {
		c := identityRequest(deviceOne)
		c.ExtraExtensions = extensions
		return c
	}
	sid := identityRequest(deviceOne)
	sid.URIs = []*url.URL{uri(t, "tag:microsoft.com,2022-09-14:sid:S-1-5-21-1004336348-1177238915-682003330-512")}
	dns := identityRequest(deviceOne)
	dns.DNSNames = []string{"laptop.example.test"}
	cases := []struct {
		name    string
		content x509.CertificateRequest
		cause   string
	}{
		{"a further subject field", x509.CertificateRequest{Subject: pkix.Name{CommonName: markHere + "-" + deviceOne, Organization: []string{"Example"}}}, causeDeviceID + ":subject"},
		{"the common name twice", withSubject([]field{utf8Field(oidCN, markHere+"-"+deviceOne)}, []field{utf8Field(oidCN, deviceTwo)}), causeSubject},
		{"another name in the same relative name", withSubject([]field{utf8Field(oidCN, markHere+"-"+deviceOne), utf8Field(oidO, "Example")}), causeDeviceID + ":subject"},
		{"no common name", withSubject([]field{utf8Field(oidO, "Example")}), causeNoName},
		{"a name that is no device ID", identityRequest("laptop01"), causeDeviceID + ":not_id"},
		{"no mark", only(deviceOne), causeDeviceID + ":no_mark"},
		{"another mark", only("AAAAAAAAAAAAAAAAAAAAAAAAAA-" + deviceOne), causeDeviceID + ":mark"},
		{"the mark twice", only(markHere + "-" + markHere + "-" + deviceOne), causeSubject}, // too long,
		{"a name after the ID", only(markHere + "-" + deviceOne + "0"), causeDeviceID + ":not_id"},
		{"text before the mark", only("x" + markHere + "-" + deviceOne), causeDeviceID + ":mark_place"},
		{"a device ID in upper case", identityRequest(strings.ToUpper(deviceOne)), causeDeviceID + ":not_id"},
		{"the zero ID", identityRequest(zeroID), causeDeviceID + ":not_id"},
		{"a DNS name", dns, causeDeviceID + ":alternative_name"},
		{"the SID that Intune adds", sid, causeDeviceID + ":sid"},
		{"the SID extension", with(pkix.Extension{Id: oidAccountSID, Value: []byte{0x30, 0x00}}), causeDeviceID + ":account"},
		{"a CA key usage", with(extension(t, oidKeyUsage, asn1.BitString{Bytes: []byte{0x84}, BitLength: 6})), causeDeviceID + ":usage"},
		{"key encipherment alone", with(extension(t, oidKeyUsage, asn1.BitString{Bytes: []byte{0x20}, BitLength: 3})), causeDeviceID + ":usage"},
		{"server authentication", with(extension(t, oidExtendedUsage, []asn1.ObjectIdentifier{usageOIDs["client_auth"], serverAuth})), causeDeviceID + ":usage"},
		{"a Microsoft application policy", with(pkix.Extension{Id: oidApplications, Value: marshal(t, []struct{ ID asn1.ObjectIdentifier }{{serverAuth}})}), causeDeviceID + ":usage"},
		{"an application policy that cannot be read", with(pkix.Extension{Id: oidApplications, Value: []byte{0xff, 0x00}}), causeDeviceID + ":usage"},
		{"an application policy without a use", with(pkix.Extension{Id: oidApplications, Value: []byte{0x30, 0x00}}), causeDeviceID + ":usage"},
		{"an unusual text encoding", withSubject([]field{{oidCN, asn1.RawValue{Tag: asn1.TagT61String, Bytes: []byte(markHere + "-" + deviceOne)}}}), causeDeviceID + ":subject"},
		{"a device ID that is not listed", identityRequest(deviceThree), causeDeviceID + ":not_listed"},
	}
	for i, c := range cases {
		d := w.asking(p, service, 10+i, "refused-"+string(rune('a'+i)), c.content)
		d.wantRefusal(d.enroll(), wire.BadRequest, c.cause)
		if text := causeText(c.cause); text == "" || strings.Contains(text, "was refused.") {
			t.Errorf("%s: no reason for the administrator: %q", c.name, text)
		}
	}
	if n := w.count("SELECT count(*) FROM versions"); n != 0 {
		t.Fatalf("%d certificates were issued", n)
	}
	// Intune hears of the refusals of requests that it would have accepted.
	w.ok(w.s.Sweep(w.ctx))
	if service.Calls(failedCall) == 0 {
		t.Fatal("Intune heard of no refusal")
	}
}

func TestADeviceIdentityProfileIsRefusedWhenSaved(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	base := func(change func(*ProfileInput)) ProfileInput {
		in := ProfileInput{Name: "Device sign-in", CAID: w.ca, Settings: Settings{Kind: KindDeviceIdentity, Authorization: AuthIntune, ValidityDays: 30, AllowRenewal: true, RenewalDays: 10,
			Names: Names{CommonNames: []string{deviceOne}}}}
		if change != nil {
			change(&in)
		}
		return in
	}
	adcs, acme := store.NewID("ca"), store.NewID("ca")
	w.ok(store.CreateCAProfile(w.ctx, w.s.db(), store.CAProfile{ID: adcs, Name: "Example AD CS", Source: store.CASourceADCS, Environment: store.EnvProduction, Created: w.clk.Now()}))
	w.ok(store.CreateCAProfile(w.ctx, w.s.db(), store.CAProfile{ID: acme, Name: "Example ACME", Source: store.CASourceACME, Environment: store.EnvLab, Created: w.clk.Now()}))
	w.s.opts.ESTOrigin = "https://est.example.test:8444"
	listOnly := w.root("Names only", store.EnvLab, issuingca.Policy{EKUTemplate: "tls_both", AllowedNamePatterns: []string{"*.example.test"}})
	servers := w.root("Servers only", store.EnvLab, issuingca.Policy{EKUTemplate: "tls_server"})
	limited := w.root("Name limits", store.EnvLab, issuingca.Policy{EKUTemplate: "tls_both", PermittedDNSDomains: []string{"example.test"}})
	cases := []struct {
		name   string
		change func(*ProfileInput)
		says   string
	}{
		{"an AD CS CA", func(in *ProfileInput) { in.CAID = adcs }, "needs a VERNIMP CA"},
		{"an ACME CA", func(in *ProfileInput) { in.CAID = acme }, "needs a VERNIMP CA"},
		{"a CA with a list of names", func(in *ProfileInput) { in.CAID = listOnly }, "a device ID is not one of them"},
		{"a CA for servers", func(in *ProfileInput) { in.CAID = servers }, "server certificates only"},
		{"a CA with name limits", func(in *ProfileInput) { in.CAID = limited }, "limits the names"},
		{"EST", func(in *ProfileInput) { in.Protocol, in.Authorization = ProtocolEST, AuthOneTime }, "uses SCEP"},
		{"another authorization", func(in *ProfileInput) { in.Authorization = AuthManual }, "authorizes devices with Microsoft Intune"},
		{"server authentication", func(in *ProfileInput) { in.ExtendedUsage = []string{"client_auth", "server_auth"} }, "client sign-in only"},
		{"key encipherment", func(in *ProfileInput) { in.KeyUsages = []string{"digital_signature", "key_encipherment"} }, "only signs"},
		{"a DNS name", func(in *ProfileInput) { in.Names.DNS = []string{"*.example.test"} }, "only the Entra device ID"},
		{"names from Intune", func(in *ProfileInput) { in.Names.Intune = []string{managedCommonName} }, "only the Entra device ID"},
		{"a subject field", func(in *ProfileInput) { in.Names.Subject = map[string][]string{"O": {"Example"}} }, "only the Entra device ID"},
		{"a list and no list", func(in *ProfileInput) { in.WithoutList = true }, "choose one"},
		{"a pattern", func(in *ProfileInput) { in.Names.CommonNames = []string{"0dc7b83d-*"} }, "is not an Entra device ID"},
		{"the zero ID", func(in *ProfileInput) { in.Names.CommonNames = []string{zeroID} }, "is not an Entra device ID"},
		{"another kind", func(in *ProfileInput) { in.Kind = "device" }, "kind must be device_identity"},
	}
	for _, c := range cases {
		_, _, err := w.s.CreateProfile(w.ctx, "admin", base(c.change))
		if !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if n := w.count("SELECT count(*) FROM scep_profiles"); n != 0 {
		t.Fatalf("%d profiles were saved", n)
	}
}

func TestTheKindAndTheTenantOfADeviceIdentityProfileStay(t *testing.T) {
	t.Parallel()
	w, _, p := devices(t, 0, store.EnvLab, nil)
	update := func(change func(*ProfileInput)) error {
		in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
		change(&in)
		_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
		return err
	}
	for name, c := range map[string]struct {
		change func(*ProfileInput)
		says   string
	}{
		"another kind": {func(in *ProfileInput) { in.Kind = "other" }, "kind of a profile cannot be changed"},
		"another tenant": {func(in *ProfileInput) {
			in.Intune = &Intune{TenantID: "00000000-0000-4000-8000-0000000000cc", ClientID: intunedouble.Client}
		}, "stays with its Entra tenant"},
		"no Intune":             {func(in *ProfileInput) { in.Authorization, in.Intune = AuthOneTime, nil }, "authorizes devices with Microsoft Intune"},
		"server authentication": {func(in *ProfileInput) { in.ExtendedUsage = []string{"server_auth"} }, "client sign-in only"},
		"a wildcard":            {func(in *ProfileInput) { in.Names.CommonNames = []string{"*"} }, "is not an Entra device ID"},
	} {
		if err := update(c.change); err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A client of the API from before the kind leaves it out, which keeps it.
	w.ok(update(func(in *ProfileInput) { in.Kind, in.Names.CommonNames = "", []string{deviceOne, deviceThree} }))
	got, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	if got.Kind != KindDeviceIdentity || len(got.Names.CommonNames) != 2 {
		t.Fatalf("after the change: %+v", got.Settings)
	}
	// An ordinary profile does not become one.
	other, _ := w.profile("Printers", AuthOneTime, nil)
	in := ProfileInput{Name: other.Name, CAID: other.CAID, Settings: other.Settings}
	in.Kind = KindDeviceIdentity
	if _, _, err := w.s.UpdateProfile(w.ctx, "admin", other.ID, in); err == nil || !strings.Contains(err.Error(), "kind of a profile cannot be changed") {
		t.Fatalf("ordinary profile: %v", err)
	}
}

func TestADeviceIdentityProfileRenewsOnlyListedIDs(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 26, store.EnvLab, nil)
	d := w.asking(p, service, 1, "first", identityRequest(deviceOne))
	first := d.enroll()
	if first.status != wire.SUCCESS {
		t.Fatalf("answer = %+v", first)
	}
	w.clk.Advance(25 * 24 * time.Hour)
	d.renewal(first.cert, 2)
	d.id, d.challenge = "renewal", "second"
	service.Issue("second", w.mark(p)+"-"+deviceOne)
	send := func() answer { return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{})) }
	second := send()
	if second.status != wire.SUCCESS || second.cert.Equal(first.cert) || len(second.cert.DNSNames) != 0 || second.cert.Subject.CommonName != deviceOne {
		t.Fatalf("renewal = %+v", second)
	}
	// Once the ID is taken off the list, the next renewal is refused.
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Names.CommonNames = []string{deviceTwo}
	_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	w.ok(err)
	d.renewal(second.cert, 3)
	d.id, d.challenge = "renewal-2", "third"
	service.Issue("third", w.mark(p)+"-"+deviceOne)
	d.wantRefusal(send(), wire.BadRequest, causeDeviceID+":not_listed")
}

// A CA that is changed after the profile was saved stops the issuance.
func TestAChangedCAIssuesNoDeviceIdentity(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*issuingca.Policy){
		"for servers only":     func(p *issuingca.Policy) { p.EKUTemplate = "tls_server" },
		"with a list of names": func(p *issuingca.Policy) { p.AllowedNamePatterns = []string{"*.example.test"} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := devices(t, 0, store.EnvLab, nil)
			policy, err := w.s.ca.LeafPolicy(w.ctx, w.s.db(), p.CAID)
			w.ok(err)
			change(&policy)
			w.ok(store.SetIssuingCAPolicy(w.ctx, w.s.db(), p.CAID, store.JSONString(policy), "admin", w.clk.Now()))
			d := w.asking(p, service, 1, "changed", identityRequest(deviceOne))
			d.wantRefusal(d.enroll(), wire.BadRequest, causeDeviceID+":ca")
			if w.count("SELECT count(*) FROM versions") != 0 {
				t.Fatal("a certificate was signed")
			}
		})
	}
}

// What Intune validated is what signs: a change of the profile in between is a
// refusal that the device repeats.
func TestADeviceIdentityProfileChangedDuringValidation(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*ProfileInput){
		"the list": func(in *ProfileInput) { in.Names.CommonNames = []string{deviceOne, deviceThree} },
		"the app registration": func(in *ProfileInput) {
			in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: "00000000-0000-4000-8000-0000000000dd"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := devices(t, 0, store.EnvLab, nil)
			d := w.asking(p, service, 1, "slow", identityRequest(deviceOne))
			release := service.Hold()
			defer release()
			raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
			status := make(chan int, 1)
			go func() {
				resp, err := w.http.Client().Post(p.URL+"?operation=PKIOperation", pkiType, bytes.NewReader(raw))
				if err != nil {
					status <- 0
					return
				}
				resp.Body.Close()
				status <- resp.StatusCode
			}()
			service.Arrived()
			in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
			change(&in)
			_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
			w.ok(err)
			release()
			if got := <-status; got != http.StatusServiceUnavailable {
				t.Fatalf("status = %d", got)
			}
			if w.count("SELECT count(*) FROM versions") != 0 || w.count("SELECT count(*) FROM scep_requests WHERE cause=?", causeDeviceID+":changed") != 1 {
				t.Fatal("a certificate was signed, or the history does not say why")
			}
		})
	}
}

func TestAProductionDeviceIdentityProfileNeedsItsGrant(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 0, store.EnvProduction, nil)
	d := w.asking(p, service, 1, "granted", identityRequest(deviceOne))
	if got := d.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("with the grant: %+v", got)
	}
	w.ok(w.s.RevokeGrant(w.ctx, "admin", p.ID))
	e := w.asking(p, service, 2, "ended", identityRequest(deviceTwo))
	e.wantRefusal(e.enroll(), wire.BadRequest, causeGrant)
}

// The signed certificate is checked before the device gets it. A VERNIMP CA
// signs none that fails, so this server's check is replaced here.
func TestASignedCertificateWithMoreIsWithheld(t *testing.T) {
	t.Parallel()
	w, service, p := devices(t, 0, store.EnvLab, nil)
	w.s.leafCheck = func(*x509.Certificate, string, []byte) string { return "usage" }
	// The CA reports the version before the check. Whoever hears of it then
	// must already see that it is not released.
	signed, accepted := []bool{}, 0
	w.s.ca.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
		id, _ := e.Detail["version"].(string)
		held, err := store.VersionUnreleased(ctx, tx, id)
		switch e.Action {
		case "version.issued":
			signed = append(signed, held)
		case "scep.request_issued":
			accepted++
			if held {
				t.Error("an accepted version counts as unreleased")
			}
		}
		return err
	})
	d := w.asking(p, service, 1, "withheld", identityRequest(deviceOne))
	cause := causeDeviceID + ":certificate:usage"
	d.wantRefusal(d.enroll(), wire.BadRequest, cause)
	if !slices.Equal(signed, []bool{true}) || accepted != 0 {
		t.Fatalf("signed as unreleased: %v, accepted: %d", signed, accepted)
	}
	if w.count("SELECT count(*) FROM versions") != 1 || w.count("SELECT count(*) FROM issuing_ca_revocations") != 0 ||
		w.count("SELECT count(*) FROM scep_requests WHERE state='refused' AND cause=? AND certificate_id IS NOT NULL AND report_state='pending'", cause) != 1 {
		t.Fatal("the certificate is not stored and waiting for its report, or VERNIMP revoked it by itself")
	}
	if w.count("SELECT count(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'", p.ID, stopCondition) != 1 {
		t.Fatal("no alert")
	}
	stopped, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	if stopped.Status != "stopped" || stopped.Stopped == nil || len(stopped.Stopped.Certificates) != 1 {
		t.Fatalf("profile = %s %+v", stopped.Status, stopped.Stopped)
	}
	// The same request and its poll get the same refusal, and nothing is signed again.
	if again := d.enroll(); again.status != wire.FAILURE {
		t.Fatalf("repeated: %+v", again)
	}
	if poll := d.send(d.message(wire.CertPoll, []byte{0x30, 0x00}, wrapping{})); poll.status != wire.FAILURE {
		t.Fatalf("poll: %+v", poll)
	}
	w.ok(w.s.Sweep(w.ctx))
	if service.Calls(failedCall) != 1 || service.Calls(succeeded) != 0 {
		t.Fatalf("%d failure reports, %d success reports", service.Calls(failedCall), service.Calls(succeeded))
	}
	if again := d.enroll(); again.status != wire.FAILURE || w.count("SELECT count(*) FROM versions") != 1 || service.Calls(failedCall) != 1 {
		t.Fatal("a repetition after the report changed something")
	}
	// Another device gets nothing until an administrator lets the profile go on.
	e := w.asking(p, service, 2, "next", identityRequest(deviceTwo))
	e.wantRefusal(e.enroll(), wire.BadRequest, causeDeviceID+":stopped")
	w.s.leafCheck = nil
	w.ok(w.s.Resume(w.ctx, "admin", p.ID))
	f := w.asking(p, service, 3, "after", identityRequest(deviceTwo))
	if got := f.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("after going on: %+v", got)
	}
	if accepted != 1 {
		t.Fatalf("%d certificates announced as accepted", accepted)
	}
	// The device whose certificate was withheld gets one with a new challenge.
	g := w.asking(p, service, 1, "once more", identityRequest(deviceOne))
	if got := g.enroll(); got.status != wire.SUCCESS || got.cert.Subject.CommonName != deviceOne {
		t.Fatalf("the withheld device after going on: %+v", got)
	}
	if w.count("SELECT count(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'", p.ID, stopCondition) != 0 {
		t.Fatal("the alert stays open")
	}
}

func TestTheChecksBeforeSigning(t *testing.T) {
	t.Parallel()
	w, _, p := devices(t, 0, store.EnvLab, nil)
	subject := marshal(t, pkix.Name{CommonName: deviceOne}.ToRDNSequence())
	row := record{identity: identity{Subject: []attribute{{"CN", deviceOne}}}}
	stored := material{Subject: subject}
	check := func(p Profile, row record, stored material) string {
		t.Helper()
		_, err := w.s.checkDeviceIssue(w.ctx, w.s.db(), p, row, stored)
		var no *refusal
		if err == nil {
			return ""
		}
		if !errors.As(err, &no) {
			t.Fatal(err)
		}
		return no.cause
	}
	if got := check(p, row, stored); got != "" {
		t.Fatalf("a good request: %s", got)
	}
	ordered := p
	ordered.Issuer = issuerADCS
	other := row
	other.identity.Subject = []attribute{{"CN", deviceTwo}}
	named := row
	named.identity.SANs = []pki.SAN{{Type: pki.SANDNS, Value: "laptop.example.test"}}
	unlisted := p
	unlisted.Names.CommonNames = []string{deviceTwo}
	for name, c := range map[string]struct {
		p      Profile
		row    record
		stored material
		cause  string
	}{
		"another CA":                        {ordered, row, stored, "ca"},
		"a stored subject with more":        {p, row, material{Subject: marshal(t, pkix.Name{CommonName: deviceOne, Organization: []string{"Example"}}.ToRDNSequence())}, "subject"},
		"a stored name that is no ID":       {p, record{identity: identity{Subject: []attribute{{"CN", "laptop"}}}}, material{Subject: marshal(t, pkix.Name{CommonName: "laptop"}.ToRDNSequence())}, "subject"},
		"a record of another ID":            {p, other, stored, "subject"},
		"a stored alternative name":         {p, row, material{Subject: subject, SAN: []byte{0x30, 0x00}}, "alternative_name"},
		"an alternative name in the record": {p, named, stored, "alternative_name"},
		"an ID taken off the list":          {unlisted, row, stored, "not_listed"},
	} {
		if got := check(c.p, c.row, c.stored); got != causeDeviceID+":"+c.cause {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestTheCheckOfTheSignedCertificate(t *testing.T) {
	t.Parallel()
	key, other := deviceKey(t, 1), deviceKey(t, 2)
	subject := marshal(t, pkix.Name{CommonName: deviceOne}.ToRDNSequence())
	sign := func(change func(*x509.Certificate)) *x509.Certificate {
		t.Helper()
		template := &x509.Certificate{SerialNumber: big.NewInt(7), RawSubject: subject, NotBefore: time.Unix(1e9, 0), NotAfter: time.Unix(2e9, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
		public := any(key.Public())
		if change != nil {
			change(template)
			if template.PublicKey != nil {
				public = template.PublicKey
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, template, public, other)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	digest := digestOf(spki)
	if reason := checkDeviceLeaf(sign(nil), digest, subject); reason != "" {
		t.Fatalf("a good certificate: %s", reason)
	}
	for name, c := range map[string]struct {
		change func(*x509.Certificate)
		reason string
	}{
		"another key": {func(c *x509.Certificate) { c.PublicKey = other.Public() }, "key"},
		"a CA":        {func(c *x509.Certificate) { c.IsCA = true }, "ca"},
		"a further subject field": {func(c *x509.Certificate) {
			c.RawSubject = marshal(t, pkix.Name{CommonName: deviceOne, Organization: []string{"Example"}}.ToRDNSequence())
		}, "names"},
		"a DNS name":            {func(c *x509.Certificate) { c.DNSNames = []string{"laptop.example.test"} }, "names"},
		"server authentication": {func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) }, "usage"},
		"no extended key usage": {func(c *x509.Certificate) { c.ExtKeyUsage = nil }, "usage"},
		"an unknown use": {func(c *x509.Certificate) {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 99999, 1}}
		}, "usage"},
		"key encipherment": {func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment }, "key_usage"},
		"the SID extension": {func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: oidAccountSID, Value: []byte{0x30, 0x00}}}
		}, "extension"},
	} {
		if got := checkDeviceLeaf(sign(c.change), digest, subject); got != c.reason {
			t.Errorf("%s: %q, want %q", name, got, c.reason)
		}
	}
}

// Profiles stored before the kind existed read as they were, and their review
// does not change.
func TestOtherProfilesStayAsTheyWere(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Printers", AuthOneTime, nil)
	var policy string
	w.ok(w.s.db().QueryRowContext(w.ctx, "SELECT policy FROM scep_profiles WHERE id=?", p.ID).Scan(&policy))
	if strings.Contains(policy, "kind") || p.Kind != "" || strings.Contains(p.approved(), "kind") {
		t.Fatalf("stored policy = %s", policy)
	}
}

// The script makes the Intune profile with the device ID alone, also for a list
// of exact IDs, and never takes over an existing one with other values.
func TestTheIntuneScriptOfADeviceIdentityProfile(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, _ := w.profile("Device sign-in", AuthIntune, func(in *ProfileInput) {
		in.Kind, in.Names = KindDeviceIdentity, Names{CommonNames: []string{deviceOne}}
	})
	got, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	subject := "CN=" + w.mark(p) + "-{{AAD_Device_ID}}"
	for _, want := range []string{"Subject = '" + subject + "'", "KeyUsage = 'digitalSignature'", "objectIdentifier = '1.3.6.1.5.5.7.3.2'"} {
		if !strings.Contains(got.Script, want) {
			t.Fatalf("the script lacks %s:\n%s", want, got.Script)
		}
	}
	if strings.Contains(got.Script, "1.3.6.1.5.5.7.3.1") {
		t.Fatal("the script asks Intune for server authentication")
	}
	marker := "[VERNIMP " + p.ID + " SCEP]"
	client := map[string]any{"name": "Client Authentication", "objectIdentifier": "1.3.6.1.5.5.7.3.2"}
	existing := func(subject, usage string, sans any, uses ...any) graphScenario {
		if uses == nil {
			uses = []any{client}
		}
		return graphScenario{Script: got.Script, Apps: []map[string]any{}, Runs: []graphRun{{Answer: "yes"}}, Profiles: []map[string]any{{"id": "e1", "displayName": "Made by hand",
			"description": "Created by the VERNIMP script. " + marker, "subjectNameFormatString": subject, "keyUsage": usage, "customSubjectAlternativeNames": sans, "extendedKeyUsages": uses}}}
	}
	var results []graphResult
	pwsh(t, map[string]any{"scenarios": []graphScenario{
		existing(subject, "digitalSignature", nil),
		existing("CN={{DeviceName}}", "digitalSignature", nil),
		existing(subject, "keyEncipherment,digitalSignature", nil),
		existing(subject, "digitalSignature", []any{map[string]any{"sanType": "domainNameService", "name": "{{DeviceName}}.example.test"}}),
		existing(subject, "digitalSignature", nil, client, map[string]any{"name": "Server Authentication", "objectIdentifier": "1.3.6.1.5.5.7.3.1"}),
	}}, &results)
	if r := results[0].Runs[0]; r.Problem != "" || !strings.Contains(strings.Join(r.Output, "\n"), "already exists and was not changed") {
		t.Fatalf("same values: %+v", r)
	}
	for i, says := range []string{"other values: subject name format.", "other values: key usage.", "other values: subject alternative names.", "other values: extended key usages."} {
		r := results[i+1]
		if !strings.Contains(r.Runs[0].Problem, "already exists with other values") || !strings.Contains(r.Runs[0].Problem, says) || r.Runs[0].Writes != 0 || r.Asked != 0 || strings.Contains(r.Runs[0].Problem, w.mark(p)) {
			t.Errorf("%s: %+v", says, r.Runs[0])
		}
	}
}
