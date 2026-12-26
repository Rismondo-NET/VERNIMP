package scep

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

const entraID = "0f0e0d0c-1b1a-4998-8776-554433221100"

// field is one subject field with a string type of the caller's choice.
type field struct {
	oid   asn1.ObjectIdentifier
	value asn1.RawValue
}

var (
	oidCN = asn1.ObjectIdentifier{2, 5, 4, 3}
	oidO  = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOU = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidE  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	oidDC = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
)

func text(tag int, s string) asn1.RawValue { return asn1.RawValue{Tag: tag, Bytes: []byte(s)} }

func utf8Field(oid asn1.ObjectIdentifier, s string) field {
	return field{oid, text(asn1.TagUTF8String, s)}
}

// subjectOf encodes each argument as one relative name.
func subjectOf(t *testing.T, names ...[]field) []byte {
	t.Helper()
	var seq pkix.RDNSequence
	for _, fields := range names {
		var set pkix.RelativeDistinguishedNameSET
		for _, f := range fields {
			set = append(set, pkix.AttributeTypeAndValue{Type: f.oid, Value: f.value})
		}
		seq = append(seq, set)
	}
	return marshal(t, seq)
}

func uri(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func only(cn string) x509.CertificateRequest {
	return x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}
}

// managing is a world with a second profile, whose names Intune manages.
func managing(t *testing.T, daysAgo int, environment string, change func(*ProfileInput), policy func(*issuingca.Policy)) (*world, *intunedouble.Double, Profile) {
	t.Helper()
	w := newWorldAt(t, daysAgo, environment, policy)
	service := intunedouble.Start(t, w.clk)
	w.s.opts.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: w.clk, Test: service.Network()}
	p, _ := w.profile("Managed names", AuthIntune, func(in *ProfileInput) {
		in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
		in.ExtendedUsage = []string{"client_auth"}
		in.Names = Names{Intune: []string{managedCommonName}}
		if change != nil {
			change(in)
		}
	})
	if environment == store.EnvProduction {
		w.approveGrantFor(p.ID, 90)
		_, err := w.s.Grant(w.ctx, "admin", p.ID, 90)
		w.ok(err)
	}
	p, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	if p.IntuneCertificate != nil {
		service.Register(p.IntuneCertificate.PEM)
	}
	return w, service, p
}

// marked adds the mark that the profile wants, if it wants one and there is a
// subject.
func (w *world) marked(p Profile, content x509.CertificateRequest) x509.CertificateRequest {
	w.t.Helper()
	raw := content.RawSubject
	if raw == nil {
		raw = marshal(w.t, content.Subject.ToRDNSequence())
	}
	var names []asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &names); err != nil {
		w.t.Fatal(err)
	}
	if len(p.managed()) != 0 && len(names) != 0 {
		var mark []asn1.RawValue
		if _, err := asn1.Unmarshal(subjectOf(w.t, []field{utf8Field(oidOU, p.ID)}), &mark); err != nil {
			w.t.Fatal(err)
		}
		raw = marshal(w.t, append(names, mark...))
	}
	content.RawSubject = raw
	return content
}

// expected is what Intune expects from a device with the certificate profile
// that belongs to p.
func (p Profile) expected(subject []string, sans ...string) intunedouble.Names {
	if len(p.managed()) != 0 {
		subject = append(slices.Clone(subject), "OU="+p.ID)
	}
	return intunedouble.Names{Subject: subject, SANs: sans}
}

func (w *world) asks(p Profile, slot int, challenge string, content x509.CertificateRequest) *client {
	w.t.Helper()
	d := w.device(p, slot, challenge, "device")
	d.id, d.template = "txn-"+challenge, w.marked(p, content)
	return d
}

func TestNamesThatIntuneManages(t *testing.T) {
	t.Parallel()
	w, service, p := managing(t, 0, store.EnvLab, func(in *ProfileInput) {
		in.Names = Names{Intune: slices.Clone(managedKinds), DNS: []string{"*.corp.example.org"}, UPNSuffixes: []string{"corp.example.org"}, EmailDomains: []string{"example.org"}, URIPrefixes: []string{"IntuneDeviceId://"}}
	}, nil)
	type names = intunedouble.Names
	cases := []struct {
		name    string
		content x509.CertificateRequest
		want    names
		check   func(*x509.Certificate) bool
	}{
		{"device ID", only(entraID), names{Subject: []string{"CN=" + entraID}}, func(c *x509.Certificate) bool { return c.Subject.CommonName == entraID && len(c.DNSNames) == 0 }},
		{"upper case", only(strings.ToUpper(entraID)), names{Subject: []string{"CN=" + strings.ToUpper(entraID)}}, func(c *x509.Certificate) bool { return c.Subject.CommonName == strings.ToUpper(entraID) }},
		{"further fields", x509.CertificateRequest{RawSubject: subjectOf(t, []field{utf8Field(oidOU, "Sales")}, []field{utf8Field(oidOU, "Vienna")}, []field{utf8Field(oidCN, "Zoë Example")}, []field{{oidE, text(asn1.TagIA5String, "zoe@example.test")}})},
			names{Subject: []string{"OU=Sales", "OU=Vienna", "CN=Zoë Example", "E=zoe@example.test"}}, func(c *x509.Certificate) bool {
				return slices.Equal(c.Subject.OrganizationalUnit, []string{"Sales", "Vienna", p.ID}) && c.Subject.CommonName == "Zoë Example"
			}},
		{"DNS name", x509.CertificateRequest{Subject: pkix.Name{CommonName: entraID}, DNSNames: []string{"laptop.corp.example.org"}},
			names{Subject: []string{"CN=" + entraID}, SANs: []string{"DNS:laptop.corp.example.org"}}, func(c *x509.Certificate) bool { return slices.Equal(c.DNSNames, []string{"laptop.corp.example.org"}) }},
		{"user name", x509.CertificateRequest{Subject: pkix.Name{CommonName: "zoe"}, ExtraExtensions: []pkix.Extension{userSAN(t, "Zoe@Corp.example.org")}},
			names{Subject: []string{"CN=zoe"}, SANs: []string{"UPN:Zoe@Corp.example.org"}}, func(c *x509.Certificate) bool {
				return slices.ContainsFunc(c.Extensions, func(e pkix.Extension) bool {
					return e.Id.Equal(oidSAN) && strings.Contains(string(e.Value), "Zoe@Corp.example.org")
				})
			}},
		{"email", x509.CertificateRequest{Subject: pkix.Name{CommonName: "zoe"}, EmailAddresses: []string{"zoe@example.org"}},
			names{Subject: []string{"CN=zoe"}, SANs: []string{"EMAIL:zoe@example.org"}}, func(c *x509.Certificate) bool { return slices.Equal(c.EmailAddresses, []string{"zoe@example.org"}) }},
		{"URI", x509.CertificateRequest{Subject: pkix.Name{CommonName: entraID}, URIs: []*url.URL{uri(t, "IntuneDeviceId://"+entraID)}},
			names{Subject: []string{"CN=" + entraID}, SANs: []string{"URI:intunedeviceid://" + entraID}}, func(c *x509.Certificate) bool { return len(c.URIs) == 1 && c.URIs[0].Host == entraID }},
	}
	for i, tc := range cases {
		service.Expect(tc.name, p.expected(tc.want.Subject, tc.want.SANs...))
		d := w.asks(p, i+1, tc.name, tc.content)
		got := d.enroll()
		if got.status != wire.SUCCESS || !tc.check(got.cert) {
			t.Errorf("%s: %v %v", tc.name, got, got.cert)
		}
	}
	history, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	if len(history) != len(cases) || slices.ContainsFunc(history, func(r Request) bool { return !r.ConfirmedByIntune || r.State != stateIssued }) {
		t.Fatalf("history = %+v", history)
	}
	// A list-only Intune profile refuses unlisted common names and omits namesConfirmedByIntune.
	listed, _ := w.profile("Listed only", AuthIntune, func(in *ProfileInput) {
		in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
		in.ExtendedUsage = []string{"client_auth"}
		in.Names = Names{DNS: []string{"*.example.test"}}
	})
	listed, err = w.s.Profile(w.ctx, listed.ID)
	w.ok(err)
	service.Register(listed.IntuneCertificate.PEM)
	service.Expect("later", names{Subject: []string{"CN=" + entraID}})
	d := w.asks(listed, 20, "later", only(entraID))
	d.wantRefusal(d.enroll(), wire.BadRequest, causeName)
	if history, _ = w.s.Requests(w.ctx, listed.ID); history[0].ConfirmedByIntune {
		t.Fatal("a refused request counts as confirmed")
	}
	service.Expect("listed-only", names{Subject: []string{"CN=listed.example.test"}, SANs: []string{"DNS:listed.example.test"}})
	dl := w.device(listed, 21, "listed-only", "listed.example.test")
	dl.id = "txn-listed-only"
	dl.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "listed.example.test"}, DNSNames: []string{"listed.example.test"}}
	if got := dl.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("list-only Intune enroll: %v", got)
	}
	history, err = w.s.Requests(w.ctx, listed.ID)
	w.ok(err)
	if history[0].State != stateIssued || history[0].ConfirmedByIntune {
		t.Fatalf("list-only history = %+v", history[0])
	}
	sources, err := acmeserver.CertificateSources(w.ctx, w.s.db(), []string{history[0].CertificateID})
	w.ok(err)
	if sources[history[0].CertificateID].ConfirmedByIntune {
		t.Fatalf("list-only inventory source = %+v", sources[history[0].CertificateID])
	}
}

// A missing or wrong profile mark is reported to Intune when Intune accepts the
// challenge, and ignored when the challenge is not from Intune.
func TestProfileMarkRefusalReportedToIntune(t *testing.T) {
	t.Parallel()
	w, service, p := managing(t, 0, store.EnvLab, nil, nil)
	service.Expect("unmarked", intunedouble.Names{Subject: []string{"CN=" + entraID}})
	d := w.device(p, 1, "unmarked", entraID)
	d.id, d.template = "txn-unmarked", only(entraID)
	d.wantRefusal(d.enroll(), wire.BadRequest, causeMark)
	w.ok(w.s.Sweep(w.ctx))
	reports := service.Reports()
	if len(reports) != 1 || reports[0].Success || reports[0].Result != intune.RefusedByPolicy || reports[0].Description != causeText(causeMark) || reports[0].Transaction != d.id {
		t.Fatalf("reports = %+v", reports)
	}
	// An invented challenge is not reported to Intune.
	fake := w.device(p, 2, "invented", entraID)
	fake.id, fake.template = "txn-invented", only(entraID)
	fake.wantRefusal(fake.enroll(), wire.BadRequest, causeMark)
	w.ok(w.s.Sweep(w.ctx))
	if len(service.Reports()) != 1 || w.count("SELECT count(*) FROM scep_requests WHERE material IS NOT NULL") != 0 {
		t.Fatalf("reports after invented challenge = %+v", service.Reports())
	}
}

// Which names Intune manages is fixed at creation, and a managed-names profile
// stays with Intune in the same Entra tenant, whether or not it has issued.
func TestManagedNamesImmutableOnUpdate(t *testing.T) {
	t.Parallel()
	for _, issued := range []bool{false, true} {
		name := "unused"
		if issued {
			name = "issued"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, service, p := managing(t, 0, store.EnvLab, nil, nil)
			listed, _ := w.profile("Listed", AuthIntune, func(in *ProfileInput) {
				in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
				in.ExtendedUsage = []string{"client_auth"}
				in.Names = Names{DNS: []string{"*.example.test"}}
			})
			listed, err := w.s.Profile(w.ctx, listed.ID)
			w.ok(err)
			service.Register(p.IntuneCertificate.PEM, listed.IntuneCertificate.PEM)
			if issued {
				service.Expect("m1", p.expected([]string{"CN=" + entraID}))
				if got := w.asks(p, 1, "m1", only(entraID)).enroll(); got.status != wire.SUCCESS {
					t.Fatalf("managed enroll = %v", got)
				}
				service.Expect("l1", intunedouble.Names{Subject: []string{"CN=pc.example.test"}, SANs: []string{"DNS:pc.example.test"}})
				dl := w.device(listed, 2, "l1", "pc.example.test")
				dl.template = x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc.example.test"}, DNSNames: []string{"pc.example.test"}}
				if got := dl.enroll(); got.status != wire.SUCCESS {
					t.Fatalf("listed enroll = %v", got)
				}
			}
			// Turning managed names ON on a list-only profile is refused.
			on := ProfileInput{Name: listed.Name, CAID: listed.CAID, Settings: listed.Settings}
			on.Names.Intune = []string{managedCommonName}
			if _, _, err := w.s.UpdateProfile(w.ctx, "admin", listed.ID, on); !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "Create a new profile") {
				t.Errorf("turn on: %v", err)
			}
			// Every forbidden transition on the managed-names profile is refused.
			base := func() ProfileInput {
				in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
				in.Names.Intune = slices.Clone(p.Names.Intune)
				in.Intune = &Intune{TenantID: p.Intune.TenantID, ClientID: p.Intune.ClientID}
				return in
			}
			for label, mutate := range map[string]func(*ProfileInput){
				"turn off":           func(in *ProfileInput) { in.Names.Intune = nil; in.Names.CommonNames = []string{"*"} },
				"omit managed names": func(in *ProfileInput) { in.Names = Names{} },
				"other managed set":  func(in *ProfileInput) { in.Names.Intune = []string{managedCommonName, managedSubject} },
				"leave Intune": func(in *ProfileInput) {
					in.Authorization = AuthOneTime
					in.Intune = nil
					in.Names = Names{CommonNames: []string{"*"}}
				},
				"leave Intune, keep": func(in *ProfileInput) { in.Authorization = AuthManual; in.Intune = nil },
				"other Entra tenant": func(in *ProfileInput) { in.Intune.TenantID = "99999999-2222-4333-8444-555555555555" },
			} {
				in := base()
				mutate(&in)
				if _, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in); !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "Create a new profile") {
					t.Errorf("%s: %v", label, err)
				}
			}
			// Unchanged, list edit, rename, turn off, and same-tenant app change all succeed.
			off := false
			for label, mutate := range map[string]func(*ProfileInput){
				"unchanged":           func(*ProfileInput) {},
				"list edit":           func(in *ProfileInput) { in.Names.CommonNames = []string{"Device-*"} },
				"rename and turn off": func(in *ProfileInput) { in.Name = "Renamed"; in.Enabled = &off },
				"same-tenant client":  func(in *ProfileInput) { in.Intune.ClientID = "00000000-0000-4000-8000-000000000099" },
			} {
				in := base()
				mutate(&in)
				if _, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in); err != nil {
					t.Errorf("%s: %v", label, err)
				}
				p, err = w.s.Profile(w.ctx, p.ID)
				w.ok(err)
			}
		})
	}
}

// What Intune says about names, and what a request says beyond them.
func TestIntuneDecidesAboutTheNamesItManages(t *testing.T) {
	t.Parallel()
	w, service, p := managing(t, 0, store.EnvLab, func(in *ProfileInput) {
		in.Names = Names{Intune: []string{managedCommonName}, DNS: []string{"*.example.test"}, UPNSuffixes: []string{"example.test"}}
	}, nil)
	want := p.expected([]string{"CN=" + entraID}, "DNS:pc.example.test")
	with := func(cn string, dns ...string) x509.CertificateRequest {
		return x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}
	}
	sid := with(entraID, "pc.example.test")
	sid.ExtraExtensions = []pkix.Extension{{Id: oidAccountSID, Value: marshal(t, []int{1})}}
	mail := with(entraID, "pc.example.test")
	mail.EmailAddresses = []string{"a@example.test"}
	for name, tc := range map[string]struct {
		cause   string
		content x509.CertificateRequest
		lenient bool // the service says yes to whatever it gets
	}{
		"another common name":                {"intune:SubjectNameMismatch", with("other", "pc.example.test"), false},
		"no subject":                         {causeMark, x509.CertificateRequest{DNSNames: []string{"pc.example.test"}}, false},
		"another DNS name":                   {"intune:SubjectAltNameMismatch", with(entraID, "server.example.test"), false},
		"one more DNS name":                  {"intune:SubjectAltNameMismatch", with(entraID, "pc.example.test", "server.example.test"), false},
		"no DNS name":                        {"intune:SubjectAltNameMissing", with(entraID), false},
		"list and Intune disagree":           {causeName, with(entraID, "pc.example.org"), true},
		"a kind outside of the setting":      {causeName, mail, true},
		"an added account identifier":        {causeAccount, sid, false},
		"an added account identifier, again": {causeAccount, sid, true},
	} {
		service.Expect(name, want)
		if service.Answer(validated, ""); tc.lenient {
			service.Answer(validated, "Success")
		}
		d := w.asks(p, 1, name, tc.content)
		d.wantRefusal(d.enroll(), wire.BadRequest, tc.cause)
	}
	service.Answer(validated, "")
	if n := w.count("SELECT count(*) FROM versions"); n != 0 {
		t.Fatalf("%d certificates", n)
	}
	// The added identifier alone passes the service, as in the published attack.
	lists, _ := w.profile("Lists", AuthIntune, func(in *ProfileInput) {
		in.Intune, in.Names = p.Intune, Names{CommonNames: []string{"*"}, DNS: []string{"*.example.test"}}
	})
	lists, err := w.s.Profile(w.ctx, lists.ID)
	w.ok(err)
	service.Register(lists.IntuneCertificate.PEM)
	service.Expect("listed", lists.expected([]string{"CN=" + entraID}, "DNS:pc.example.test"))
	got := w.asks(lists, 2, "listed", sid).enroll()
	if got.status != wire.SUCCESS || slices.ContainsFunc(got.cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidAccountSID) }) {
		t.Fatalf("with lists the identifier is dropped as before: %v", got)
	}
}

// A challenge says for which certificate profile Intune made it, but not to which
// SCEP server it belongs. The mark in the subject does.
func TestAChallengeCountsOnlyAtItsProfile(t *testing.T) {
	t.Parallel()
	w, service, one := managing(t, 0, store.EnvLab, func(in *ProfileInput) {
		in.Names = Names{Intune: []string{managedCommonName}, Subject: map[string][]string{"OU": {"Sales"}}}
	}, nil)
	two, _ := w.profile("Second", AuthIntune, func(in *ProfileInput) {
		in.Intune, in.ExtendedUsage, in.Names = one.Intune, []string{"client_auth"}, Names{Intune: slices.Clone(managedKinds)}
	})
	two, err := w.s.Profile(w.ctx, two.ID)
	w.ok(err)
	service.Register(one.IntuneCertificate.PEM, two.IntuneCertificate.PEM)
	asks := func(p Profile, challenge string, units ...string) *client {
		names := [][]field{{utf8Field(oidCN, entraID)}}
		for _, unit := range units {
			names = append(names, []field{utf8Field(oidOU, unit)})
		}
		d := w.asks(p, 1, challenge, only(entraID))
		d.template = x509.CertificateRequest{RawSubject: subjectOf(t, names...)}
		return d
	}
	for name, tc := range map[string]struct {
		expected []string // the units that Intune confirms
		sent     []string
		at       Profile
		cause    string
	}{
		"the challenge and the mark of another profile":     {[]string{one.ID}, []string{one.ID}, two, causeMark},
		"the challenge of another profile, the mark of two": {[]string{one.ID}, []string{two.ID}, two, "intune:SubjectNameMismatch"},
		"the same, the other way":                           {[]string{two.ID}, []string{two.ID}, one, causeMark},
		"a certificate profile for another SCEP server":     {nil, nil, two, causeMark},
		"another unit only":                                 {[]string{"Sales"}, []string{"Sales"}, one, causeMark},
		"the mark twice":                                    {[]string{one.ID, one.ID}, []string{one.ID, one.ID}, one, causeMark},
		"the mark in capitals":                              {[]string{strings.ToUpper(two.ID)}, []string{strings.ToUpper(two.ID)}, two, causeMark},
		"the mark with something behind it":                 {[]string{two.ID + "0"}, []string{two.ID + "0"}, two, causeMark},
		"both marks, where units need a list":               {[]string{one.ID, two.ID}, []string{one.ID, two.ID}, one, causeSubject + ":OU"},
	} {
		names := intunedouble.Names{Subject: []string{"CN=" + entraID}}
		for _, unit := range tc.expected {
			names.Subject = append(names.Subject, "OU="+unit)
		}
		service.Expect(name, names)
		d := asks(tc.at, name, tc.sent...)
		d.wantRefusal(d.enroll(), wire.BadRequest, tc.cause)
	}
	if n := w.count("SELECT count(*) FROM versions"); n != 0 {
		t.Fatalf("%d certificates", n)
	}
	// The mark needs no list, and other units follow theirs.
	service.Expect("good", intunedouble.Names{Subject: []string{"CN=" + entraID, "OU=Sales", "OU=" + one.ID}})
	if got := asks(one, "good", "Sales", one.ID).enroll(); got.status != wire.SUCCESS || !slices.Equal(got.cert.Subject.OrganizationalUnit, []string{"Sales", one.ID}) {
		t.Fatalf("with the mark: %v", got)
	}
}

// Every way to write a request, apart from the plain ones, is refused whatever
// Intune says. Both kinds of CA are held to it.
func TestShapesThatIntuneDoesNotVouchFor(t *testing.T) {
	t.Parallel()
	key := deviceKey(t, 1)
	all := Settings{Authorization: AuthIntune, KeyTypes: []string{"rsa-2048"}, KeyUsages: []string{"digital_signature", "key_encipherment"}, ExtendedUsage: []string{"client_auth"},
		Names: Names{Intune: managedKinds, DNS: []string{"*.example.test"}, EmailDomains: []string{"example.test"}, UPNSuffixes: []string{"example.test"}, URIPrefixes: []string{"urn:example"}}}
	w, mark := &world{t: t}, store.NewID("scp")
	cn := []field{utf8Field(oidCN, entraID)}
	subject := func(names ...[]field) x509.CertificateRequest {
		return x509.CertificateRequest{RawSubject: subjectOf(t, names...)}
	}
	extension := func(id asn1.ObjectIdentifier, value []byte) x509.CertificateRequest {
		return x509.CertificateRequest{RawSubject: subjectOf(t, cn), ExtraExtensions: []pkix.Extension{{Id: id, Value: value}}}
	}
	san := func(entries ...asn1.RawValue) x509.CertificateRequest { return extension(oidSAN, marshal(t, entries)) }
	name := func(tag int, value string) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: tag, Bytes: []byte(value)}
	}
	upn := func(value string) asn1.RawValue {
		raw, err := encodeUPN(value)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: raw}
	}
	other := asn1.RawValue{FullBytes: marshal(t, struct {
		Name struct {
			Type  asn1.ObjectIdentifier
			Value string `asn1:"explicit,tag:0,utf8"`
		} `asn1:"tag:0"`
	}{Name: struct {
		Type  asn1.ObjectIdentifier
		Value string `asn1:"explicit,tag:0,utf8"`
	}{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 1}, "x@example.test"}})[2:]}
	wide := func(units ...byte) asn1.RawValue { return asn1.RawValue{Tag: asn1.TagBMPString, Bytes: units} }
	for what, tc := range map[string]struct {
		want    string
		content x509.CertificateRequest
	}{
		"PrintableString":                {"", subject([]field{{oidCN, text(asn1.TagPrintableString, entraID)}})},
		"UTF8String":                     {"", subject(cn)},
		"IA5String":                      {"", subject([]field{{oidCN, text(asn1.TagIA5String, entraID)}})},
		"BMPString":                      {"", subject([]field{{oidCN, bmp(entraID)}})},
		"several units and domains":      {"", subject([]field{{oidDC, text(asn1.TagIA5String, "test")}}, []field{{oidDC, text(asn1.TagIA5String, "example")}}, []field{utf8Field(oidOU, "A")}, []field{utf8Field(oidOU, "B")}, cn)},
		"TeletexString":                  {causeForm, subject([]field{{oidCN, text(asn1.TagT61String, entraID)}})},
		"NumericString":                  {causeForm, subject([]field{{oidCN, text(asn1.TagNumericString, "42")}})},
		"UniversalString":                {causeSubject, subject([]field{{oidCN, text(28, "\x00\x00\x00A")}})},
		"BMPString with a NUL at end":    {causeForm, subject([]field{{oidCN, wide(0, 'A', 0, 0)}})},
		"BMPString with surrogates":      {causeCSR, subject([]field{{oidCN, bmp("A😀")}})},
		"UTF8String with a NUL":          {causeSubject, subject([]field{utf8Field(oidCN, "pc\x00.example.test")})},
		"control character":              {causeSubject, subject([]field{utf8Field(oidCN, "pc\nadmin")})},
		"line separator":                 {causeForm, subject([]field{utf8Field(oidCN, "pc\u2028admin")})},
		"right-to-left mark":             {causeSubject, subject([]field{utf8Field(oidCN, "pc\u202eadmin")})},
		"empty common name":              {causeSubject, subject([]field{utf8Field(oidCN, "")})},
		"space around":                   {causeSubject, subject([]field{utf8Field(oidCN, " pc")})},
		"more than 64 characters":        {causeSubject, subject([]field{utf8Field(oidCN, strings.Repeat("a", 65))})},
		"asterisk":                       {causeForm, subject([]field{utf8Field(oidCN, "*")})},
		"two common names":               {causeSubject, subject(cn, []field{utf8Field(oidCN, "admin")})},
		"two common names at one level":  {causeSubject, subject([]field{utf8Field(oidCN, "admin"), utf8Field(oidCN, entraID)})},
		"two fields at one level":        {causeForm, subject([]field{utf8Field(oidCN, entraID), utf8Field(oidO, "Example")})},
		"organization twice":             {causeForm, subject([]field{utf8Field(oidO, "A")}, []field{utf8Field(oidO, "B")}, cn)},
		"unknown subject field":          {causeSubjectField, subject(cn, []field{utf8Field(asn1.ObjectIdentifier{2, 5, 4, 12}, "Boss")})},
		"email in the subject, two at":   {causeSubject, subject(cn, []field{{oidE, text(asn1.TagIA5String, "a@b@example.test")}})},
		"email in the subject, no host":  {causeForm, subject(cn, []field{{oidE, text(asn1.TagIA5String, "a@localhost")}})},
		"no name at all":                 {causeNoName, x509.CertificateRequest{}},
		"account identifier (SID)":       {causeAccount, extension(oidAccountSID, marshal(t, []int{1}))},
		"template name":                  {causeContent + ":1.3.6.1.4.1.311.20.2", extension(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2}, marshal(t, "User"))},
		"unknown extension":              {"", extension(asn1.ObjectIdentifier{1, 2, 3, 4}, marshal(t, "x"))},
		"name constraints":               {causeContent + ":2.5.29.30", extension(asn1.ObjectIdentifier{2, 5, 29, 30}, marshal(t, []int{}))},
		"CA certificate":                 {causeCA, extension(oidBasicConstraints, marshal(t, struct{ CA bool }{true}))},
		"certificate signing":            {causeContent, extension(oidKeyUsage, []byte{3, 2, 2, 4})},
		"usage outside of the profile":   {causeContent, extension(oidExtendedUsage, marshal(t, []asn1.ObjectIdentifier{usageOIDs["server_auth"]}))},
		"any usage":                      {causeContent, extension(oidExtendedUsage, marshal(t, []asn1.ObjectIdentifier{{2, 5, 29, 37, 0}}))},
		"smart card sign-in policy":      {causeContent, extension(oidApplications, marshal(t, []struct{ ID asn1.ObjectIdentifier }{{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}}}))},
		"SAN: every kind":                {"", san(name(1, "a@example.test"), name(2, "pc.example.test"), name(6, "urn:example:pc"), upn("a@example.test"))},
		"SAN: IP address":                {causeName, san(name(7, "\xc0\x00\x02\x01"))},
		"SAN: directory name":            {causeSAN, san(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: subjectOf(t, cn)})},
		"SAN: registered ID":             {causeSAN, san(name(8, "\x2a\x03"))},
		"SAN: unknown other name":        {causeSAN, san(other)},
		"SAN: empty":                     {causeSAN, san()},
		"SAN: empty DNS name":            {causeSAN, san(name(2, ""))},
		"SAN: wildcard":                  {causeSAN, san(name(2, "*.example.test"))},
		"SAN: name without a domain":     {causeSAN, san(name(2, "server"))},
		"SAN: name with a dot at end":    {causeSAN, san(name(2, "pc.example.test."))},
		"SAN: name with a NUL":           {causeSAN, san(name(2, "pc.example.test\x00.example.org"))},
		"SAN: the same name twice":       {causeSAN, san(name(2, "pc.example.test"), name(2, "PC.example.test"))},
		"SAN: DNS name outside the list": {causeName, san(name(2, "pc.example.org"))},
		"SAN: user outside the list":     {causeName, san(upn("a@example.org"))},
		"SAN: email outside the list":    {causeName, san(name(1, "a@example.org"))},
		"SAN: URI outside the list":      {causeName, san(name(6, "urn:other:pc"))},
		"SAN: user with a control sign":  {causeSAN, san(upn("a\n@example.test"))},
		"SAN: account as a URI":          {causeName, san(name(6, sidURI+"S-1-5-21-1-2-3-500"))},
		"SAN: account as a URI, capital": {causeName, san(name(6, "TAG:Microsoft.com,2022-09-14:SID:S-1-5-21-1-2-3-500"))},
	} {
		// Without a name no template helps the library.
		content := w.marked(Profile{ID: mark, Settings: all}, tc.content)
		der, err := x509.CreateCertificateRequest(rand.Reader, &content, key)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		for _, issuer := range []string{issuerVernimp, issuerADCS} {
			r, err := parseCSR(der, false)
			if err == nil {
				err = (Profile{ID: mark, Issuer: issuer, Settings: all}).allow(r)
			}
			got := ""
			var no *refusal
			if errors.As(err, &no) {
				got = no.cause
			} else if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("%s at %s: %q, want %q", what, issuer, got, tc.want)
			}
			if got != "" && causeText(got) == causeText("unknown") {
				t.Errorf("%s: no words for %q", what, got)
			}
		}
	}
	// Attributes next to the extensions, which crypto/x509 passes over.
	type words struct {
		ID     asn1.ObjectIdentifier
		Values []string `asn1:"set"`
	}
	for _, tc := range []struct {
		id      asn1.ObjectIdentifier
		allowed bool
	}{
		{oidNameValue, false}, {asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 14}, false},
		{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 42}, true}, {asn1.ObjectIdentifier{1, 2, 3, 4}, true},
	} {
		r, err := parseCSR(signRequest(t, key, words{tc.id, []string{"SAN:upn=admin@example.test"}}), false)
		if err != nil {
			t.Fatal(err)
		}
		var no *refusal
		r.identity.Subject = append(r.identity.Subject, attribute{"OU", mark})
		err = (Profile{ID: mark, Issuer: issuerVernimp, Settings: all}).allow(r)
		if tc.allowed && err != nil || !tc.allowed && (!errors.As(err, &no) || no.cause != causeContent+":"+tc.id.String()) {
			t.Errorf("attribute %s: %v", tc.id, err)
		}
	}
	// An IP address needs its list, also next to names from Intune.
	with := all
	with.Names.IPRanges = []string{"192.0.2.0/24"}
	r := &request{keyType: "rsa-2048", identity: identity{Subject: []attribute{{"OU", mark}}, SANs: []pki.SAN{{Type: pki.SANIP, Value: net.IPv4(192, 0, 2, 1).String()}}}}
	if err := (Profile{ID: mark, Settings: with}).allow(r); err != nil {
		t.Errorf("listed address: %v", err)
	}
}

// A certificate for server authentication could take the place of a server.
func TestIntuneDoesNotDecideAboutServers(t *testing.T) {
	t.Parallel()
	p := Profile{ID: "scp_1", Issuer: issuerADCS, Settings: Settings{Protocol: ProtocolSCEP, Authorization: AuthIntune, KeyTypes: []string{"rsa-2048"}, ExtendedUsage: []string{"client_auth", "server_auth"},
		Names: Names{Intune: []string{managedCommonName}, DNS: []string{"*.devices.example.test"}}}}
	cause := func(p Profile, cn string, dns ...string) string {
		who := identity{Subject: []attribute{{"CN", cn}, {"OU", p.ID}}}
		for _, name := range dns {
			who.SANs = append(who.SANs, pki.SAN{Type: pki.SANDNS, Value: name})
		}
		var no *refusal
		if err := p.allow(&request{identity: who, keyType: "rsa-2048"}); errors.As(err, &no) {
			return no.cause
		}
		return ""
	}
	for name, tc := range map[string]struct {
		want, cn string
		dns      []string
	}{
		"device ID":                         {"", entraID, nil},
		"listed name":                       {"", "pc.devices.example.test", []string{"pc.devices.example.test"}},
		"foreign DNS name":                  {causeName, entraID, []string{"vpn.example.test"}},
		"foreign DNS name in the subject":   {causeServerName, "vpn.example.test", nil},
		"short server name in the subject":  {causeServerName, "vpn", nil},
		"foreign subject, listed DNS name":  {causeServerName, "vpn.example.test", []string{"pc.devices.example.test"}},
		"foreign subject in capital script": {causeServerName, "VPN.example.test", nil},
	} {
		if got := cause(p, tc.cn, tc.dns...); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	client := p
	client.ExtendedUsage, client.Names.DNS = []string{"client_auth"}, nil
	if got := cause(client, "vpn.example.test"); got != "" {
		t.Errorf("client authentication only: %q", got)
	}
}

// Nothing is issued without the answer of Intune for these very bytes.
func TestNoManagedNameWithoutTheAnswerOfIntune(t *testing.T) {
	t.Parallel()
	w, service, p := managing(t, 0, store.EnvLab, nil, nil)
	issued := func(want int) {
		t.Helper()
		if n := w.count("SELECT count(*) FROM versions"); n != want {
			t.Fatalf("%d certificates, want %d", n, want)
		}
	}
	service.Expect("one", p.expected([]string{"CN=" + entraID}))
	d := w.asks(p, 1, "one", only(entraID))
	service.Fail(validated, http.StatusBadGateway)
	d.refusedForNow(causeIntuneError)
	service.Fail(validated, 0)
	service.Fail("token", http.StatusBadGateway)
	d.refusedForNow(causeIntuneError)
	service.Fail("token", 0)
	issued(0)
	if got := d.enroll(); got.status != wire.SUCCESS {
		t.Fatalf("the device asks again: %v", got)
	}
	// Other bytes after a yes, with the same transaction, key and challenge.
	d.template = w.marked(p, only("admin"))
	d.wantRefusal(d.enroll(), wire.BadRequest, "intune:SubjectNameMismatch")
	sid := only(entraID)
	sid.ExtraExtensions = []pkix.Extension{{Id: oidAccountSID, Value: marshal(t, []int{1})}}
	d.template, d.key = w.marked(p, sid), deviceKey(t, 2)
	d.self()
	d.wantRefusal(d.enroll(), wire.BadRequest, causeTransaction)
	d.id = "another"
	d.wantRefusal(d.enroll(), wire.BadRequest, causeAccount)
	issued(1)

	// The app registration of another tenant answers nothing for this one.
	other, _ := w.profile("Another tenant", AuthIntune, func(in *ProfileInput) {
		in.Intune, in.Names, in.ExtendedUsage = &Intune{TenantID: "99999999-2222-4333-8444-555555555555", ClientID: intunedouble.Client}, Names{Intune: []string{managedCommonName}}, []string{"client_auth"}
	})
	w.asks(other, 3, "one", only(entraID)).refusedForNow(causeIntuneSetup)
	issued(1)
}

// A request that waited under another authorization never had an answer, so a
// person cannot approve it once Intune manages the names.
func TestAWaitingRequestDoesNotBecomeConfirmed(t *testing.T) {
	t.Parallel()
	w, service, p := managing(t, 0, store.EnvLab, func(in *ProfileInput) {
		in.Authorization, in.Names = AuthManual, Names{CommonNames: []string{"*"}, Subject: map[string][]string{"OU": {"*"}}}
	}, nil)
	d := w.asks(p, 1, "", x509.CertificateRequest{Subject: pkix.Name{CommonName: "server", OrganizationalUnit: []string{p.ID}}})
	if got := d.enroll(); got.status != wire.PENDING {
		t.Fatalf("answer = %v", got)
	}
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Authorization, in.Names, in.Intune = AuthIntune, Names{Intune: []string{managedCommonName}}, &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
	if _, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in); !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "Create a new profile") {
		t.Fatalf("switching manual profile to managed names: %v", err)
	}
	waiting, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	if waiting[0].ConfirmedByIntune || w.count("SELECT count(*) FROM versions") != 0 || service.Calls(validated) != 0 {
		t.Fatal("issued without an answer")
	}

	// The record itself: only the answer of the current tenant counts.
	next := Profile{ID: p.ID, Settings: in.Settings}
	for stored, want := range map[string]bool{
		"": false, "{}": false, "x": false, `{"intune":""}`: false,
		`{"intune":"99999999-2222-4333-8444-555555555555"}`: false,
		`{"intune":"` + intunedouble.Tenant + `"}`:          true,
	} {
		if err := next.checkConfirmed([]byte(stored)); (err == nil) != want {
			t.Errorf("%q: %v", stored, err)
		}
	}
	next.Names.Intune = nil
	if err := next.checkConfirmed(nil); err != nil {
		t.Errorf("a profile with lists needs no record: %v", err)
	}
}

func TestManagedNamesStayUnderEveryOtherRule(t *testing.T) {
	t.Parallel()
	t.Run("grant", func(t *testing.T) {
		t.Parallel()
		w, service, p := managing(t, 0, store.EnvProduction, nil, nil)
		service.Expect("one", p.expected([]string{"CN=" + entraID}))
		if got := w.asks(p, 1, "one", only(entraID)).enroll(); got.status != wire.SUCCESS {
			t.Fatalf("with a grant: %v", got)
		}
		// Editing an allowed list is another setting, so the grant ends.
		in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
		in.Names.CommonNames = []string{"Device-*"}
		next, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
		w.ok(err)
		if next.GrantState == approval.StateActive || next.Status != "grant_needed" {
			t.Fatalf("after the change: %q %q", next.GrantState, next.Status)
		}
		service.Expect("two", p.expected([]string{"CN=Device-two"}))
		d := w.asks(p, 2, "two", only("Device-two"))
		d.wantRefusal(d.enroll(), wire.BadRequest, causeGrant)
	})
	t.Run("name constraints of the CA", func(t *testing.T) {
		t.Parallel()
		w, service, p := managing(t, 0, store.EnvLab, func(in *ProfileInput) { in.Names.DNS = []string{"*.example.test", "*.example.org"} },
			func(p *issuingca.Policy) { p.PermittedDNSDomains = []string{"example.test"} })
		for name, ok := range map[string]bool{"pc.example.test": true, "pc.example.org": false} {
			service.Expect(name, p.expected([]string{"CN=" + entraID}, "DNS:"+name))
			d := w.asks(p, 1, name, x509.CertificateRequest{Subject: pkix.Name{CommonName: entraID}, DNSNames: []string{name}})
			if got := d.enroll(); ok != (got.status == wire.SUCCESS) {
				t.Errorf("%s: %v", name, got)
			} else if !ok {
				d.wantRefusal(got, wire.BadRequest, causeIssuer)
			}
		}
	})
	t.Run("hourly limit and key", func(t *testing.T) {
		t.Parallel()
		w, service, p := managing(t, 0, store.EnvLab, func(in *ProfileInput) { in.MaxPerHour, in.KeyTypes = 1, []string{"rsa-2048"} }, nil)
		for i, want := range []string{"", causeLimit} {
			name := []string{"one", "two"}[i]
			service.Expect(name, p.expected([]string{"CN=" + name}))
			d := w.asks(p, i+1, name, only(name))
			if got := d.enroll(); want != "" {
				d.wantRefusal(got, wire.BadRequest, want)
			} else if got.status != wire.SUCCESS {
				t.Fatal(got)
			}
		}
		if err := p.allow(&request{keyType: "rsa-4096", identity: identity{Subject: []attribute{{"CN", "x"}}}}); err == nil {
			t.Error("another key size was allowed")
		}
	})
	t.Run("renewal", func(t *testing.T) {
		t.Parallel()
		w, service, p := managing(t, 26, store.EnvLab, nil, nil)
		names := p.expected([]string{"CN=" + entraID})
		service.Expect("first", names)
		d := w.asks(p, 1, "first", only(entraID))
		first := d.enroll()
		w.clk.Advance(25 * 24 * time.Hour)
		d.renewal(first.cert, 2)
		send := func(id, challenge string) answer {
			d.id, d.challenge = id, challenge
			return d.send(d.message(wire.RenewalReq, d.csr(), wrapping{}))
		}
		d.wantRefusal(send("none", ""), wire.BadRequest, causeChallenge)
		service.Fail(validated, http.StatusBadGateway)
		d.id, d.challenge = "later", "second"
		if status, _ := w.post(p.URL, d.message(wire.RenewalReq, d.csr(), wrapping{})); status != http.StatusServiceUnavailable {
			t.Fatalf("while Intune is down: %d", status)
		}
		service.Fail(validated, 0)
		d.wantRefusal(send("later", "second"), wire.BadRequest, "intune:ChallengeDecryptionError")
		service.Expect("second", names)
		if got := send("later", "second"); got.status != wire.SUCCESS || got.cert.Equal(first.cert) || got.cert.Subject.CommonName != entraID {
			t.Fatalf("renewal = %v", got)
		}
	})
}

// Only a profile that asks Intune about each request can leave names to it.
func TestOnlyIntuneProfilesLeaveNamesToIntune(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	settings := func(auth string, names Names) ProfileInput {
		return ProfileInput{Name: "Profile " + store.NewID("x"), CAID: w.ca, Settings: Settings{Authorization: auth, ValidityDays: 30, ExtendedUsage: []string{"client_auth"}, Names: names}}
	}
	for _, auth := range []string{AuthStatic, AuthOneTime, AuthManual} {
		_, _, err := w.s.CreateProfile(w.ctx, "admin", settings(auth, Names{CommonNames: []string{"Printer *"}, Intune: []string{managedCommonName}}))
		if !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "only a profile that authorizes devices with Intune") {
			t.Errorf("%s: %v", auth, err)
		}
	}
	for name, names := range map[string]Names{"unknown kind": {Intune: []string{"ip"}}, "only further fields": {Intune: []string{managedSubject}}, "nothing": {}} {
		if _, _, err := w.s.CreateProfile(w.ctx, "admin", settings(AuthIntune, names)); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// How Intune compares alternative names is not documented, so they need lists.
	for _, kind := range []string{"dns", "upn", "email", "uri"} {
		if _, _, err := w.s.CreateProfile(w.ctx, "admin", settings(AuthIntune, Names{Intune: []string{managedCommonName, kind}})); !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "names.intune may contain common_name, subject") {
			t.Errorf("%s: %v", kind, err)
		}
	}
	est := Settings{Protocol: ProtocolEST, Authorization: AuthOneTime, Names: Names{DNS: []string{"example.test"}, Intune: []string{managedCommonName}}}
	if est.checkManaged() == nil || est.manages(managedCommonName) {
		t.Error("an EST profile leaves names to Intune")
	}
	public := Settings{Authorization: AuthIntune, ExtendedUsage: []string{"server_auth"}, Names: Names{DNS: []string{"www.example.com"}, Intune: []string{managedCommonName}}}
	if err := public.restrictToPublic(false, []string{"example.com"}); err == nil || !strings.Contains(err.Error(), "public CA") {
		t.Errorf("a public CA: %v", err)
	}

	// Written into the database of a profile with a shared challenge, the
	// setting has no effect, and it can be saved away.
	p, challenge := w.profile("Printers", AuthStatic, nil)
	if _, err := w.s.db().ExecContext(w.ctx, `UPDATE scep_profiles SET policy=json_set(policy,'$.names.intune',json('["common_name","subject"]')) WHERE id=?`, p.ID); err != nil {
		t.Fatal(err)
	}
	d := w.asks(p, 1, challenge, only("admin"))
	d.wantRefusal(d.enroll(), wire.BadRequest, causeName)
	d = w.asks(p, 1, challenge, x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}, ExtraExtensions: []pkix.Extension{userSAN(t, "admin@example.test")}})
	d.wantRefusal(d.enroll(), wire.BadRequest, causeName)
	if stored, err := w.s.Profile(w.ctx, p.ID); err != nil || len(stored.Names.Intune) != 2 || stored.managed() != nil {
		t.Fatalf("stored = %+v, %v", stored.Names, err)
	}
}

// The setting is stored in one way, and a profile without it is stored as
// before, so that the review of a production profile stays valid.
func TestTheSettingInTheReview(t *testing.T) {
	t.Parallel()
	s := Settings{Authorization: AuthIntune, ExtendedUsage: []string{"client_auth"}, Names: Names{DNS: []string{"*.example.test"}}}
	for _, none := range [][]string{nil, {}, {" "}} {
		s.Names.Intune = none
		if s.normalize(); strings.Contains(strings.ReplaceAll(s.approved(), `"authorization":"intune"`, ""), "intune") {
			t.Errorf("%q: %s", none, s.approved())
		}
	}
	s.Names.Intune = []string{"SUBJECT", "common_name", " subject "}
	s.normalize()
	if !slices.Equal(s.Names.Intune, managedKinds) || !strings.Contains(s.approved(), `"intune":["common_name","subject"]`) {
		t.Errorf("stored as %q", s.Names.Intune)
	}
	asks, err := s.asks()
	if err != nil || len(asks) != 1 || asks[0].Name != "Common names from Intune" {
		t.Errorf("asks = %+v, %v", asks, err)
	}
}

// The agent learns the value that Intune confirmed and nothing wider.
func TestADCSLimitsOfManagedNames(t *testing.T) {
	t.Parallel()
	p := Profile{ID: "scp_1", Settings: Settings{Authorization: AuthIntune, ExtendedUsage: []string{"client_auth"}, Names: Names{Intune: managedKinds, UPNSuffixes: []string{"example.test", "corp.test"}}}}
	r := &request{identity: identity{Subject: []attribute{{"CN", entraID}, {"OU", "Sales"}, {"OU", p.ID}}, SANs: []pki.SAN{{Type: pki.SANUPN, Value: "a@corp.test"}}}}
	want := approval.DeviceLimits{Usages: []string{"client_auth"}, CommonNames: []string{entraID}, UPNSuffixes: []string{"corp.test"}, Subject: []string{"OU=Sales", "OU=scp_1"}}
	got := p.limits(r)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
	// The list of the field does not have to contain the mark.
	p.Names.Intune, p.Names.Subject = []string{managedCommonName}, map[string][]string{"OU": {"Sales"}}
	if got := p.limits(r); !reflect.DeepEqual(got, want) {
		t.Errorf("with a list: %+v, want %+v", got, want)
	}
}

func TestIntuneScriptForManagedNames(t *testing.T) {
	t.Parallel()
	w, _, p := managing(t, 0, store.EnvLab, nil, nil)
	got, err := w.s.IntuneScript(w.ctx, p.ID)
	w.ok(err)
	if got.Subject != "CN={{AAD_Device_ID}},OU="+p.ID || got.Missing != "" || !strings.Contains(got.Script, "Subject = 'CN={{AAD_Device_ID}},OU="+p.ID+"'") || !strings.Contains(got.Script, "DnsName = ''") {
		t.Fatalf("script = %+v", got)
	}
	for _, issuer := range []string{issuerVernimp, issuerADCS} {
		for want, names := range map[string]Names{
			"CN={{AAD_Device_ID}},OU=scp_1 ":       {Intune: []string{managedCommonName}}, // cloud-only Windows, no list at all
			"CN={{AAD_Device_ID}},OU=scp_1":        {Intune: []string{managedCommonName}, DNS: []string{"*.example.test"}},
			"CN=Device-{{AAD_Device_ID}},OU=scp_1": {Intune: []string{managedCommonName}, CommonNames: []string{"Device-*"}},
			"":                                     {Intune: []string{managedCommonName}, CommonNames: []string{"kiosk"}, DNS: []string{"*.example.test"}},
		} {
			p := Profile{ID: "scp_1", Issuer: issuer, Settings: Settings{Authorization: AuthIntune, KeyTypes: []string{"rsa-2048"}, Names: names}}
			subject, dns := p.intuneSubject()
			if subject != strings.TrimSpace(want) || dns != "" {
				t.Errorf("%s %+v: %q and %q", issuer, names, subject, dns)
			}
			if subject != "" {
				cn, mark, _ := strings.Cut(strings.Replace(strings.TrimPrefix(subject, "CN="), intuneDevice, entraID, 1), ",OU=")
				if err := p.allow(&request{keyType: "rsa-2048", identity: identity{Subject: []attribute{{"CN", cn}, {"OU", mark}}}}); err != nil {
					t.Errorf("the profile refuses %q: %v", cn, err)
				}
			}
		}
	}
}

// Switching to managed names after a request is stored must not issue it.
func TestIssueChecksTheRecord(t *testing.T) {
	t.Parallel()
	w, _, p := managing(t, 0, store.EnvLab, nil, nil)
	r, err := parseCSR(w.asks(p, 1, "x", only(entraID)).csr(), false)
	w.ok(err)
	for tenant, want := range map[string]bool{"": false, intunedouble.Tenant: true} {
		err := w.s.ca.DB.Tx(w.ctx, func(tx *sql.Tx) error {
			row := record{id: store.NewID("scr"), profile: p.ID, transaction: "t" + tenant, kind: "19", hash: r.hash + tenant, key: r.key, keyType: r.keyType, identity: r.identity, state: stateIssuing}
			row.material = []byte(store.JSONString(material{PublicKey: r.csr.RawSubjectPublicKeyInfo, Subject: r.subject, Intune: tenant}))
			if _, err := tx.ExecContext(w.ctx, `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,replaces,identity,key_type,material,state,created_ms,updated_ms)
				VALUES(?,?,?,?,?,?,'',?,?,?,?,1,1)`, row.id, p.ID, row.transaction, row.kind, row.hash, row.key, store.JSONString(row.identity), row.keyType, row.material, row.state); err != nil {
				return err
			}
			return w.s.issue(w.ctx, tx, p, &row, "", "")
		})
		var no *refusal
		if want != (err == nil) || !want && (!errors.As(err, &no) || no.cause != causeUnconfirmed) {
			t.Errorf("answer of %q: %v", tenant, err)
		}
	}
}

// berMessage encodes a message the way a program does that streams it: without
// lengths, and with the content in pieces. Apple devices did so towards NDES.
func berMessage(t *testing.T, raw []byte) []byte {
	t.Helper()
	type info struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	var outer info
	if _, err := asn1.Unmarshal(raw, &outer); err != nil {
		t.Fatal(err)
	}
	var signed []asn1.RawValue
	if _, err := asn1.Unmarshal(outer.Content.Bytes, &signed); err != nil {
		t.Fatal(err)
	}
	var inner info
	if _, err := asn1.Unmarshal(signed[2].FullBytes, &inner); err != nil {
		t.Fatal(err)
	}
	open := func(tag byte, parts ...[]byte) []byte {
		return append(append([]byte{tag, 0x80}, slices.Concat(parts...)...), 0, 0)
	}
	var content []byte
	if _, err := asn1.Unmarshal(inner.Content.Bytes, &content); err != nil {
		t.Fatal(err)
	}
	half := len(content) / 2
	octets := open(0x24, marshal(t, content[:half]), marshal(t, content[half:]))
	parts := [][]byte{signed[0].FullBytes, signed[1].FullBytes, open(0x30, marshal(t, inner.Type), open(0xa0, octets))}
	for _, rest := range signed[3:] {
		parts = append(parts, rest.FullBytes)
	}
	return open(0x30, marshal(t, outer.Type), open(0xa0, open(0x30, parts...)))
}

// What phones and Macs send, as far as public sources show it. This proves how
// VERNIMP reads such a request, not that a device works.
//
//   - Apple: the keys of the SCEP payload (github.com/apple/device-management,
//     com.apple.security.scep.yaml) and the logs of a device in "Troubleshoot
//     device to NDES server communication" of Microsoft: GET, SHA-512, 3DES.
//   - Android: the same page names org.jscep; its Capabilities and Client classes
//     choose SHA-512 or SHA-256, AES and POST, and sign with the subject of the
//     request.
func TestRequestsInTheShapeOfPhones(t *testing.T) {
	t.Parallel()
	w, service, p := managing(t, 0, store.EnvLab, func(in *ProfileInput) {
		in.Names.Intune = []string{managedCommonName, managedSubject}
		in.Names.UPNSuffixes = []string{"example.test"}
	}, nil)
	usage := pkix.Extension{Id: oidKeyUsage, Critical: true, Value: []byte{3, 2, 5, 0xa0}}
	names := p.expected([]string{"CN=" + entraID, "O=Example"}, "UPN:zoe@example.test")
	content := x509.CertificateRequest{RawSubject: subjectOf(t, []field{{oidCN, text(asn1.TagPrintableString, entraID)}}, []field{utf8Field(oidO, "Example")}),
		ExtraExtensions: []pkix.Extension{usage, userSAN(t, "zoe@example.test")}}
	device := func(slot int, challenge string) *client {
		service.Expect(challenge, names)
		return w.asks(p, slot, challenge, content)
	}
	_, _, caps := w.get(p, "operation=GetCACaps&message=SCEP%20Authority%5C%20")
	for _, want := range []string{"POSTPKIOperation", "SHA-256", "SHA-512", "AES", "SCEPStandard", "Renewal"} {
		if !slices.Contains(strings.Fields(string(caps)), want) {
			t.Errorf("%s is not announced: %q", want, caps)
		}
	}
	get := func(d *client, raw []byte) answer {
		t.Helper()
		status, _, body := w.get(p, "operation=PKIOperation&message="+url.QueryEscape(base64.StdEncoding.EncodeToString(raw)))
		if status != http.StatusOK {
			t.Fatalf("GET: HTTP %d", status)
		}
		return d.read(body)
	}
	for i, digest := range []asn1.ObjectIdentifier{pkcs7.OIDDigestAlgorithmSHA256, pkcs7.OIDDigestAlgorithmSHA512} {
		apple := device(2*i+1, "apple "+digest.String())
		if got := get(apple, apple.message(wire.PKCSReq, apple.csr(), wrapping{digest: digest})); got.status != wire.SUCCESS {
			t.Errorf("a GET request with %s: %v", digest, got)
		}
		android := device(2*i+2, "android "+digest.String())
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), RawSubject: android.template.RawSubject, NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(time.Hour)},
			&x509.Certificate{RawSubject: android.template.RawSubject}, android.key.Public(), android.key)
		w.ok(err)
		android.signer, err = x509.ParseCertificate(der)
		w.ok(err)
		if got := android.send(android.message(wire.PKCSReq, android.csr(), wrapping{digest: digest})); got.status != wire.SUCCESS {
			t.Errorf("a POST request with %s: %v", digest, got)
		}
	}
	streamed := device(5, "streamed")
	if got := streamed.send(berMessage(t, streamed.message(wire.PKCSReq, streamed.csr(), wrapping{}))); got.status != wire.SUCCESS {
		t.Errorf("a request in pieces: %v", got)
	}
	// What stays refused, with a cause that says so.
	old := device(6, "old")
	old.wantRefusal(get(old, old.message(wire.PKCSReq, nil, wrapping{content: tripleDES(t, old.csr(), old.ra[0])})), wire.BadAlg, causeTripleDES)
	old.wantRefusal(old.send(old.message(wire.PKCSReq, old.csr(), wrapping{digest: pkcs7.OIDDigestAlgorithmSHA1})), wire.BadAlg, causeAlgorithm)
}

// A release has the option off: no new profile leaves names to Intune, and one
// that lists its names is created as before.
func TestAReleaseLeavesNoNamesToIntune(t *testing.T) {
	w := newWorld(t, store.EnvLab, nil)
	w.s.opts.IntuneNames = false
	for _, kinds := range [][]string{{managedCommonName}, {managedSubject}, managedKinds} {
		in := ProfileInput{Settings: Settings{Authorization: AuthIntune, Names: Names{Intune: slices.Clone(kinds), CommonNames: []string{"Device-*"}}}}
		if _, _, err := w.s.CreateProfile(w.ctx, "admin", in); !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "this release cannot leave names to Intune") {
			t.Errorf("%v: %v", kinds, err)
		}
	}
	if w.s.OffersIntuneNames() {
		t.Error("the server offers it")
	}
}

// A database of a build between two releases can hold such a profile.
func TestAReleaseKeepsAStoredProfileWithNamesOfIntuneOff(t *testing.T) {
	t.Parallel()
	w, service, p := managing(t, 0, store.EnvLab, nil, nil)
	service.Expect("good", intunedouble.Names{Subject: []string{"CN=" + entraID, "OU=" + p.ID}})
	d := w.device(p, 1, "good", entraID)
	d.id = "txn-closed"
	d.template = x509.CertificateRequest{RawSubject: subjectOf(t, []field{utf8Field(oidCN, entraID)}, []field{utf8Field(oidOU, p.ID)})}
	raw := d.message(wire.PKCSReq, d.csr(), wrapping{})
	w.s.opts.IntuneNames = false
	ask := func() int {
		status, _ := w.post(p.URL, raw)
		return status
	}
	if got := ask(); got != http.StatusNotFound {
		t.Errorf("the closed profile answers with %d", got)
	}
	if w.count("SELECT count(*) FROM scep_requests WHERE state='issued'") != 0 {
		t.Error("a certificate was issued")
	}
	stored, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	if stored.Enabled || stored.Status != "disabled" {
		t.Errorf("the stored profile is on: %v %s", stored.Enabled, stored.Status)
	}
	on := true
	_, _, err = w.s.UpdateProfile(w.ctx, "admin", p.ID, ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings, Enabled: &on})
	if !errors.Is(err, ErrInput) || !strings.Contains(err.Error(), "stays off") {
		t.Errorf("turned on again: %v", err)
	}
	// The request itself was good.
	w.s.opts.IntuneNames = true
	if got := ask(); got != http.StatusOK || w.count("SELECT count(*) FROM scep_requests WHERE state='issued'") != 1 {
		t.Errorf("with the mode on: %d", got)
	}
}
