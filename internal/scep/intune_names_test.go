package scep

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

const testSID = "S-1-5-21-1-2-3-1104"

// resolved is what a device can get for each variable that Intune documents.
var resolved = map[string]string{
	"AAD_Device_ID": "0f0e0d0c-1b1a-4998-8776-554433221100", "AzureADDeviceId": "0f0e0d0c-1b1a-4998-8776-554433221100", "DeviceId": "1f0e0d0c-1b1a-4998-8776-554433221100",
	"Device_Serial": "SN1234", "SerialNumber": "SN1234", "SERIALNUMBER": "SN1234", "Device_IMEI": "350000000000001", "IMEINumber": "350000000000001", "IMEI": "350000000000001", "MEID": "A0000000000001",
	"WiFiMacAddress": "02005E100001", "DeviceName": "PC01", "FullyQualifiedDomainName": "PC01.ad.example.test",
	"UserName": "alex.example", "UserPrincipalName": "alex.example@example.test", "EmailAddress": "alex.example@example.test", "OnPremisesUserPrincipalName": "alex.example@example.test",
	"OnPremisesSamAccountName": "aexample", "OnPremisesSecurityIdentifier": testSID, "GivenName": "Alex", "SurName": "Example", "Department": "Sales",
}

func resolve(text string) string {
	for name, value := range resolved {
		text = strings.ReplaceAll(text, "{{"+name+"}}", value)
	}
	return text
}

// graphProfile is a profile as Graph sends it. An alternative name is written
// like dns|text.
func graphProfile(name, format string, urls []string, sans ...string) map[string]any {
	kinds := map[string]string{"dns": "domainNameService", "email": "emailAddress", "upn": "userPrincipalName", "uri": "universalResourceIdentifier"}
	list := []any{}
	for _, s := range sans {
		kind, text, _ := strings.Cut(s, "|")
		if known := kinds[kind]; known != "" {
			kind = known
		}
		list = append(list, map[string]any{"sanType": kind, "name": text})
	}
	c := configuration(name, format, urls...)
	if urls == nil {
		delete(c, "scepServerUrls")
	}
	c["subjectAlternativeNameType"], c["customSubjectAlternativeNames"], c["certificateStore"] = "none", list, "user"
	return c
}

func (n ProposedNames) text() string {
	var out []string
	for _, e := range n.Missing {
		out = append(out, e.List+" "+e.Value)
	}
	for _, o := range n.Open {
		out = append(out, "open "+o.List)
	}
	return strings.Join(out, "; ")
}

// asIntune is the request that a device makes for such a profile.
func asIntune(t *testing.T, format string, sans []string) x509.CertificateRequest {
	t.Helper()
	oids := map[string]asn1.ObjectIdentifier{"CN": {2, 5, 4, 3}, "O": {2, 5, 4, 10}, "OU": {2, 5, 4, 11}, "C": {2, 5, 4, 6}, "ST": {2, 5, 4, 8}, "S": {2, 5, 4, 8}, "L": {2, 5, 4, 7},
		"SERIALNUMBER": {2, 5, 4, 5}, "E": {1, 2, 840, 113549, 1, 9, 1}, "DC": {0, 9, 2342, 19200300, 100, 1, 25}}
	var out x509.CertificateRequest
	for part := range strings.SplitSeq(resolve(format), ",") {
		key, value, _ := strings.Cut(part, "=")
		out.Subject.ExtraNames = append(out.Subject.ExtraNames, pkix.AttributeTypeAndValue{Type: oids[strings.TrimSpace(key)], Value: value})
	}
	entries := []asn1.RawValue{}
	for _, s := range sans {
		kind, value, _ := strings.Cut(resolve(s), "|")
		if kind == "upn" {
			der, err := encodeUPN(value)
			if err != nil {
				t.Fatal(err)
			}
			entries = append(entries, asn1.RawValue{FullBytes: der})
			continue
		}
		entries = append(entries, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: map[string]int{"email": 1, "dns": 2, "uri": 6}[kind], Bytes: []byte(value)})
	}
	if len(entries) != 0 {
		out.ExtraExtensions = []pkix.Extension{{Id: oidSAN, Value: marshal(t, entries)}}
	}
	return out
}

func proposedBy(t *testing.T, w *world, d *intunedouble.Double, p Profile, profiles ...any) IntuneProfiles {
	t.Helper()
	d.Configurations("", profiles)
	out, err := w.s.ReadIntuneProfiles(w.ctx, "admin", p.ID)
	w.ok(err)
	if out.State != profilesRead || len(out.Items) != len(profiles) {
		t.Fatalf("reading = %+v", out)
	}
	return out
}

// nothingAllowed is a profile whose only entry fits none of the names below.
func nothingAllowed(t *testing.T, w *world) Profile {
	t.Helper()
	p, _ := w.profile("Names", AuthIntune, func(in *ProfileInput) {
		in.Intune = &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}
		in.Names = Names{DNS: []string{"unrelated.example.org"}}
	})
	p, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	return p
}

func (w *world) take(p Profile, names Names) (Profile, error) {
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	in.Names = names
	_, _, err := w.s.UpdateProfile(w.ctx, "admin", p.ID, in)
	if err != nil {
		return p, err
	}
	return w.s.Profile(w.ctx, p.ID)
}

// Every entry can be saved, a device of that Intune profile is then allowed and
// was not before, and a second comparison finds nothing.
func TestProposedNamesAreSavedAndAllowTheDevice(t *testing.T) {
	t.Parallel()
	w, d, _ := managed(t, 0)
	p := nothingAllowed(t, w)
	d.Register(p.IntuneCertificate.PEM)
	type names struct {
		format string
		sans   []string
		want   string
	}
	sid := "uri|" + sidURI + "{{OnPremisesSecurityIdentifier}}"
	cases := []names{
		{"CN={{DeviceName}}", []string{"dns|{{DeviceName}}.ad.example.test"}, "dns *.ad.example.test; commonNames *"},
		{"CN={{DeviceName}}.AD.example.test", []string{"dns|{{DeviceName}}.ad.example.test"}, "dns *.ad.example.test"},
		{"CN={{DeviceName}}.ad.example.test", nil, "dns *.ad.example.test"},
		{"CN=PC-{{SerialNumber}}-{{DeviceName}}x", []string{sid}, "uriPrefixes " + sidURI + "; commonNames PC-*-*x"},
		{"CN={{UserName}}{{DeviceId}}", []string{"dns|vpn.example.test", "dns|a-{{DeviceName}}-{{IMEI}}.example.test", "dns|b{{DeviceId}}.example.test"}, "dns vpn.example.test; dns *.example.test; commonNames *"},
		{"CN={{UserName}},O=Example,OU=Mobile {{Department}},ST=Vienna,L=Vienna,C=AT,DC=example,SERIALNUMBER={{SerialNumber}}", []string{"upn|{{UserName}}@Example.test", "email|{{UserName}}@mail.example.test"},
			"emailDomains mail.example.test; upnSuffixes example.test; commonNames *; subject O=Example; subject OU=Mobile *; subject ST=Vienna; subject L=Vienna; subject C=AT; subject DC=example; subject SERIALNUMBER=*"},
		{"CN=kiosk,E={{UserName}}@example.test,S=Vienna", nil, "commonNames kiosk; subject EMAILADDRESS=*@example.test; subject ST=Vienna"},
		{"CN=kiosk,E=service-{{UserName}}@example.test", nil, "commonNames kiosk; subject EMAILADDRESS=service-*@example.test"},
		{"CN=kiosk,E=desk@example.test", nil, "commonNames kiosk; subject EMAILADDRESS=desk@example.test"},
		{"CN=x", []string{"uri|IntuneDeviceId://{{DeviceId}}", "uri|https://example.test/devices/{{DeviceId}}/a", "uri|https://example.test/fixed", "uri|urn:uuid:{{DeviceId}}", "uri|https://example.org/pc-{{DeviceName}}"},
			"uriPrefixes IntuneDeviceId://; uriPrefixes https://example.test/devices/; uriPrefixes https://example.test/fixed; uriPrefixes urn:uuid:; uriPrefixes https://example.org/; commonNames x"},
	}
	for name := range resolved {
		if name != "OnPremisesSecurityIdentifier" { // documented for a URI only
			cases = append(cases, names{"CN=Device {{" + name + "}}", nil, "commonNames Device *"})
		}
		if slices.Contains(labelVariables, name) {
			cases = append(cases, names{"CN=x", []string{"dns|{{" + name + "}}.example.test"}, "dns *.example.test; commonNames x"})
		}
	}
	for i, c := range cases {
		out := proposedBy(t, w, d, p, graphProfile("one", c.format, []string{p.URL}, c.sans...))
		got := out.Items[0].Names
		if want := strings.Split(c.want, "; "); got == nil || !sameSet(strings.Split(got.text(), "; "), want) {
			t.Errorf("%s %v\n got %+v\nwant %s", c.format, c.sans, got, c.want)
			continue
		}
		// Not allowed before, allowed afterwards, all the way to the certificate.
		challenge := fmt.Sprint("challenge ", i)
		expect := intunedouble.Names{}
		request := asIntune(t, c.format, c.sans)
		for part := range strings.SplitSeq(resolve(c.format), ",") {
			expect.Subject = append(expect.Subject, strings.Replace(part, "S=", "ST=", map[bool]int{true: 1}[strings.HasPrefix(part, "S=")]))
		}
		for _, s := range c.sans {
			kind, value, _ := strings.Cut(resolve(s), "|")
			expect.SANs = append(expect.SANs, strings.ToUpper(kind)+":"+value)
		}
		d.Expect(challenge, expect)
		ask := func(id string) answer {
			device := w.device(p, 1, challenge, id)
			device.template, device.id = request, id
			return device.enroll()
		}
		if a := ask(fmt.Sprint("before ", i)); a.status != wire.FAILURE {
			t.Errorf("%s %v was allowed without the entries: %v", c.format, c.sans, a)
		}
		names := p.Names
		for _, e := range got.Missing {
			names = names.with(e.NameEntry)
		}
		allowed, err := w.take(p, names)
		if err != nil {
			t.Errorf("%s: saving is refused: %v", c.format, err)
			continue
		}
		if a := ask(fmt.Sprint("after ", i)); a.status != wire.SUCCESS {
			t.Errorf("%s %v is refused with the entries: %v", c.format, c.sans, a)
		}
		if again := proposedBy(t, w, d, allowed, graphProfile("one", c.format, []string{p.URL}, c.sans...)).Items[0].Names; len(again.Missing)+len(again.Open) != 0 {
			t.Errorf("%s: still missing %+v", c.format, again)
		}
		if _, err := w.take(p, p.Names); err != nil {
			t.Fatal(err)
		}
		w.clk.Advance(2 * time.Minute)
	}
}

func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// What the text does not show is said and never becomes an entry.
func TestProposedNamesGuessNothing(t *testing.T) {
	t.Parallel()
	w, d, _ := managed(t, 0)
	p := nothingAllowed(t, w)
	d.Register(p.IntuneCertificate.PEM)
	sid := "uri|" + sidURI
	for _, c := range []struct {
		san, want, says string
	}{
		{"upn|{{UserPrincipalName}}", "open upnSuffixes", "does not show the domain"},
		{"upn|{{EmailAddress}}", "open upnSuffixes", "does not show the domain"},
		{"email|{{EmailAddress}}", "open emailDomains", "does not show the domain"},
		{"email|{{OnPremisesUserPrincipalName}}", "open emailDomains", "does not show the domain"},
		{"upn|{{UserName}}@{{DeviceName}}.example.test", "open upnSuffixes", "has a variable"},
		{"upn|{{Something_New}}", "open upnSuffixes", "does not know the values"},
		{"upn|{{DeviceName}}", "open ", "no at sign"},
		{"upn|{{UserPrincipalName}}@example.test", "open ", "more than one at sign"},
		{"upn|a@b@example.test", "open ", "more than one at sign"},
		{"email|@example.test", "open ", "as an address"},
		{"email|a b@example.test", "open ", "as an address"},
		{"email|{{UserName}}@example", "open ", "as an address"},
		{"dns|{{FullyQualifiedDomainName}}", "open dns", "does not show the domain"},
		{"dns|{{DeviceName}}", "open ", "has no domain"},
		{"dns|{{DeviceName}}.{{Something_New}}.test", "open dns", "has a variable"},
		{"dns|{{UserName}}.example.test", "open dns", "can contain a dot"},
		{"dns|{{FullyQualifiedDomainName}}.example.test", "open dns", "can contain a dot"},
		{"dns|{{DeviceName}}.local", "open dns", "domain with a dot"},
		{"dns|*.example.test", "open ", "wildcard"},
		{"dns|{{DeviceName}}*.example.test", "open ", "wildcard"},
		{"dns|{{DeviceName}}..example.test", "open ", "as a DNS name"},
		{"dns|{{DeviceName}} x.example.test", "open ", "as a DNS name"},
		{"uri|{{DeviceId}}", "open uriPrefixes", "does not show"},
		{"uri|https://{{DeviceName}}.example.test/x", "open uriPrefixes", "does not show"},
		{"uri|https://example.test{{DeviceName}}/", "open uriPrefixes", "does not show"},
		{"uri|tag:{{OnPremisesSecurityIdentifier}}", "open uriPrefixes", "does not show"},
		{"uri|tag://{{DeviceId}}", "open uriPrefixes", "does not show"},
		{"uri|https://user@example.test/{{DeviceId}}", "open ", "as a URI"},
		{"uri|https://example.test/../{{DeviceId}}", "open ", "as a URI"},
		{"uri|no scheme/{{DeviceId}}", "open ", "as a URI"},
		// None of these may open every account.
		{sid, "open uriPrefixes", "every Windows account"},
		{sid + "S-1-5-21-1-2-3-{{DeviceId}}", "open uriPrefixes", "every Windows account"},
		{sid + "{{DeviceId}}", "open uriPrefixes", "every Windows account"},
		{sid + "{{DeviceId}}-fixed", "open uriPrefixes", "every Windows account"},
		{sid + "{{OnPremisesSecurityIdentifier}}-fixed", "open uriPrefixes", "every Windows account"},
		{sid + "{{OnPremisesSecurityIdentifier}}{{OnPremisesSecurityIdentifier}}", "open uriPrefixes", "every Windows account"},
		{sid + "x{{OnPremisesSecurityIdentifier}}", "open uriPrefixes", "every Windows account"},
		{"uri|tag:microsoft.com,2022-09-14:s{{DeviceId}}", "open uriPrefixes", "every Windows account"},
		{"uri|TAG:microsoft.com,2022-09-14", "open uriPrefixes", "every Windows account"},
		{"uri|https://example.test/{DeviceId}", "open ", "cannot read"},
		{"dns|{{DeviceName}}.example\u202e.test", "open ", "cannot read"},
		{"dns|", "open ", "cannot read"},
		{"customAzureADAttribute|x", "open ", "cannot read"},
	} {
		got := proposedBy(t, w, d, p, graphProfile("one", "CN=x", []string{p.URL}, c.san)).Items[0].Names
		if got == nil || got.text() != "commonNames x; "+c.want || !strings.Contains(got.Open[0].Reason, c.says) {
			t.Errorf("%s = %+v, want %q", c.san, got, c.want)
		}
	}
	for _, c := range []struct{ format, want, says string }{
		{`CN="{{OnPrem_Distinguished_Name}}"`, "open commonNames", "special characters"},
		{"CN={{OnPrem_Distinguished_Name}}", "commonNames *; open subject", "several fields"},
		{"CN=x,E={{EmailAddress}}", "commonNames x; open subject", "EMAILADDRESS=*@example.test"},
		{"CN=x,G={{GivenName}}", "commonNames x; open ", "subject field G"},
		{"CN=x,OU=", "commonNames x; open ", "empty field"},
		{"CN=x,CN=y", "commonNames x; open ", "more than one common name"},
		{"CN=Print*", "open commonNames", "asterisk"},
		{"CN=x,OU=*", "commonNames x; open subject", "asterisk"},
		{"CN=x,E=a*b@example.test", "commonNames x; open subject", "asterisk"},
		{"CN=x,E=a*{{UserName}}@example.test", "commonNames x; open subject", "asterisk"},
		{"CN=" + strings.Repeat("a", 65), "open ", "longer"},
		{"CN=x\nOU=y", "open commonNames", "special characters"},
		{"CN=x+OU=y", "open commonNames", "special characters"},
		{"XX=y,CN=x", "open commonNames", "cannot read"},
		{"", "open commonNames", "sent no text"},
	} {
		got := proposedBy(t, w, d, p, graphProfile("one", c.format, []string{p.URL})).Items[0].Names
		if got == nil || got.text() != c.want || !strings.Contains(got.Open[0].Reason, c.says) {
			t.Errorf("%q = %+v, want %q", c.format, got, c.want)
		}
	}
	// Ready-made formats and an older profile that only names a kind.
	preset := graphProfile("one", "", []string{p.URL})
	preset["subjectNameFormat"], preset["subjectAlternativeNameType"], preset["customSubjectAlternativeNames"] = "commonNameIncludingEmail", "userPrincipalName", nil
	if got := proposedBy(t, w, d, p, preset).Items[0].Names; got.text() != "commonNames *; open upnSuffixes; open subject" {
		t.Errorf("preset = %+v", got)
	}
	preset["subjectNameFormat"] = "commonNameAsSomethingNew"
	if got := proposedBy(t, w, d, p, preset).Items[0].Names; got.text() != "open upnSuffixes; open commonNames" {
		t.Errorf("unknown format = %+v", got)
	}
	many := make([]string, maxNames+1)
	for i := range many {
		many[i] = fmt.Sprintf("dns|h%d.example.test", i)
	}
	if got := proposedBy(t, w, d, p, graphProfile("one", "CN=x", []string{p.URL}, many...)).Items[0].Names; got.text() != "open " {
		t.Errorf("too many names = %+v", got)
	}
}

// An entry that leaves out fixed text of Intune names that text.
func TestProposedNamesSayWhereTheyAreWider(t *testing.T) {
	t.Parallel()
	p := Profile{Issuer: issuerVernimp, Settings: Settings{Authorization: AuthIntune}}
	for _, c := range []struct {
		kind, text, value string
		wider             bool
	}{
		{intune.SANDNS, "PC-{{DeviceName}}.example.test", "*.example.test", true},
		{intune.SANDNS, "{{DeviceName}}.example.test", "*.example.test", false},
		{intune.SANDNS, "vpn.example.test", "vpn.example.test", false},
		{intune.SANEmail, "service-{{UserName}}@example.test", "example.test", true},
		{intune.SANUPN, "desk@example.test", "example.test", true},
		{intune.SANUPN, "{{UserName}}@example.test", "example.test", false},
		{intune.SANURI, "https://example.test/pc-{{DeviceName}}", "https://example.test/", true},
		{intune.SANURI, "https://example.test/{{DeviceId}}/a", "https://example.test/", true},
		{intune.SANURI, "https://example.test/{{DeviceId}}", "https://example.test/", false},
		{intune.SANURI, sidURI + "{{onpremisessecurityidentifier}}", sidURI, false},
	} {
		got := p.compareNames(intune.CertificateProfile{Format: "custom", Custom: "CN=" + c.text, Alternatives: []intune.AlternativeName{{Kind: c.kind, Text: c.text}}})
		var want []string
		if c.wider {
			want = []string{c.text}
		}
		if len(got.Missing) != 1 || got.Missing[0].Value != c.value || !slices.Equal(got.Missing[0].Wider, want) {
			t.Errorf("%s = %+v, want %s, wider %t", c.text, got, c.value, c.wider)
		}
	}
	// One entry for several names tells about each of them. A common name without
	// alternative names becomes a DNS name.
	both := p.compareNames(intune.CertificateProfile{Format: "custom", Custom: "CN=x", Alternatives: []intune.AlternativeName{
		{Kind: intune.SANDNS, Text: "{{DeviceName}}.example.test"}, {Kind: intune.SANDNS, Text: "a-{{DeviceName}}.example.test"}, {Kind: intune.SANDNS, Text: "b-{{DeviceName}}.example.test"}}})
	if got := both.Missing[0].Wider; !slices.Equal(got, []string{"a-{{DeviceName}}.example.test", "b-{{DeviceName}}.example.test"}) {
		t.Errorf("two names = %q", got)
	}
	if got := p.compareNames(intune.CertificateProfile{Format: "custom", Custom: "CN=PC-{{DeviceName}}.example.test"}); got.text() != "dns *.example.test" || len(got.Missing[0].Wider) != 1 {
		t.Errorf("common name = %+v", got)
	}
}

// Next to common names managed by Intune, a list applies to every common name.
// The comparison and the rule for requests have to agree.
func TestProposedNamesNextToManagedCommonNames(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		format string
		sans   []string
		list   []string
		want   string
	}{
		{"CN={{DeviceName}}.example.test", []string{"{{DeviceName}}.example.test"}, []string{"Kiosk"}, "commonNames *.example.test"},
		{"CN={{DeviceName}}.example.test", nil, []string{"Kiosk"}, "commonNames *.example.test"},
		{"CN={{DeviceName}}.example.test", []string{"{{DeviceName}}.example.test"}, []string{"*.example.test"}, ""},
		{"CN={{DeviceName}}.example.test", []string{"{{DeviceName}}.example.test"}, nil, ""},
	} {
		p := Profile{ID: "scp_x", Issuer: issuerVernimp, Settings: Settings{Authorization: AuthIntune, KeyTypes: []string{"rsa-2048"},
			Names: Names{Intune: []string{managedCommonName}, CommonNames: c.list, DNS: []string{"*.example.test"}}}}
		f := intune.CertificateProfile{Format: "custom", Custom: c.format + ",OU=scp_x"}
		r := &request{keyType: "rsa-2048", identity: identity{Subject: []attribute{{"CN", resolve(c.format[3:])}, {"OU", "scp_x"}}}}
		for _, s := range c.sans {
			f.Alternatives = append(f.Alternatives, intune.AlternativeName{Kind: intune.SANDNS, Text: s})
			r.identity.SANs = append(r.identity.SANs, pki.SAN{Type: pki.SANDNS, Value: resolve(s)})
		}
		got := p.compareNames(f)
		if got.text() != c.want {
			t.Errorf("%s %v with %v = %q, want %q", c.format, c.sans, c.list, got.text(), c.want)
		}
		if err := p.allowAsSent(r); (err == nil) != (c.want == "") {
			t.Errorf("%s %v with %v: the rule says %v", c.format, c.sans, c.list, err)
		}
		for _, e := range got.Missing {
			p.Names = p.Names.with(e.NameEntry)
		}
		if err := p.allowAsSent(r); err != nil {
			t.Errorf("%s %v with %v is refused with the entries: %v", c.format, c.sans, c.list, err)
		}
	}
}

// Without a list, a common name that Intune manages still has to be a device ID
// or an allowed DNS name in a certificate for servers.
func TestProposedNamesForServersWithManagedCommonNames(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		usage, cn, san, want string
		after                bool // allowed with the entries
	}{
		{"server_auth", "{{DeviceName}}.other.example.org", "", "dns *.other.example.org", true},
		{"server_auth", "{{DeviceName}}.other.example.org", "{{DeviceName}}.example.test", "dns *.other.example.org", true},
		{"server_auth", "{{DeviceName}}.example.test", "", "", true},
		{"server_auth", "{{DeviceName}}.example.test", "{{DeviceName}}.example.test", "", true},
		{"server_auth", "{{AAD_Device_ID}}", "", "", true},
		{"server_auth", "{{DeviceName}}", "", "open ", false},
		{"server_auth", "PC-{{AAD_Device_ID}}", "", "open ", false},
		{"server_auth", "{{FullyQualifiedDomainName}}", "", "open dns", false},
		{"client_auth", "{{DeviceName}}", "", "", true},
	} {
		p := Profile{ID: "scp_x", Issuer: issuerVernimp, Settings: Settings{Authorization: AuthIntune, KeyTypes: []string{"rsa-2048"}, ExtendedUsage: []string{c.usage},
			Names: Names{Intune: []string{managedCommonName}, DNS: []string{"*.example.test"}}}}
		f := intune.CertificateProfile{Format: "custom", Custom: "CN=" + c.cn + ",OU=scp_x"}
		r := &request{keyType: "rsa-2048", identity: identity{Subject: []attribute{{"CN", resolve(c.cn)}, {"OU", "scp_x"}}}}
		if c.san != "" {
			f.Alternatives = []intune.AlternativeName{{Kind: intune.SANDNS, Text: c.san}}
			r.identity.SANs = []pki.SAN{{Type: pki.SANDNS, Value: resolve(c.san)}}
		}
		got := p.compareNames(f)
		if got.text() != c.want {
			t.Errorf("%+v: got %+v", c, got)
		}
		if err := p.allowAsSent(r); (err == nil) != (c.want == "") {
			t.Errorf("%+v: the rule says %v", c, err)
		}
		for _, e := range got.Missing {
			p.Names = p.Names.with(e.NameEntry)
		}
		if err := p.allowAsSent(r); (err == nil) != c.after {
			t.Errorf("%+v: with the entries the rule says %v", c, err)
		}
	}
}

// What the parser or the rules refuse whatever the lists say is named, with no
// list to enter it in. Each case goes through the parser and the rules too.
func TestProposedNamesSayWhatNoRequestMayHave(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 60) + ".example.test"
	for _, c := range []struct {
		managed bool
		format  string
		sans    []string
		says    string // empty if the request is fine
	}{
		{false, "CN=x", []string{"dns|a.example.test", "upn|j\u00f6rg@example.test", "uri|https://example.test/a"}, ""},
		{false, "CN=x", []string{"dns|a.example.test", "dns|A.example.test"}, "more than once"},
		{false, "CN=x", []string{"uri|urn:uuid:{{DeviceId}}", "uri|urn:uuid:{{DeviceId}}"}, "more than once"},
		{false, "CN=x", []string{"dns|192.0.2.1"}, "as a DNS name"},
		{false, "CN=x", []string{"email|j\u00f6rg@example.test"}, "as an alternative name"},
		{false, "CN=x", []string{"uri|https://example.test/j\u00f6rg"}, "as an alternative name"},
		{false, "CN=x", []string{"uri|https://example.test/a b"}, "as a URI"},
		{false, "CN=x", []string{"uri|https://a..example.test/b"}, "as a URI"},
		{false, "CN=x,DC=\u00f6", nil, "ASCII"},
		{false, "CN=x,E=j\u00f6rg@example.test", nil, "ASCII"},
		{false, "CN=" + long, []string{"dns|" + long}, "longer"},
		{true, "CN=x,OU=scp_x,O=Any,OU=More", nil, ""},
		{true, "CN=x,O=Any", nil, "OU=scp_x exactly once"},
		{true, "CN=x,OU=scp_x,OU=scp_x", nil, "OU=scp_x exactly once"},
		{true, "CN=x,OU=scp_x,O=a,O=b", nil, "more than once"},
		{true, "CN=x,OU=scp_x,O=a*", nil, "asterisk"},
		{true, "CN=x*,OU=scp_x", nil, "asterisk"},
		{true, "CN=,OU=scp_x", []string{"dns|a.example.test"}, "empty field"},
		{true, "CN=x,OU=scp_x,O=", nil, "empty field"},
		{true, "CN=x,OU=scp_x,E={{UserName}}", nil, "no at sign"},
		{true, "CN=x,OU=scp_x,E=\u00fc{{EmailAddress}}", nil, "ASCII"},
		{true, "CN=x,OU=scp_x,E={{EmailAddress}}", nil, ""},
		{true, "CN=x,OU=scp_x,E=x@{{DeviceName}}.\u00f6.example.test", nil, "ASCII"},
		// A device ID has 36 characters.
		{true, "CN={{AAD_Device_ID}}" + strings.Repeat("a", 28) + ",OU=scp_x", nil, ""},
		{true, "CN={{AAD_Device_ID}}" + strings.Repeat("a", 29) + ",OU=scp_x", nil, "longer"},
		{true, "CN=x,OU=scp_x,O={{DeviceId}}" + strings.Repeat("a", 92), nil, ""},
		{true, "CN=x,OU=scp_x,O={{DeviceId}}" + strings.Repeat("a", 93), nil, "longer"},
		{false, "CN={{AzureADDeviceId}}" + strings.Repeat("a", 29), nil, "longer"},
		{false, "CN={{AAD_Device_ID}}*" + strings.Repeat("a", 28), nil, "longer"},
		{false, "CN=x,E=\u00fc*{{EmailAddress}}", nil, "ASCII"},
		{false, "CN=x", []string{"dns|" + strings.Repeat("a", 27) + "{{DeviceId}}.example.test"}, ""},
		{false, "CN=x", []string{"dns|" + strings.Repeat("a", 28) + "{{DeviceId}}.example.test"}, "as a DNS name"},
	} {
		// The lists allow everything that they can.
		p := Profile{ID: "scp_x", Issuer: issuerVernimp, Settings: Settings{Authorization: AuthIntune, KeyTypes: []string{string(pki.ECDSAP256)}, KeyUsages: []string{"digital_signature"}, ExtendedUsage: []string{"client_auth"},
			Names: Names{DNS: []string{"*.example.test", "192.0.2.1"}, EmailDomains: []string{"example.test"}, UPNSuffixes: []string{"example.test"}, URIPrefixes: []string{"https://", "urn:uuid:"}}}}
		if c.managed {
			p.Names.Intune = managedKinds
		} else {
			p.Names.CommonNames, p.Names.Subject = []string{"*"}, map[string][]string{"OU": {"*"}, "O": {"*"}, fieldDomain: {"*"}, fieldEmail: {"*"}}
		}
		f := intune.CertificateProfile{Format: "custom", Custom: c.format}
		for _, s := range c.sans {
			kind, text, _ := strings.Cut(s, "|")
			f.Alternatives = append(f.Alternatives, intune.AlternativeName{Kind: map[string]string{"dns": intune.SANDNS, "email": intune.SANEmail, "upn": intune.SANUPN, "uri": intune.SANURI}[kind], Text: text})
		}
		got := p.compareNames(f)
		said := slices.ContainsFunc(got.Open, func(o OpenName) bool { return o.List == "" && strings.Contains(o.Reason, c.says) })
		if c.says == "" && got.text() != "" || c.says != "" && (!said || len(got.Missing) != 0) {
			t.Errorf("%s %v = %+v, want %q", c.format, c.sans, got, c.says)
		}
		template := asIntune(t, c.format, c.sans)
		der, err := x509.CreateCertificateRequest(rand.Reader, &template, key)
		if err == nil {
			var r *request
			if r, err = parseCSR(der, true); err == nil {
				err = p.allowAsSent(r)
			}
		}
		if (err == nil) != (c.says == "") {
			t.Errorf("%s %v: the request ends with %v", c.format, c.sans, err)
		}
	}
}

// Only what the profile does not allow yet is proposed, and only from the Intune
// profiles that send their devices here or do not say where.
func TestProposedNamesBelongToTheProfile(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0) // allows *.example.test, "Printer *" and O=Example
	other := w.s.opts.Origin + "/scep/scp_000000000000000000000000"
	out := proposedBy(t, w, d, p,
		graphProfile("1 here", "CN=Printer {{DeviceName}},O=Example", []string{other, p.URL}, "dns|{{DeviceName}}.example.test", "upn|{{UserPrincipalName}}"),
		graphProfile("2 elsewhere", "CN={{DeviceName}}", []string{"https://elsewhere.example.test/scep"}, "dns|{{DeviceName}}.elsewhere.example.test"),
		graphProfile("3 neighbour", "CN={{DeviceName}}", []string{other}),
		graphProfile("4 without", "CN=Kiosk", nil),
		graphProfile("5 empty", "CN=Kiosk", []string{}))
	got := map[string]string{}
	for _, i := range out.Items {
		got[i.Name[:1]] = fmt.Sprint(i.Here)
		if i.Names != nil {
			got[i.Name[:1]] += " " + i.Names.text()
		}
	}
	if want := (map[string]string{"1": "true open upnSuffixes", "2": "false", "3": "false", "4": "false commonNames Kiosk", "5": "false commonNames Kiosk"}); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("proposals = %v\nwant %v", got, want)
	}
	// After the administrator has entered a domain, only a look at it is left.
	names := p.Names.with(NameEntry{listUPN, "example.test"})
	p, err := w.take(p, names)
	w.ok(err)
	again := proposedBy(t, w, d, p, graphProfile("1 here", "CN=Printer 1", []string{p.URL}, "upn|{{UserPrincipalName}}")).Items[0].Names
	if len(again.Missing) != 0 || len(again.Open) != 1 || !again.Open[0].Listed {
		t.Errorf("with a domain = %+v", again)
	}
	raw, err := json.Marshal(again)
	w.ok(err)
	if want := `{"missing":[],"open":[{"list":"upnSuffixes","listed":true,"reason":"{{UserPrincipalName}} does not show the domain after the at sign."}]}`; string(raw) != want {
		t.Errorf("answer = %s", raw)
	}
}

// An entry covers another one only if it allows everything the other allows.
func TestCoveredNames(t *testing.T) {
	t.Parallel()
	n := Names{CommonNames: []string{"PC-*"}, DNS: []string{"*.example.test"}, URIPrefixes: []string{"https://example.test/a"}, UPNSuffixes: []string{"example.test"}, Subject: map[string][]string{"OU": {"A*Z"}}}
	for e, want := range map[NameEntry]bool{
		{listCommonNames, "PC-1*"}: true, {listCommonNames, "PC-*"}: true, {listCommonNames, "PC*"}: false, {listCommonNames, "*"}: false,
		{listDNS, "*.example.test"}: true, {listDNS, "a.example.test"}: true, {listDNS, "*.a.example.test"}: false,
		{listURI, "https://example.test/a/"}: true, {listURI, "https://example.test/"}: false, {listURI, "https://example.test/ab"}: false,
		{listUPN, "example.test"}: true, {listUPN, "a.example.test"}: false, {listEmail, "example.test"}: false,
		{listSubject, "OU=A*Z"}: true, {listSubject, "OU=A*"}: false, {listSubject, "O=AZ"}: false,
	} {
		if n.covers(e) != want {
			t.Errorf("covers %v = %t", e, !want)
		}
	}
}

// With AD CS the request goes to the CA unchanged, so a DNS common name needs an
// entry of its own. A public CA takes no other kind of name.
func TestProposedNamesDependOnTheCA(t *testing.T) {
	t.Parallel()
	of := func(issuer, format string, sans ...string) string {
		f := intune.CertificateProfile{Format: "custom", Custom: format}
		for _, s := range sans {
			f.Alternatives = append(f.Alternatives, intune.AlternativeName{Kind: intune.SANUPN, Text: s})
		}
		return Profile{Issuer: issuer, Settings: Settings{Authorization: AuthIntune}}.compareNames(f).text()
	}
	const pc = "CN={{DeviceName}}.example.test"
	for got, want := range map[string]string{
		of(issuerADCS, pc):                              "commonNames *.example.test",
		of(issuerVernimp, pc):                           "dns *.example.test",
		of(issuerACME, pc):                              "dns *.example.test",
		of(issuerACME, pc+",O=Any"):                     "dns *.example.test; subject O=Any",
		of(issuerACME, pc, "{{UserName}}@example.test"): "open ",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	managed := Profile{ID: "scp_x", Issuer: issuerVernimp, Settings: Settings{Authorization: AuthIntune, Names: Names{Intune: managedKinds}}}
	f := intune.CertificateProfile{Format: "custom", Custom: "CN={{AAD_Device_ID}},OU=scp_x,O=Any"}
	if got := managed.compareNames(f).text(); got != "" {
		t.Errorf("an entry would narrow what Intune manages: %s", got)
	}
}

// The CA can refuse what the rules of the profile accept. It is not proposed.
func TestProposedNamesRespectTheCA(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	full := p.Names
	for i := range 199 {
		full = full.with(NameEntry{listDNS, fmt.Sprintf("h%d.example.org", i)})
	}
	p, err := w.take(p, full)
	w.ok(err)
	got := proposedBy(t, w, d, p, graphProfile("one", "CN=Kiosk", []string{p.URL}, "dns|a.b.example.test")).Items[0].Names
	if got.text() != "commonNames Kiosk; open " || !strings.Contains(got.Open[0].Reason, "up to 200") {
		t.Errorf("with a full list = %+v", got)
	}
}

// A profile that cannot be saved as it is gets the reason and no entry.
func TestNoProposalForAProfileThatCannotBeSaved(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	// The CA became stricter after the profile was saved.
	_, err := w.s.db().ExecContext(w.ctx, "UPDATE scep_profiles SET policy=json_set(policy,'$.validityDays',1825) WHERE id=?", p.ID)
	w.ok(err)
	p, err = w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	if _, err := w.take(p, p.Names); err == nil {
		t.Fatal("the profile can be saved")
	}
	out := proposedBy(t, w, d, p, graphProfile("one", "CN=Kiosk", []string{p.URL}, "dns|a.b.example.test", "upn|{{UserPrincipalName}}"), graphProfile("two", "CN=Printer 1", []string{p.URL}))
	if got := out.Items[0].Names; got.text() != "open " || !strings.Contains(got.Open[0].Reason, "the validity exceeds what the CA allows") || !strings.Contains(got.Open[0].Reason, "Choose Edit") {
		t.Errorf("proposal = %+v", got)
	}
	if got := out.Items[1].Names; got.text() != "" {
		t.Errorf("with nothing missing = %+v", got)
	}
}

// Saving refuses every change of these profiles, so there is nothing to edit.
func TestNoProposalForAProfileThatStaysAsItIs(t *testing.T) {
	t.Parallel()
	w, d, p := managing(t, 0, store.EnvLab, nil, nil)
	format := graphProfile("one", "CN={{AAD_Device_ID}},OU="+p.ID, []string{p.URL}, "dns|a.example.test")
	if got := proposedBy(t, w, d, p, format).Items[0].Names; got.text() != "dns a.example.test" {
		t.Fatalf("with the option = %+v", got)
	}
	w.s.opts.IntuneNames = false
	got := proposedBy(t, w, d, p, format).Items[0].Names
	if got.text() != "open " || !strings.Contains(got.Open[0].Reason, "this profile stays off. Create a new profile with a list of names") || strings.Contains(got.Open[0].Reason, "Choose Edit") {
		t.Errorf("without the option = %+v", got)
	}
	if _, err := w.take(p, p.Names.with(NameEntry{listDNS, "a.example.test"})); err == nil {
		t.Error("the entry can be saved")
	}
	// The profile belongs to another environment than its CA by now.
	w, d, p = managed(t, 0)
	_, err := w.s.db().ExecContext(w.ctx, "UPDATE scep_profiles SET environment='staging' WHERE id=?", p.ID)
	w.ok(err)
	got = proposedBy(t, w, d, p, graphProfile("one", "CN=Kiosk", []string{p.URL})).Items[0].Names
	_, saving := w.take(p, p.Names.with(NameEntry{listCommonNames, "Kiosk"}))
	if saving == nil || got.text() != "open " || !strings.Contains(got.Open[0].Reason, saving.Error()) {
		t.Errorf("another environment = %+v, saving says %v", got, saving)
	}
}

// A profile can be saved with DNS names that its CA does not sign.
func TestProposedNamesAreWhatTheCASigns(t *testing.T) {
	t.Parallel()
	w, d, _ := managed(t, 0)
	ca := w.root("Names only", store.EnvLab, issuingca.Policy{EKUTemplate: "tls_both", AllowedNamePatterns: []string{"*.example.test"}})
	p, _ := w.profile("Limited", AuthIntune, func(in *ProfileInput) {
		in.CAID, in.Intune, in.Names = ca, &Intune{TenantID: intunedouble.Tenant, ClientID: intunedouble.Client}, Names{DNS: []string{"kiosk.example.test"}}
	})
	p, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	d.Register(p.IntuneCertificate.PEM)
	got := proposedBy(t, w, d, p, graphProfile("one", "CN={{DeviceName}}.example.test", []string{p.URL}, "dns|{{DeviceName}}.example.test", "dns|{{DeviceName}}.example.org")).Items[0].Names
	if got.text() != "dns *.example.test; open " || !strings.Contains(got.Open[0].Reason, "The CA would not allow x1.example.org") {
		t.Errorf("proposal = %+v", got)
	}
	p, err = w.take(p, p.Names.with(NameEntry{listDNS, "*.example.test"}, NameEntry{listDNS, "*.example.org"}))
	w.ok(err)
	for i, name := range []string{"pc.example.test", "pc.example.org"} {
		d.Issue(name, name)
		if a := w.device(p, i+1, name, name).enroll(); (a.status == wire.SUCCESS) != (i == 0) {
			t.Errorf("%s: %v", name, a)
		}
	}
}

// The check for saving reads the database, so its number does not grow with the
// number of Intune profiles.
func TestProposingBoundsTheChecks(t *testing.T) {
	t.Parallel()
	p := Profile{Issuer: issuerVernimp, Settings: Settings{Authorization: AuthIntune, Names: Names{DNS: []string{"x.example.test"}}}}
	var found []intune.CertificateProfile
	for i := range 100 {
		found = append(found, intune.CertificateProfile{Format: "custom", Custom: fmt.Sprintf("CN=Kiosk,OU=%d,O=Any", i%3),
			Alternatives: []intune.AlternativeName{{Kind: intune.SANDNS, Text: "{{DeviceName}}.example.test"}, {Kind: intune.SANURI, Text: "urn:uuid:{{DeviceId}}"}}})
	}
	for name, c := range map[string]struct {
		refuses func(Names) bool
		most    int
		want    string
	}{
		"all fit":         {func(Names) bool { return false }, 2, "dns *.example.test; uriPrefixes urn:uuid:; commonNames Kiosk; subject OU=0; subject O=Any"},
		"the CA refuses":  {func(n Names) bool { return len(n.URIPrefixes) != 0 }, 2 + 7, "dns *.example.test; commonNames Kiosk; subject OU=0; subject O=Any; open "},
		"nothing is kept": {func(Names) bool { return true }, 1, "open "},
	} {
		checks := 0
		got, err := p.proposeNames(found, func(n Names) error {
			if checks++; c.refuses(n) {
				return input("not here")
			}
			return n.validate()
		})
		if err != nil || len(got) != len(found) || got[0].text() != c.want || got[99].text() != c.want {
			t.Errorf("%s: %+v, %v", name, got[0], err)
		}
		if checks > c.most {
			t.Errorf("%s: %d checks for %d profiles, want at most %d", name, checks, len(found), c.most)
		}
	}
	// Any other failure is not taken for a refusal.
	broken := errors.New("database is gone")
	for after := range 3 {
		n := 0
		if _, err := p.proposeNames(found, func(names Names) error {
			if n++; n > after {
				return broken
			}
			if n == 2 {
				return input("not here")
			}
			return nil
		}); !errors.Is(err, broken) {
			t.Errorf("after %d checks: %v", after, err)
		}
	}
}

// The answer says which names it was compared with: those after the reading.
func TestProposalNamesWhatItWasComparedWith(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	d.Configurations("", []any{graphProfile("one", "CN=Kiosk", []string{p.URL})})
	release := d.Hold()
	defer release()
	done := make(chan IntuneProfiles, 1)
	go func() {
		out, err := w.s.ReadIntuneProfiles(w.ctx, "admin", p.ID)
		if err != nil {
			t.Error(err)
		}
		done <- out
	}()
	d.Arrived()
	// Somebody saves the profile while Microsoft Graph has not answered yet.
	_, err := w.take(p, p.Names.with(NameEntry{listUPN, "example.test"}))
	w.ok(err)
	release()
	out := <-done
	now, err := w.s.Profile(w.ctx, p.ID)
	w.ok(err)
	if out.Compared == nil || store.JSONString(out.Compared) != store.JSONString(now.Names) || !slices.Contains(out.Compared.UPNSuffixes, "example.test") {
		t.Errorf("compared with %+v, the profile has %+v", out.Compared, now.Names)
	}
	d.Fail("deviceConfigurations", 503)
	if out, err := w.s.ReadIntuneProfiles(w.ctx, "admin", p.ID); err != nil || out.Compared != nil {
		t.Errorf("a failed reading compares: %+v, %v", out, err)
	}
	d.Fail("deviceConfigurations", 0)
	// The names of a device identity profile are fixed.
	_, err = w.s.db().ExecContext(w.ctx, "UPDATE scep_profiles SET policy=json_set(policy,'$.kind',?) WHERE id=?", KindDeviceIdentity, p.ID)
	w.ok(err)
	if out := proposedBy(t, w, d, p, graphProfile("one", "CN=Kiosk", []string{p.URL})); out.Compared != nil || out.Items[0].Names != nil {
		t.Errorf("a device identity profile gets a proposal: %+v", out)
	}
}

// Reading and proposing store nothing but the two audit entries, and a device
// gets the same answer with and without it.
func TestProposingChangesNothing(t *testing.T) {
	t.Parallel()
	w, d, p := managed(t, 0)
	stored := func() string {
		var out strings.Builder
		rows, err := w.s.db().QueryContext(w.ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'audit%' AND name NOT LIKE 'sqlite%' ORDER BY name")
		w.ok(err)
		var tables []string
		for rows.Next() {
			var name string
			w.ok(rows.Scan(&name))
			tables = append(tables, name)
		}
		w.ok(rows.Close())
		for _, name := range tables {
			rows, err := w.s.db().QueryContext(w.ctx, "SELECT * FROM "+name)
			w.ok(err)
			columns, err := rows.Columns()
			w.ok(err)
			for rows.Next() {
				values, into := make([]any, len(columns)), make([]any, len(columns))
				for i := range values {
					into[i] = &values[i]
				}
				w.ok(rows.Scan(into...))
				fmt.Fprintln(&out, name, values)
			}
			w.ok(rows.Close())
		}
		return out.String()
	}
	before := stored()
	got := proposedBy(t, w, d, p, graphProfile("one", "CN=Kiosk", []string{p.URL}, "dns|{{DeviceName}}.other.example.org")).Items[0].Names
	if len(got.Missing) != 2 {
		t.Fatalf("proposal = %+v", got)
	}
	if after := stored(); after != before {
		t.Errorf("reading changed the database:\n%s\n---\n%s", before, after)
	}
	d.Issue("no", "pc.other.example.org")
	if a := w.device(p, 1, "no", "pc.other.example.org").enroll(); a.status != wire.FAILURE {
		t.Errorf("a proposed name is allowed without the edit: %v", a)
	}
	d.Fail("deviceConfigurations", 503)
	d.Issue("yes", "pc.example.test")
	if a := w.device(p, 2, "yes", "pc.example.test").enroll(); a.status != wire.SUCCESS {
		t.Errorf("a device needs the reading: %v", a)
	}
}
