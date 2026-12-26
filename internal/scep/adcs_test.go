package scep

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func adcsCause(t *testing.T, p Profile, der []byte) string {
	t.Helper()
	r, err := parseCSR(der, false)
	if err == nil {
		err = p.allow(r)
	}
	if err == nil {
		err = p.checkContent(r.csr)
	}
	var no *refusal
	if err != nil && !errors.As(err, &no) {
		t.Fatal(err)
	}
	if no == nil {
		return ""
	}
	return no.cause
}

// A CA honours what its template lets it honour. Only what the profile allows
// leaves VERNIMP, whichever kind of name or usage it is.
func TestADCSRequestHoldsOnlyWhatTheProfileAllows(t *testing.T) {
	t.Parallel()
	key := deviceKey(t, 1)
	users := Profile{Issuer: issuerADCS, Settings: Settings{Authorization: AuthManual, KeyTypes: []string{"rsa-2048"}, KeyUsages: []string{"digital_signature"}, ExtendedUsage: []string{"client_auth"},
		Names: Names{CommonNames: []string{"Alex *"}, UPNSuffixes: []string{"example.test"}, EmailDomains: []string{"example.test"}, Subject: map[string][]string{"O": {"Example"}, fieldEmail: {"*@example.test"}}}}}
	devices := users
	devices.Names = Names{DNS: []string{"*.example.test"}, IPRanges: []string{"192.0.2.0/24"}, URIPrefixes: []string{sidURI}}
	devices.KeyUsages, devices.ExtendedUsage = []string{"digital_signature", "key_encipherment"}, []string{"client_auth", "server_auth"}
	managed := devices
	managed.Authorization = AuthIntune
	client, server := usageOIDs["client_auth"], usageOIDs["server_auth"]
	smartCard := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
	type policy struct{ ID asn1.ObjectIdentifier }
	bits := func(b byte) []byte { return marshal(t, asn1.BitString{Bytes: []byte{b}, BitLength: 8}) }
	with := func(name string, more ...pkix.Extension) x509.CertificateRequest {
		return x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, ExtraExtensions: more}
	}
	user := userSAN(t, "alex@example.test")
	sid, err := url.Parse(sidURI + "S-1-5-21-1-2-3-500")
	if err != nil {
		t.Fatal(err)
	}
	for what, tc := range map[string]struct {
		profile Profile
		want    string
		content x509.CertificateRequest
	}{
		"user":                        {users, "", with("Alex Example", user)},
		"user with usages":            {users, "", with("Alex Example", user, pkix.Extension{Id: oidKeyUsage, Value: bits(0x80)}, pkix.Extension{Id: oidExtendedUsage, Value: marshal(t, []asn1.ObjectIdentifier{client})})},
		"common name only":            {users, "", with("Alex Example")},
		"foreign common name":         {users, causeName, with("Administrator", user)},
		"foreign user":                {users, causeName, with("Alex Example", userSAN(t, "alex@example.org"))},
		"DNS name without a limit":    {users, causeName, x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example"}, DNSNames: []string{"pc.example.test"}}},
		"address without a limit":     {users, causeName, x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example"}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)}}},
		"foreign mail":                {users, causeName, x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example"}, EmailAddresses: []string{"alex@example.org"}}},
		"foreign organization":        {users, causeSubject + ":O", x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example", Organization: []string{"Other"}}}},
		"mail in the subject":         {users, "", x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "alex@example.test"}}}}},
		"foreign mail in the subject": {users, causeSubject + ":" + fieldEmail, x509.CertificateRequest{Subject: pkix.Name{CommonName: "Alex Example", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "alex@example.org"}}}}},
		"key encipherment":            {users, causeContent, with("Alex Example", user, pkix.Extension{Id: oidKeyUsage, Value: bits(0x20)})},
		"certificate signing":         {users, causeContent, with("Alex Example", user, pkix.Extension{Id: oidKeyUsage, Value: bits(0x04)})},
		"server authentication":       {users, causeContent, with("Alex Example", user, pkix.Extension{Id: oidExtendedUsage, Value: marshal(t, []asn1.ObjectIdentifier{client, server})})},
		"no usage":                    {users, causeContent, with("Alex Example", user, pkix.Extension{Id: oidExtendedUsage, Value: marshal(t, []asn1.ObjectIdentifier{})})},
		"client policy":               {users, "", with("Alex Example", user, pkix.Extension{Id: oidApplications, Value: marshal(t, []policy{{client}})})},
		"smart card policy":           {users, causeContent, with("Alex Example", user, pkix.Extension{Id: oidApplications, Value: marshal(t, []policy{{client}, {smartCard}})})},
		"template name":               {users, causeContent + ":1.3.6.1.4.1.311.20.2", with("Alex Example", user, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2}, Value: marshal(t, "User")})},
		"account":                     {users, causeAccount, with("Alex Example", user, pkix.Extension{Id: oidAccountSID, Value: marshal(t, []int{1})})},
		"account as a URI":            {devices, causeAccount, x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc.example.test"}, DNSNames: []string{"pc.example.test"}, URIs: []*url.URL{sid}}},
		"account that Intune names":   {managed, "", x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc.example.test"}, DNSNames: []string{"pc.example.test"}, URIs: []*url.URL{sid}}},
		// Nothing is added to the request, so the name has to be allowed as one.
		"DNS name as common name": {devices, causeName, with("pc.example.test")},
	} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &tc.content, key)
		if err != nil {
			t.Fatal(err)
		}
		if got := adcsCause(t, tc.profile, der); got != tc.want {
			t.Errorf("%s: %q, want %q", what, got, tc.want)
		}
	}
}

// signRequest signs a request with the given attributes, which the standard
// library would not write.
func signRequest(t *testing.T, key *rsa.PrivateKey, attributes ...any) []byte {
	t.Helper()
	plain, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "pc.example.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(plain)
	if err != nil {
		t.Fatal(err)
	}
	body := struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}{Subject: asn1.RawValue{FullBytes: csr.RawSubject}, PublicKey: asn1.RawValue{FullBytes: csr.RawSubjectPublicKeyInfo}}
	for _, a := range attributes {
		body.Attributes = append(body.Attributes, asn1.RawValue{FullBytes: marshal(t, a)})
	}
	tbs := marshal(t, body)
	digest := sha256.Sum256(tbs)
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return marshal(t, struct {
		Body      asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, Parameters: asn1.NullRawValue},
		asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}})
}

// The parser of Go passes over attributes it does not expect. AD CS reads
// extensions, names and the template from some of them.
func TestADCSRequestAttributes(t *testing.T) {
	t.Parallel()
	key := deviceKey(t, 1)
	p := Profile{Issuer: issuerADCS, Settings: Settings{Authorization: AuthManual, KeyTypes: []string{"rsa-2048"}, ExtendedUsage: []string{"client_auth"},
		Names: Names{CommonNames: []string{"pc.example.test"}, DNS: []string{"*.example.test"}}}}
	type extension struct {
		ID    asn1.ObjectIdentifier
		Value []byte
	}
	type extensions struct {
		ID     asn1.ObjectIdentifier
		Values [][]extension `asn1:"set"`
	}
	type text struct {
		ID     asn1.ObjectIdentifier
		Values []string `asn1:"set"`
	}
	usage := []extension{{oidExtendedUsage, marshal(t, []asn1.ObjectIdentifier{usageOIDs["client_auth"]})}}
	account := []extension{{oidAccountSID, marshal(t, []int{1})}}
	for what, tc := range map[string]struct {
		want       string
		attributes []any
	}{
		"none":                 {"", nil},
		"usage":                {"", []any{extensions{oidExtensions, [][]extension{usage}}}},
		"Windows version":      {"", []any{text{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 3}, []string{"10.0.1.2"}}}},
		"requester name":       {causeContent + ":1.3.6.1.4.1.311.13.2.1", []any{text{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 1}, []string{"admin"}}}},
		"second extension set": {causeContent + ":1.2.840.113549.1.9.14", []any{extensions{oidExtensions, [][]extension{usage, account}}}},
		"second attribute":     {causeContent + ":1.2.840.113549.1.9.14", []any{extensions{oidExtensions, [][]extension{usage}}, extensions{oidExtensions, [][]extension{account}}}},
		"an unknown attribute": {"", []any{text{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, []string{"one", "two"}}}},
		"unknown and twice":    {causeContent + ":1.3.6.1.4.1.99999.1", []any{text{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, []string{"one"}}, text{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, []string{"two"}}}},
		"renewal certificate":  {causeContent + ":1.3.6.1.4.1.311.13.1", []any{text{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 1}, []string{"certificate"}}}},
		"Microsoft extensions": {causeContent + ":1.3.6.1.4.1.311.2.1.14", []any{extensions{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 14}, [][]extension{account}}}},
	} {
		got := adcsCause(t, p, signRequest(t, key, tc.attributes...))
		if got == causeCSR && tc.want != "" {
			continue // refused before, as malformed
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", what, got, tc.want)
		}
	}
}

// An extension that VERNIMP does not know passes. Those that choose the template
// or that X.509 defines do not, unless the profile limits them.
func TestADCSRequestExtensions(t *testing.T) {
	t.Parallel()
	key := deviceKey(t, 1)
	p := Profile{Issuer: issuerADCS, Settings: Settings{Authorization: AuthManual, KeyTypes: []string{"rsa-2048"}, ExtendedUsage: []string{"client_auth"},
		Names: Names{CommonNames: []string{"pc.example.test"}}}}
	for id, allowed := range map[string]bool{
		"1.3.6.1.4.1.99999.2":     true,
		"1.3.6.1.4.1.311.21.41":   true, // key affinity
		"1.3.6.1.4.1.311.20.2":    false,
		"1.3.6.1.4.1.311.21.7":    false,
		"1.3.6.1.4.1.311.21.1":    false,
		"1.3.6.1.4.1.311.21.2":    false,
		"1.3.6.1.4.1.311.21.11":   false,
		"1.3.6.1.4.1.311.21.12":   false,
		"1.3.6.1.4.1.311.10.9.1":  false,
		"2.5.29.32":               false, // certificate policies
		"2.5.29.30":               false, // name constraints
		"2.5.29.99":               false,
		"1.3.6.1.4.1.311.25.2":    false,
		"1.3.6.1.4.1.311.25.2.99": true, // not the account identifier
	} {
		oid, err := x509.ParseOID(id)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := oid.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		type extension struct {
			ID    asn1.RawValue
			Value []byte
		}
		der := signRequest(t, key, struct {
			ID     asn1.ObjectIdentifier
			Values [][]extension `asn1:"set"`
		}{oidExtensions, [][]extension{{{asn1.RawValue{Tag: asn1.TagOID, Bytes: raw}, marshal(t, "example")}}}})
		want := ""
		if !allowed {
			want = causeContent + ":" + id
		}
		if id == "1.3.6.1.4.1.311.25.2" {
			want = causeAccount
		}
		if got := adcsCause(t, p, der); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
		// Old records name parts that pass now. Their history must not ask for a change on the device.
		if text := causeText(causeContent + ":" + id); id != "1.3.6.1.4.1.311.25.2" && strings.Contains(text, "Remove it on the device") == allowed {
			t.Errorf("%s: %s", id, text)
		}
	}
}

// bmp encodes text as Windows does.
func bmp(s string) asn1.RawValue {
	v := asn1.RawValue{Tag: asn1.TagBMPString}
	for _, c := range utf16.Encode([]rune(s)) {
		v.Bytes = append(v.Bytes, byte(c>>8), byte(c))
	}
	return v
}

// Windows sends the validity period of the Intune profile along (dmcertinst.exe
// of Windows 11 and Windows Server 2025), and newer builds the hash of their
// temporary SCEP certificate (szOID_ENROLL_SCEP_SIGNER_HASH). The first attribute can carry whatever
// AD CS takes as an attribute of the request.
func TestADCSRequestOfWindowsForIntune(t *testing.T) {
	t.Parallel()
	key := deviceKey(t, 1)
	p := Profile{Issuer: issuerADCS, Settings: Settings{Authorization: AuthIntune, KeyTypes: []string{"rsa-2048"}, KeyUsages: []string{"digital_signature", "key_encipherment"},
		ExtendedUsage: []string{"client_auth"}, Names: Names{DNS: []string{"*.example.test"}}}}
	type attribute struct {
		ID     asn1.ObjectIdentifier
		Values []any `asn1:"set"`
	}
	type extensions struct {
		ID     asn1.ObjectIdentifier
		Values [][]pkix.Extension `asn1:"set"`
	}
	pair := func(parts ...string) []asn1.RawValue {
		var out []asn1.RawValue
		for _, part := range parts {
			out = append(out, bmp(part))
		}
		return out
	}
	years, two := pair("ValidityPeriod", "Years"), pair("ValidityPeriodUnits", "2")
	for what, tc := range map[string]struct {
		allowed bool
		values  []any
	}{
		"two years":               {true, []any{years, two}},
		"the other order":         {true, []any{two, years}},
		"365 days":                {true, []any{pair("ValidityPeriod", "Days"), pair("ValidityPeriodUnits", "365")}},
		"another name":            {false, []any{years, pair("SAN", "upn=admin@example.test")}},
		"one more name":           {false, []any{years, two, pair("CertificateTemplate", "User")}},
		"a template":              {false, []any{pair("CertificateTemplate", "User")}},
		"no units":                {false, []any{years}},
		"units twice":             {false, []any{two, two}},
		"an unknown period":       {false, []any{pair("ValidityPeriod", "Years\nSAN:upn=admin"), two}},
		"units that are no such":  {false, []any{years, pair("ValidityPeriodUnits", "2\nSAN:upn=admin")}},
		"a NUL behind the units":  {false, []any{years, pair("ValidityPeriodUnits", "2\x00")}},
		"a NUL behind the period": {false, []any{pair("ValidityPeriod", "Years\x00"), two}},
		"a name in lower case":    {false, []any{pair("validityperiod", "Years"), two}},
		"a period in lower case":  {false, []any{pair("ValidityPeriod", "years"), two}},
		"no time":                 {false, []any{years, pair("ValidityPeriodUnits", "0")}},
		"a third part":            {false, []any{years, pair("ValidityPeriodUnits", "2", "SAN")}},
		"another kind of text":    {false, []any{years, []string{"ValidityPeriodUnits", "2"}}},
	} {
		san := marshal(t, []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("pc.example.test")}})
		der := signRequest(t, key,
			attribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}, []any{"example"}},
			attribute{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 3}, []any{"10.0.26100.2"}},
			attribute{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 20}, []any{"example"}},
			attribute{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 13, 2, 2}, []any{"example"}},
			attribute{asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 42}, []any{make([]byte, 32)}},
			attribute{oidNameValue, tc.values},
			extensions{oidExtensions, [][]pkix.Extension{{
				{Id: oidKeyUsage, Critical: true, Value: []byte{3, 2, 5, 0xa0}},
				{Id: oidExtendedUsage, Value: marshal(t, []asn1.ObjectIdentifier{usageOIDs["client_auth"]})},
				{Id: oidSAN, Value: san},
				{Id: oidBasicConstraints, Critical: true, Value: []byte{0x30, 3, 2, 1, 0}},
				{Id: oidSubjectKeyID, Value: marshal(t, sha1Of(x509.MarshalPKCS1PublicKey(&key.PublicKey)))},
			}}})
		want := causeContent + ":1.3.6.1.4.1.311.13.2.1"
		if tc.allowed {
			want = ""
		}
		if got := adcsCause(t, p, der); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
}

// The requests of certmonger and Cisco IOS, with every part that they send.
func TestADCSRequestsOfCertmongerAndCisco(t *testing.T) {
	t.Parallel()
	key := deviceKey(t, 1)
	p := Profile{Issuer: issuerADCS, Settings: Settings{Authorization: AuthManual, KeyTypes: []string{"rsa-2048"}, ExtendedUsage: []string{"client_auth"},
		Names: Names{CommonNames: []string{"pc.example.test"}, DNS: []string{"*.example.test"}}}}
	type attribute struct {
		ID     asn1.ObjectIdentifier
		Values []any `asn1:"set"`
	}
	type extensions struct {
		ID     asn1.ObjectIdentifier
		Values [][]pkix.Extension `asn1:"set"`
	}
	san := marshal(t, []asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("pc.example.test")}})
	challenge := attribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}, []any{"example"}}
	friendly := asn1.RawValue{Tag: asn1.TagBMPString, Bytes: []byte{0, 'p', 0, 'c'}}
	names := extensions{oidExtensions, [][]pkix.Extension{{
		{Id: oidSAN, Value: san},
		{Id: oidBasicConstraints, Critical: true, Value: marshal(t, []int{})},
		{Id: oidSubjectKeyID, Value: marshal(t, sha1Of(x509.MarshalPKCS1PublicKey(&key.PublicKey)))},
	}}}
	authority := extensions{oidExtensions, [][]pkix.Extension{{{Id: oidBasicConstraints, Critical: true, Value: marshal(t, struct{ CA bool }{true})}}}}
	for what, tc := range map[string]struct {
		allowed    bool
		attributes []any
	}{
		"certmonger":                  {true, []any{challenge, attribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}, []any{friendly}}, names}},
		"Cisco IOS":                   {true, []any{challenge, attribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 8}, []any{"192.0.2.7"}}, names}},
		"certmonger for a CA":         {false, []any{challenge, attribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}, []any{friendly}}, authority}},
		"friendly name of two values": {true, []any{attribute{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 20}, []any{friendly, friendly}}, names}},
	} {
		if got := adcsCause(t, p, signRequest(t, key, tc.attributes...)); (got == "") != tc.allowed {
			t.Errorf("%s: %q, allowed %v", what, got, tc.allowed)
		}
	}
}

func sha1Of(raw []byte) []byte {
	sum := sha1.Sum(raw)
	return sum[:]
}

// Active Directory can map a certificate to an account by its key identifier,
// and a CA may copy the one of the request (CVE-2025-27740). A request may carry
// a foreign one, as those of certmonger do. A certificate may not.
func TestADCSSubjectKeyIdentifier(t *testing.T) {
	t.Parallel()
	key, other := deviceKey(t, 1), deviceKey(t, 2)
	p := Profile{Issuer: issuerADCS, Settings: Settings{Authorization: AuthManual, KeyTypes: []string{"rsa-2048"}, ExtendedUsage: []string{"client_auth"},
		Names: Names{CommonNames: []string{"pc.example.test"}}}}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	bits := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	ofBits, ofKey := sha256.Sum256(bits), sha256.Sum256(public)
	foreign := sha1Of(x509.MarshalPKCS1PublicKey(&other.PublicKey))
	for what, tc := range map[string]struct {
		value     []byte
		own, sent bool
	}{
		"SHA-1 of the bits":            {marshal(t, sha1Of(bits)), true, true},
		"SHA-1 of the key":             {marshal(t, sha1Of(public)), true, true},
		"SHA-256 of the bits":          {marshal(t, ofBits[:]), true, true},
		"SHA-256 of the bits, cut":     {marshal(t, ofBits[:20]), true, true},
		"SHA-256 of the key":           {marshal(t, ofKey[:]), true, true},
		"SHA-256 of the key, cut":      {marshal(t, ofKey[:20]), true, true},
		"another key":                  {marshal(t, foreign), false, true},
		"shorter":                      {marshal(t, sha1Of(bits)[:8]), false, false},
		"empty":                        {marshal(t, []byte{}), false, false},
		"with something behind it":     {append(marshal(t, sha1Of(bits)), 5, 0), false, false},
		"without the type of a string": {sha1Of(bits), false, false},
	} {
		if got := identifiesKey(tc.value, public); got != tc.own {
			t.Errorf("%s: %v, want %v", what, got, tc.own)
		}
		want := ""
		if !tc.sent {
			want = causeContent
		}
		der := signRequest(t, key, struct {
			ID     asn1.ObjectIdentifier
			Values [][]pkix.Extension `asn1:"set"`
		}{oidExtensions, [][]pkix.Extension{{{Id: oidSubjectKeyID, Value: tc.value}}}})
		if got := adcsCause(t, p, der); got != want {
			t.Errorf("request with %s: %q, want %q", what, got, want)
		}
	}
}

func TestADCSOrderNeedsItsProfile(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	if err := w.s.RecordRevocation(w.ctx, "admin", "scp_unknown", "scr_unknown"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown profile: %v", err)
	}
	p, challenge := w.profile("Printers", AuthStatic, nil)
	if a := w.device(p, 1, challenge, "printer.example.test").enroll(); a.cert == nil {
		t.Fatalf("enrollment = %v", a)
	}
	requests, err := w.s.Requests(w.ctx, p.ID)
	w.ok(err)
	// A VERNIMP CA revokes by itself, with its revocation list.
	if err := w.s.RecordRevocation(w.ctx, "admin", p.ID, requests[0].ID); !errors.Is(err, ErrConflict) || requests[0].Revoked {
		t.Fatalf("a certificate of a VERNIMP CA: %v", err)
	}
}

// The agent gets only the entries that this request needs, never the whole
// profile.
func TestADCSLimitsAreThoseOfTheRequest(t *testing.T) {
	t.Parallel()
	s := Settings{ExtendedUsage: []string{"client_auth"}, Names: Names{
		CommonNames: []string{"Alex *", "Printer"}, DNS: []string{"fixed.example.test", "*.example.test", "*.other.test", "*.lab.test"},
		IPRanges: []string{"192.0.2.0/24", "198.51.100.0/24"}, EmailDomains: []string{"example.test", "other.test"}, UPNSuffixes: []string{"example.test", "corp.test"},
		URIPrefixes: []string{"urn:example:device", "https://id.example.test/"}, Subject: map[string][]string{"O": {"Example", "Exam*"}, "OU": {"IT"}}}}
	client := []string{"client_auth"}
	san := func(kind pki.SANType, value string) pki.SAN { return pki.SAN{Type: kind, Value: value} }
	for name, tt := range map[string]struct {
		who  identity
		want approval.DeviceLimits
	}{
		"name below a suffix, also as common name": {identity{Subject: []attribute{{"CN", "PC1.example.test"}}, SANs: []pki.SAN{san(pki.SANDNS, "pc1.example.test")}},
			approval.DeviceLimits{Usages: client, DNSSuffixes: []string{"example.test"}}},
		"two names below one suffix": {identity{SANs: []pki.SAN{san(pki.SANDNS, "a.other.test"), san(pki.SANDNS, "b.other.test")}},
			approval.DeviceLimits{Usages: client, DNSSuffixes: []string{"other.test"}}},
		"wildcard certificate": {identity{SANs: []pki.SAN{san(pki.SANDNS, "*.lab.test")}},
			approval.DeviceLimits{Usages: client, DNSNames: []string{"*.lab.test"}}},
		"user": {identity{Subject: []attribute{{"CN", "Alex Example"}, {"O", "Example"}, {"OU", "IT"}},
			SANs: []pki.SAN{san(pki.SANUPN, "alex@corp.test"), san(pki.SANEmail, "alex@example.test")}},
			approval.DeviceLimits{Usages: client, CommonNames: []string{"Alex *"}, EmailDomains: []string{"example.test"}, UPNSuffixes: []string{"corp.test"}, Subject: []string{"O=Example", "OU=IT"}}},
		"address and identifier": {identity{SANs: []pki.SAN{san(pki.SANIP, "198.51.100.7"), san(pki.SANURI, "urn:example:device:7")}},
			approval.DeviceLimits{Usages: client, IPRanges: []string{"198.51.100.0/24"}, URIPrefixes: []string{"urn:example:device"}}},
		"nothing the profile allows": {identity{Subject: []attribute{{"CN", "other"}, {"L", "Vienna"}}, SANs: []pki.SAN{san(pki.SANDNS, "example.org")}},
			approval.DeviceLimits{Usages: client}},
	} {
		if got := (Profile{Settings: s}).limits(&request{identity: tt.who}); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v, want %+v", name, got, tt.want)
		}
	}
}
