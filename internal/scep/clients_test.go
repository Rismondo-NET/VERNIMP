package scep

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Android and Windows mark extensions of the request as critical. The CA of
// VERNIMP takes none of them over, so the mark means nothing.
func TestClientsMarkExtensionsAsCritical(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Windows", AuthStatic, nil)
	d := w.device(p, 1, challenge, "pc.example.test")
	// Certificate signing, which the device does not get.
	unknown := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}
	anyUsage, err := asn1.Marshal([]asn1.ObjectIdentifier{{2, 5, 29, 37, 0}})
	if err != nil {
		t.Fatal(err)
	}
	d.template.ExtraExtensions = []pkix.Extension{{Id: oidKeyUsage, Critical: true, Value: []byte{0x03, 0x02, 0x02, 0x04}},
		{Id: oidExtendedUsage, Critical: true, Value: anyUsage}, {Id: unknown, Critical: true, Value: []byte{0x05, 0x00}}}
	a := d.enroll()
	if a.status != wire.SUCCESS || a.cert.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment || slices.Contains(a.cert.ExtKeyUsage, x509.ExtKeyUsageAny) ||
		slices.ContainsFunc(a.cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(unknown) }) {
		t.Fatalf("answer = %v", a)
	}
}

// The certificate has the fields in the order of the device, each with the
// string type of its definition.
func TestSubjectFieldsOfCommonClients(t *testing.T) {
	t.Parallel()
	w := newWorld(t, store.EnvLab, nil)
	p, challenge := w.profile("Clients", AuthStatic, func(in *ProfileInput) {
		in.Names.CommonNames = []string{"Alex"}
		in.Names.Subject = map[string][]string{"DC": {"example", "test"}, "UID": {"alex"}, "EmailAddress": {"*@example.test"},
			"unstructuredName": {"*.example.test", "Büro"}, "unstructuredAddress": {"192.0.2.7"}, "SERIALNUMBER": {"FTX*"}}
	})
	value := func(tag int, text string) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassUniversal, Tag: tag, Bytes: []byte(text)}
	}
	type field struct {
		oid        asn1.ObjectIdentifier
		sent, kept asn1.RawValue
	}
	const ia5, utf8, printable = asn1.TagIA5String, asn1.TagUTF8String, asn1.TagPrintableString
	pkcs9, ldap := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9}, asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1}
	under := func(base asn1.ObjectIdentifier, last int) asn1.ObjectIdentifier {
		return append(slices.Clone(base), last)
	}
	long := strings.Repeat("a", 180) + "@example.test"
	for i, fields := range [][]field{
		{ // Windows, from a directory name
			{under(ldap, 25), value(ia5, "test"), value(ia5, "test")},
			{under(ldap, 25), value(ia5, "example"), value(ia5, "example")},
			{asn1.ObjectIdentifier{2, 5, 4, 3}, value(printable, "Alex"), value(printable, "Alex")},
			{under(pkcs9, 1), value(ia5, "alex@example.test"), value(ia5, "alex@example.test")},
		},
		{ // Cisco
			{asn1.ObjectIdentifier{2, 5, 4, 5}, value(printable, "FTX0001"), value(printable, "FTX0001")},
			{under(pkcs9, 8), value(printable, "192.0.2.7"), value(printable, "192.0.2.7")},
			{under(pkcs9, 2), value(printable, "router.example.test"), value(ia5, "router.example.test")},
		},
		{ // other string types
			{under(ldap, 1), value(utf8, "alex"), value(printable, "alex")},
			{under(ldap, 25), value(utf8, "example"), value(ia5, "example")},
			{under(pkcs9, 1), value(utf8, long), value(ia5, long)},
			{under(pkcs9, 2), value(utf8, "Büro"), value(utf8, "Büro")},
		},
	} {
		encode := func(kept bool) []byte {
			var name pkix.RDNSequence
			for _, f := range fields {
				v := f.sent
				if kept {
					v = f.kept
				}
				name = append(name, pkix.RelativeDistinguishedNameSET{{Type: f.oid, Value: v}})
			}
			der, err := asn1.Marshal(name)
			w.ok(err)
			return der
		}
		d := w.device(p, i+1, challenge, "router.example.test")
		d.id = string(rune('a' + i))
		d.template = x509.CertificateRequest{RawSubject: encode(false), DNSNames: []string{"router.example.test"}}
		a := d.enroll()
		if a.status != wire.SUCCESS || !bytes.Equal(a.cert.RawSubject, encode(true)) || len(a.cert.EmailAddresses) != 0 {
			t.Fatalf("client %d: %v", i, a)
		}
	}
}

func TestARefusedSubjectFieldIsNamed(t *testing.T) {
	t.Parallel()
	for cause, parts := range map[string][]string{
		"subject:DC":      {"subject field DC", "Other subject fields"},
		causeSubjectField: {"UNSTRUCTUREDADDRESS", "Remove"},
		causeSubject:      {"does not allow"}, // also refusals from before the field was named
	} {
		for _, part := range parts {
			if text := causeText(cause); !strings.Contains(text, part) {
				t.Errorf("%s: %s", cause, text)
			}
		}
	}
	if err := (Names{DNS: []string{"example.test"}, Subject: map[string][]string{"TITLE": {"x"}}}).validate(); err == nil || !strings.Contains(err.Error(), "EMAILADDRESS") {
		t.Errorf("unknown field: %v", err)
	}
}

// certmonger keeps its key and its request, and signs with the certificate it
// has. The request still contains the challenge of the first enrollment.
func TestACompleteLifeWithTheSameKey(t *testing.T) {
	t.Parallel()
	w := newWorldAt(t, 28, store.EnvLab, nil)
	const name = "server.example.test"
	p, _ := w.profile("Servers", AuthOneTime, nil)
	_, secret, err := w.s.CreateChallenge(w.ctx, "admin", p.ID, []string{name}, 1, 0)
	w.ok(err)
	d := w.device(p, 1, string(secret.Reveal()), name)
	last := d.enroll()
	for i := range 2 {
		if last.cert == nil || !last.cert.PublicKey.(*rsa.PublicKey).Equal(d.key.Public()) {
			t.Fatalf("certificate %d = %v", i, last)
		}
		if a := d.poll(); a.cert == nil || !a.cert.Equal(last.cert) {
			t.Fatalf("poll %d = %v", i, a)
		}
		d.signer = last.cert
		d.wantRefusal(d.enroll(), wire.BadTime, causeTooEarly)
		w.clk.Advance(21 * 24 * time.Hour)
		next := d.enroll()
		if next.cert == nil || next.cert.Equal(last.cert) {
			t.Fatalf("renewal %d = %v", i, next)
		}
		if a := d.enroll(); a.cert == nil || !a.cert.Equal(next.cert) {
			t.Fatalf("renewal %d repeated = %v", i, a)
		}
		last = next
	}
}
