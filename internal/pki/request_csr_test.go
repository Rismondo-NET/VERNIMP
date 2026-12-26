package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/go-acme/lego/v4/certcrypto"
)

func TestPortalLeafKeys(t *testing.T) {
	names := []string{"portal.example.test"}
	for _, policy := range []KeyPolicy{RSA3072, RSA4096, ECDSAP256, ECDSAP384, RSA2048} {
		t.Run(string(policy), func(t *testing.T) {
			key, err := GenerateKey(policy)
			if err != nil {
				t.Fatal(err)
			}
			der, err := NewCSR(key, names)
			if err != nil {
				t.Fatal(err)
			}
			got, requestErr := RequestCSR(testCSRPEM(der), names)
			public, stored, storedErr := CSRPublicKey(der)
			if policy == RSA2048 {
				if requestErr == nil || storedErr == nil || !strings.Contains(requestErr.Error(), "RSA 4096") {
					t.Fatalf("weak request: %v, %v", requestErr, storedErr)
				}
			} else if requestErr != nil || storedErr != nil || !slices.Equal(got, der) || stored != policy || KeyPolicyOf(public) != policy {
				t.Fatalf("portal key %s: %v, %v", stored, requestErr, storedErr)
			}
		})
	}
}

func TestEnrollmentCSRClientCompatibility(t *testing.T) {
	signer, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	key := signer.(*ecdsa.PrivateKey)
	const name = "node.example.test"
	lego, err := certcrypto.CreateCSR(key, certcrypto.CSROptions{Domain: name, SAN: []string{name}, MustStaple: true})
	if err != nil {
		t.Fatal(err)
	}
	marshal := func(value any) []byte {
		t.Helper()
		der, err := asn1.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	// Match req_extensions = keyUsage, extendedKeyUsage, subjectAltName in OpenSSL.
	openssl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: name},
		DNSNames: []string{name},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Value: marshal(asn1.BitString{Bytes: []byte{0xa0}, BitLength: 3})},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: marshal(struct{ CA bool }{false})},
			{Id: asn1.ObjectIdentifier{2, 5, 29, 14}, Value: marshal([]byte{1, 2, 3, 4})},
		},
	}
	for _, tt := range []struct {
		name string
		der  []byte
		ip   bool
	}{
		{"lego_must_staple", lego, false},
		{"openssl_usage_and_san", generateTestCSR(t, key, openssl), false},
		{"certbot_empty_subject", generateTestCSR(t, key, &x509.CertificateRequest{DNSNames: []string{name}}), false},
		{"cn_with_dns_and_ip_sans", generateTestCSR(t, key, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			IPAddresses: []net.IP{net.ParseIP("192.0.2.10")},
		}), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			csr, keyType, err := ValidateEnrollmentCSR(tt.der)
			if err != nil {
				t.Fatal(err)
			}
			if keyType != string(ECDSAP256) || !slices.Equal(csr.DNSNames, []string{name}) ||
				(len(csr.IPAddresses) != 0) != tt.ip {
				t.Fatalf("unexpected accepted CSR names or key type: %v, %v, %s", csr.DNSNames, csr.IPAddresses, keyType)
			}
		})
	}
	if _, err := RequestCSR(testCSRPEM(lego), []string{name}); err == nil {
		t.Fatal("portal accepted a CSR with a TLS feature extension")
	}
}

func TestEndEntityConstraints(t *testing.T) {
	for _, test := range []struct {
		name string
		der  []byte
		want bool
	}{
		{"empty", []byte{0x30, 0}, true},
		{"no CA", []byte{0x30, 3, 1, 1, 0}, true},
		{"path length only, as Windows sends it", []byte{0x30, 3, 2, 1, 0}, true},
		{"CA", []byte{0x30, 3, 1, 1, 0xff}, false},
		{"CA with a path length", []byte{0x30, 6, 1, 1, 0xff, 2, 1, 0}, false},
		{"CA after a path length", []byte{0x30, 6, 2, 1, 0, 1, 1, 0xff}, false},
		{"no CA with a path length", []byte{0x30, 6, 1, 1, 0, 2, 1, 0}, true},
		{"unknown field", []byte{0x30, 2, 5, 0}, false},
		{"two path lengths", []byte{0x30, 6, 2, 1, 0, 2, 1, 0}, false},
		{"empty path length", []byte{0x30, 2, 2, 0}, false},
		{"negative path length", []byte{0x30, 3, 2, 1, 0xff}, false},
		{"no CA twice", []byte{0x30, 6, 1, 1, 0, 1, 1, 0}, false},
		{"data after the end", []byte{0x30, 0, 5, 0}, false},
		{"nothing", nil, false},
	} {
		if got := EndEntityConstraints(test.der); got != test.want {
			t.Errorf("%s: %v", test.name, got)
		}
	}
}

func TestEnrollmentCSRRefusesCriticalAndCAExtensions(t *testing.T) {
	signer, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	for _, extension := range []struct {
		name  string
		input pkix.Extension
	}{
		{"unknown_critical", pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}}},
		{"critical_key_usage", pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: []byte{3, 2, 7, 0x80}}},
		{"basic_constraints_ca_true", pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Value: []byte{0x30, 3, 1, 1, 0xff}}},
	} {
		t.Run(extension.name, func(t *testing.T) {
			der := generateTestCSR(t, signer.(*ecdsa.PrivateKey), &x509.CertificateRequest{
				DNSNames: []string{"node.example.test"}, ExtraExtensions: []pkix.Extension{extension.input},
			})
			if _, _, err := ValidateEnrollmentCSR(der); err == nil {
				t.Fatal("unsafe extension was accepted")
			}
		})
	}
}

func TestRequestCSRRefusesHiddenChallengePassword(t *testing.T) {
	key, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"a.example.test"}
	der := generateTestCSR(t, key.(*ecdsa.PrivateKey), &x509.CertificateRequest{DNSNames: names})
	parsed, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	var tbs struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	if _, err := asn1.Unmarshal(parsed.RawTBSCertificateRequest, &tbs); err != nil {
		t.Fatal(err)
	}
	value, err := asn1.MarshalWithParams("test-only", "utf8")
	if err != nil {
		t.Fatal(err)
	}
	attribute, err := asn1.Marshal(struct {
		Type   asn1.ObjectIdentifier
		Values []asn1.RawValue `asn1:"set"`
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 7}, []asn1.RawValue{{FullBytes: value}}})
	if err != nil {
		t.Fatal(err)
	}
	tbs.Attributes = append(tbs.Attributes, asn1.RawValue{FullBytes: attribute})
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(tbsDER)
	csr := signTestCSR(t, key.(*ecdsa.PrivateKey), tbsDER, digest[:], asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2})
	if _, err := RequestCSR(testCSRPEM(csr), names); err == nil || !strings.Contains(err.Error(), "attribute") {
		t.Fatalf("hidden challengePassword: %v", err)
	}
}

func TestRequestCSRRefusesExtraSubjectAndWeakSignature(t *testing.T) {
	signer, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	key := signer.(*ecdsa.PrivateKey)
	names := []string{"a.example.test"}
	for _, tt := range []struct {
		name, reason string
		subject      pkix.Name
	}{
		{"OrganizationOnly_R8", "subject", pkix.Name{Organization: []string{"Example"}}},
		{"OrganizationUnitAndCountry", "subject", pkix.Name{CommonName: names[0], Organization: []string{"Example"}, OrganizationalUnit: []string{"Test"}, Country: []string{"AT"}}},
		{"CommonNameMustMatchSAN_M19d", "common name", pkix.Name{CommonName: "other.example.test"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			der := generateTestCSR(t, key, &x509.CertificateRequest{Subject: tt.subject, DNSNames: names})
			if _, err := RequestCSR(testCSRPEM(der), names); err == nil || !strings.Contains(err.Error(), tt.reason) {
				t.Fatalf("invalid subject: %v", err)
			}
		})
	}
	t.Run("ECDSAWithSHA1", func(t *testing.T) {
		der := generateTestCSR(t, key, &x509.CertificateRequest{DNSNames: names})
		parsed, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha1.Sum(parsed.RawTBSCertificateRequest)
		weak := signTestCSR(t, key, parsed.RawTBSCertificateRequest, digest[:], asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1})
		if _, err := RequestCSR(testCSRPEM(weak), names); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("weak CSR signature: %v", err)
		}
	})
}

func generateTestCSR(t *testing.T, key *ecdsa.PrivateKey, request *x509.CertificateRequest) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, request, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func testCSRPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func signTestCSR(t *testing.T, key *ecdsa.PrivateKey, tbs, digest []byte, algorithm asn1.ObjectIdentifier) []byte {
	t.Helper()
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, pkix.AlgorithmIdentifier{Algorithm: algorithm}, asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestRequestCSRRefusesAdditionalExtensions(t *testing.T) {
	key, err := GenerateKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	value, err := asn1.Marshal(struct{ CA bool }{CA: true})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"portal.lab.example.test"}
	request := &x509.CertificateRequest{
		DNSNames:        names,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: value}},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, request, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RequestCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), names); err == nil || !strings.Contains(err.Error(), "DNS name extension") {
		t.Fatalf("CSR with CA basic constraints was accepted or refused for the wrong reason: %v", err)
	}
}

func TestRefusedCSRKeyNamesTheKeyAndTheAcceptedOnes(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	curve, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const accepted = " Use RSA 3072, RSA 4096 or an ECDSA key on P-256 or P-384."
	for _, tc := range []struct {
		key  crypto.Signer
		want string
	}{
		{small, "This request uses RSA 2048." + accepted},
		{curve, "This request uses the elliptic curve P-521." + accepted},
	} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"node.example.test"}}, tc.key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := ValidateEnrollmentCSR(der); err == nil || err.Error() != tc.want {
			t.Errorf("got %v, want %q", err, tc.want)
		}
	}
	if got := refusedKey(edwards.Public()).Error(); got != "This request uses a key type that VERNIMP does not accept."+accepted {
		t.Error(got)
	}
}
