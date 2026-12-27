package scep

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func TestACMEDeviceTLSKeyUsages(t *testing.T) {
	const name = "vpn.example.test"
	curve, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := Profile{Issuer: issuerACME, Settings: Settings{ExtendedUsage: []string{"server_auth"}}}
	for algorithm, key := range map[string]crypto.Signer{"RSA": deviceKey(t, 1), "ECDSA": curve} {
		for label, usage := range map[string]x509.KeyUsage{
			"signature":                  x509.KeyUsageDigitalSignature,
			"signature and encipherment": x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			"signature and agreement":    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
			"agreement":                  x509.KeyUsageKeyAgreement,
			"absent key usage":           0,
		} {
			t.Run(algorithm+"/"+label, func(t *testing.T) {
				template := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true,
					NotBefore: time.Unix(1, 0), NotAfter: time.Unix(100, 0), DNSNames: []string{name},
					KeyUsage: usage, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
				leaf := signedDeviceLeaf(t, template, key)
				row := record{key: digestOf(leaf.RawSubjectPublicKeyInfo), identity: identity{SANs: []pki.SAN{{Type: pki.SANDNS, Value: name}}}}
				if _, reason := p.checkDeviceLeaf(row, &x509.CertificateRequest{}, leaf); reason != "" {
					t.Fatalf("refused a TLS server certificate for %s", reason)
				}
				adcs := p
				adcs.Issuer = issuerADCS
				adcs.KeyUsages = []string{"digital_signature", "key_encipherment"}
				if _, reason := adcs.checkDeviceLeaf(row, &x509.CertificateRequest{}, leaf); reason != "extended_usage" {
					t.Fatalf("a server-only AD CS template must refuse client authentication, got %q", reason)
				}
				if usage == 0 {
					adcs.ExtendedUsage = []string{"server_auth", "client_auth"}
					if _, reason := adcs.checkDeviceLeaf(row, &x509.CertificateRequest{}, leaf); reason != "key_usage" {
						t.Fatalf("AD CS must still require key usage, got %q", reason)
					}
				}
			})
		}
	}
}

func signedDeviceLeaf(t *testing.T, template *x509.Certificate, key crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestACMEDeviceLeaf(t *testing.T) {
	const name = "vpn.example.test"
	key := deviceKey(t, 1)
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	dns := pki.SAN{Type: pki.SANDNS, Value: name}
	row := record{key: digestOf(public), identity: identity{SANs: []pki.SAN{dns}, Subject: []attribute{{"O", "Example"}}}}
	p := Profile{Issuer: issuerACME, Settings: Settings{ExtendedUsage: []string{"server_auth"}}}
	user, err := encodeSANs([]pki.SAN{dns, {Type: pki.SANUPN, Value: "user@example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	account, err := encodeSANs([]pki.SAN{dns, {Type: pki.SANURI, Value: sidURI + "S-1-5-21-1-2-3-500"}})
	if err != nil {
		t.Fatal(err)
	}
	policy := func(last uint64) x509.OID {
		t.Helper()
		id, err := x509.OIDFromInts([]uint64{1, 3, 6, 1, 4, 1, 311, 21, last})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	type application struct{ ID asn1.ObjectIdentifier }
	apps := func(uses ...string) pkix.Extension {
		var values []application
		for _, use := range uses {
			values = append(values, application{usageOIDs[use]})
		}
		return pkix.Extension{Id: oidApplications, Value: marshal(t, values)}
	}
	unknown := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 2}, Critical: true, Value: marshal(t, 1)}
	id := make([]byte, 20)
	// A request for code signing does not authorize it, or disqualify an
	// otherwise valid TLS certificate when the issuer ignores the request.
	csr := &x509.CertificateRequest{Extensions: []pkix.Extension{unknown, {Id: oidSubjectKeyID, Value: marshal(t, id)},
		{Id: oidExtendedUsage, Critical: true, Value: marshal(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 3}})}}}
	for _, tc := range []struct {
		name, reason string
		change       func(*x509.Certificate)
	}{
		{"omitted subject", "", func(c *x509.Certificate) {}},
		{"common name from SAN", "", func(c *x509.Certificate) { c.Subject.CommonName = name }},
		{"dual use", "", func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
			c.ExtraExtensions = []pkix.Extension{apps("server_auth", "client_auth")}
		}},
		{"CA extensions", "", func(c *x509.Certificate) {
			c.Subject.CommonName = "VPN.EXAMPLE.TEST"
			c.KeyUsage |= x509.KeyUsageKeyEncipherment
			c.IssuingCertificateURL = []string{"https://ca.example.test/issuer"}
			c.CRLDistributionPoints = []string{"https://ca.example.test/crl"}
			c.SubjectKeyId = []byte{1, 2, 3, 4}
			c.Policies = []x509.OID{policy(29)}
			c.ExtraExtensions = []pkix.Extension{unknown, apps("server_auth")}
		}},
		{"CA", "ca", func(c *x509.Certificate) { c.IsCA = true }},
		{"certificate signing", "key_usage", func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign }},
		{"CRL signing", "key_usage", func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCRLSign }},
		{"absent usage", "", func(c *x509.Certificate) { c.KeyUsage = 0 }},
		{"absent usage and EKU", "extended_usage", func(c *x509.Certificate) { c.KeyUsage, c.ExtKeyUsage = 0, nil }},
		{"CA without usage", "ca", func(c *x509.Certificate) { c.KeyUsage, c.IsCA = 0, true }},
		{"absent EKU", "extended_usage", func(c *x509.Certificate) { c.ExtKeyUsage = nil }},
		{"client only", "extended_usage", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }},
		{"any EKU", "extended_usage", func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageAny) }},
		{"requested code signing", "extended_usage", func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) }},
		{"mail", "extended_usage", func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageEmailProtection) }},
		{"OCSP signing", "extended_usage", func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) }},
		{"smart card logon", "extended_usage", func(c *x509.Certificate) {
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}}
		}},
		{"unknown EKU", "extended_usage", func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{unknown.Id} }},
		{"other application", "applications", func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{apps("client_auth")} }},
		{"SID", "account", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: oidAccountSID, Value: marshal(t, 1)}}
		}},
		{"UPN", "names", func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{{Id: oidSAN, Value: user}} }},
		{"SID URI", "names", func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{{Id: oidSAN, Value: account}} }},
		{"extra name", "names", func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "other.example.test") }},
		{"missing name", "names", func(c *x509.Certificate) { c.DNSNames = nil; c.Subject.CommonName = name }},
		{"other CN", "names", func(c *x509.Certificate) { c.Subject.CommonName = "other.example.test" }},
		{"organization", "", func(c *x509.Certificate) {
			c.Subject = pkix.Name{CommonName: name, Organization: []string{"Example One", "Example Two"}, OrganizationalUnit: []string{"Devices"},
				Locality: []string{"Example Town"}, Province: []string{"Example State"}, Country: []string{"XX"},
				StreetAddress: []string{"Example Street"}, PostalCode: []string{"12345"}, SerialNumber: "123"}
		}},
		{"business and jurisdiction", "", func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{2, 5, 4, 15}, Value: "Private Organization"},
				{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 1}, Value: "Example Town"},
				{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 2}, Value: "Example State"},
				{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 60, 2, 1, 3}, Value: "XX"},
			}
		}},
		{"organization identifier", "", func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 97}, Value: "EXAMPLE-123"}}
		}},
		{"added email in subject", "names", func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "user@example.test"}}
		}},
		{"added user ID", "names", func(c *x509.Certificate) {
			c.Subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "user"}}
		}},
		{"copied key identifier", "identifier", func(c *x509.Certificate) { c.SubjectKeyId = id }},
		{"unverified attestation", "attestation", func(c *x509.Certificate) { c.Policies = []x509.OID{policy(30)} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true,
				NotBefore: time.Unix(1, 0), NotAfter: time.Unix(100, 0), DNSNames: []string{name},
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			tc.change(template)
			leaf := signedDeviceLeaf(t, template, key)
			if _, got := p.checkDeviceLeaf(row, csr, leaf); got != tc.reason {
				t.Fatalf("reason = %q, want %q", got, tc.reason)
			}
		})
	}
}
