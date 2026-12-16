package scep

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func machineProfile() DeviceProfile {
	return DeviceProfile{
		Environment: "lab", Protocol: "scep", Management: "standalone",
		Identity: "machine", CommonName: device, DNSNames: []string{device},
		Usage: "tls_client", KeyType: pki.RSA3072, KeyOrigin: "device",
		Authorization: "pinned_request", Capabilities: []string{"AES", "POSTPKIOperation", "SHA-256"},
	}
}

func TestDeviceProfileBlockers(t *testing.T) {
	if reasons := machineProfile().Blockers(device); len(reasons) != 0 {
		t.Fatal(reasons)
	}
	for _, tc := range []struct {
		field  string
		change func(*DeviceProfile)
	}{
		{"environment", func(p *DeviceProfile) { p.Environment = "production" }},
		{"protocol", func(p *DeviceProfile) { p.Protocol = "est" }},
		{"management", func(p *DeviceProfile) { p.Management = "intune" }},
		{"identity", func(p *DeviceProfile) { p.Identity = "user" }},
		{"common_name", func(p *DeviceProfile) { p.CommonName = "" }},
		{"dns_names", func(p *DeviceProfile) { p.DNSNames = nil }},
		{"dns_names", func(p *DeviceProfile) { p.DNSNames = []string{"other.test"} }},
		{"dns_names", func(p *DeviceProfile) { p.DNSNames = []string{device, "extra.test"} }},
		{"usage", func(p *DeviceProfile) { p.Usage = "tls_both" }},
		{"key_type", func(p *DeviceProfile) { p.KeyType = pki.ECDSAP256 }},
		{"key_origin", func(p *DeviceProfile) { p.KeyOrigin = "import" }},
		{"authorization", func(p *DeviceProfile) { p.Authorization = "challenge_password" }},
		{"capabilities", func(p *DeviceProfile) { p.Capabilities[0] = "DES" }},
		{"capabilities", func(p *DeviceProfile) { p.Capabilities[1] = "GET" }},
		{"capabilities", func(p *DeviceProfile) { p.Capabilities[2] = "SHA-1" }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			p := machineProfile()
			tc.change(&p)
			if reasons := p.Blockers(device); len(reasons) != 1 || !strings.HasPrefix(reasons[0], tc.field+":") {
				t.Fatalf("wrong reasons: %v", reasons)
			}
			if digest, err := p.ReviewCSR(device, nil); err == nil || !strings.HasPrefix(err.Error(), tc.field+":") || digest != [sha256.Size]byte{} {
				t.Fatal("ineligible profile reached CSR review")
			}
		})
	}
	for _, name := range []string{"", "*.test", "node.example", "notest", "127.0.0.1", "node..test", "node.test.", "K.test", "-bad.test"} {
		p := machineProfile()
		p.CommonName, p.DNSNames = name, []string{name}
		if reasons := p.Blockers(name); len(reasons) == 0 || !strings.HasPrefix(reasons[0], "expected_dns:") {
			t.Errorf("unsafe lab identity %q accepted", name)
		}
	}
}

func TestDeviceProfileCSR(t *testing.T) {
	p := machineProfile()
	key, err := pki.GenerateKey(p.KeyType)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := pki.NewCSR(key, []string{device})
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := p.ReviewCSR(device, valid); err != nil || digest != sha256.Sum256(valid) {
		t.Fatal("expected digest of the reviewed DER", err)
	}
	reject := func(der []byte) {
		t.Helper()
		if digest, err := p.ReviewCSR(device, der); err == nil || digest != [sha256.Size]byte{} {
			t.Fatal("mismatched CSR yielded an approval digest")
		}
	}
	broken := bytes.Clone(valid)
	broken[len(broken)-1] ^= 1
	reject(broken)
	ec, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, err := pki.NewCSR(ec, []string{device})
	if err != nil {
		t.Fatal(err)
	}
	reject(wrongKey)
	cn := pkix.Name{CommonName: device}
	for _, req := range []*x509.CertificateRequest{
		{DNSNames: []string{device}},
		{Subject: pkix.Name{CommonName: "alias.test"}, DNSNames: []string{"alias.test"}},
		{Subject: cn, DNSNames: []string{device, "alias.test"}},
		{Subject: cn, DNSNames: []string{device}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)}},
		{Subject: cn, DNSNames: []string{device}, SignatureAlgorithm: x509.SHA384WithRSA},
	} {
		der, err := x509.CreateCertificateRequest(rand.Reader, req, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := pki.ValidateEnrollmentCSR(der); err != nil {
			t.Fatal("expected a valid generic enrollment request", err)
		}
		reject(der)
	}
}
