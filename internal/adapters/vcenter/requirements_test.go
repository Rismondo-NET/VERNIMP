package vcenter

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"net"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func TestVCenterStageRejectsEachUnsuitableRSAKey(t *testing.T) {
	t.Parallel()
	_, target, request := vcenterDelivery(t)
	ec, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		change func(leaf, issuer *x509.Certificate)
	}{
		{"leaf", func(leaf, _ *x509.Certificate) { leaf.PublicKey = ec.Public() }},
		{"issuer", func(_, issuer *x509.Certificate) { issuer.PublicKey = ec.Public() }},
		{"oversized leaf", func(leaf, _ *x509.Certificate) {
			leaf.PublicKey = &rsa.PublicKey{E: 65537, N: new(big.Int).Lsh(big.NewInt(1), 8192)}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			leaf, issuer := *request.Bundle.Leaf, *request.Bundle.Chain[0]
			tt.change(&leaf, &issuer)
			req := request
			req.Bundle = pki.Bundle{Leaf: &leaf, Chain: []*x509.Certificate{&issuer}}
			if _, err := New().Stage(t.Context(), target, req); cause.Of(err).Code != cause.VCenterCertificateKeyType {
				t.Fatalf("Stage accepted an unsuitable RSA layer: %v", err)
			}
		})
	}
}

func TestVCenterRejectsNonRSARootHeldInVECS(t *testing.T) {
	t.Parallel()
	d, target, req := vcenterDelivery(t)
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	template := *req.Bundle.Chain[0]
	template.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	template.PublicKey = key.Public()
	root := &template
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := *req.Bundle.Leaf
	leafTemplate.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
	leafDER, err := x509.CreateCertificate(rand.Reader, &leafTemplate, root, req.Bundle.Leaf.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	d.AddTrust(t, string(pki.EncodeCertificatesPEM(root)))
	req.Bundle = pki.Bundle{Leaf: leaf}
	req.Fingerprint = pki.Fingerprint(leaf)
	if _, err := New().Plan(t.Context(), target, req, []adapters.Binding{{Kind: KindMachineSSL}}); cause.Of(err).Code != cause.VCenterCertificateKeyType {
		t.Fatalf("preview accepted a non-RSA trust anchor: %v", err)
	}
}

func TestVCenterUploadRechecksNames(t *testing.T) {
	t.Parallel()
	d, target, req := vcenterDelivery(t)
	a, b := New(), adapters.Binding{Kind: KindMachineSSL}
	if _, err := a.Plan(t.Context(), target, req, []adapters.Binding{b}); err != nil {
		t.Fatal(err)
	}
	// The transport still accepts the pinned connection. Upload must refuse
	// independently of the preview and of the appliance's own validation.
	req.Bundle.Leaf.DNSNames = nil
	if err := a.Upload(t.Context(), target, b, adapters.Change{From: d.Served(), To: req.Fingerprint}, req); cause.Of(err).Code != cause.VCenterNamesMissing {
		t.Fatalf("Upload failed to enforce the names: %v", err)
	}
}

func TestVCenterPreservesServedIPSANs(t *testing.T) {
	t.Parallel()
	leaf := &x509.Certificate{DNSNames: []string{"vc.example.test"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}
	served := &x509.Certificate{DNSNames: leaf.DNSNames, IPAddresses: []net.IP{net.ParseIP("192.0.2.2")}}
	if err := checkNames(leaf, served, "vc.example.test"); cause.Of(err).Code != cause.VCenterNamesMissing {
		t.Fatalf("accepted removal of the served IP SAN: %v", err)
	}
	leaf.IPAddresses = append(leaf.IPAddresses, net.IPv4(192, 0, 2, 2))
	if err := checkNames(leaf, served, "vc.example.test"); err != nil {
		t.Fatalf("refused the same address with a different representation: %v", err)
	}
}

// Before an order there is no certificate yet, only the type of its key and the
// issuers that are known.
func TestVCenterRefusesKeysBeforeTheOrder(t *testing.T) {
	t.Parallel()
	_, _, req := vcenterDelivery(t)
	ec, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	other := *req.Bundle.Chain[0]
	other.PublicKey = ec.Public()
	a, place := New(), adapters.Binding{Kind: KindMachineSSL}
	for name, c := range map[string]struct {
		err  error
		code string
	}{
		"RSA key":          {a.CheckPlaceKey(place, pki.RSA3072), ""},
		"default key":      {a.CheckPlaceKey(place, ""), ""},
		"ECDSA key":        {a.CheckPlaceKey(place, pki.ECDSAP256), cause.VCenterCertificateKeyType},
		"unknown issuers":  {a.CheckPlaceIssuers(place, nil), ""},
		"RSA issuer":       {a.CheckPlaceIssuers(place, req.Bundle.Chain), ""},
		"one ECDSA issuer": {a.CheckPlaceIssuers(place, []*x509.Certificate{req.Bundle.Chain[0], &other}), cause.VCenterCertificateKeyType},
	} {
		if got := cause.Of(c.err).Code; (c.err != nil) != (c.code != "") || got != c.code {
			t.Errorf("%s: %v", name, c.err)
		}
	}
}
