package lifecycle

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vcenter"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func signedLeaf(t *testing.T, leafKey, issuerKey pki.KeyPolicy) (leaf, issuer string) {
	t.Helper()
	key := func(p pki.KeyPolicy) crypto.Signer {
		k, err := pki.GenerateKey(p)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	sign := func(tpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	caKey, own := key(issuerKey), key(leafKey)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test issuer"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	ca := sign(caTpl, caTpl, caKey.Public(), caKey)
	c := sign(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "vc.example.test"}, DNSNames: []string{"vc.example.test"}}, ca, own.Public(), caKey)
	return string(pki.EncodeCertificatesPEM(c)), string(pki.EncodeCertificatesPEM(ca))
}

// A place that takes only some issuers is refused before the order, but only
// with what the authority has shown.
func TestCheckPlaceIssuers(t *testing.T) {
	rsaLeaf, ecIssuer := signedLeaf(t, pki.RSA3072, pki.ECDSAP256)
	rsaLeafToo, rsaIssuer := signedLeaf(t, pki.RSA3072, pki.RSA3072)
	ecLeaf, _ := signedLeaf(t, pki.ECDSAP256, pki.ECDSAP256)
	for name, c := range map[string]struct {
		roots       string
		leaf, chain string // the newest version of the authority
		existing    bool   // it is the version of the certificate itself
		adapter     adapters.Adapter
		refused     bool
	}{
		"nothing is known":                         {},
		"it signs with RSA":                        {leaf: rsaLeafToo, chain: rsaIssuer},
		"another certificate had such an issuer":   {leaf: rsaLeaf, chain: ecIssuer},
		"its root changed since that certificate":  {roots: rsaIssuer, leaf: rsaLeaf, chain: ecIssuer},
		"the certificate itself is unsuitable":     {leaf: rsaLeaf, chain: ecIssuer, existing: true, refused: true},
		"another chain, for another type of key":   {leaf: ecLeaf, chain: ecIssuer},
		"its only root is unsuitable":              {roots: ecIssuer, refused: true},
		"one of its roots is suitable":             {roots: ecIssuer + rsaIssuer},
		"the target takes the certificates of all": {leaf: rsaLeaf, chain: ecIssuer, adapter: consumerTestAdapter{}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newConsumerRemoval(t)
			now := r.clk.Now()
			r.must(store.CreateCAProfile(t.Context(), r.db.SQL(), store.CAProfile{ID: "ca", Name: "Lab CA", Environment: store.EnvLab, IssuerRootsPEM: c.roots, Created: now}))
			r.must(store.CreateCertificate(t.Context(), r.db.SQL(), store.Certificate{ID: "crt", Name: "Portal", Names: []string{"vc.example.test"}, CAProfileID: "ca", Environment: store.EnvLab, Created: now}))
			if c.leaf != "" {
				r.must(store.CreateVersion(t.Context(), r.db.SQL(), store.Version{ID: "ver", CertificateID: "crt", OrderID: "ord", LeafPEM: c.leaf, ChainPEM: c.chain, NotBefore: now, NotAfter: now.Add(time.Hour), Created: now}))
			}
			cert, version := store.Certificate{Name: "New", CAProfileID: "ca"}, store.Version{}
			if c.existing {
				var err error
				cert.ID, cert.Name = "crt", "Portal"
				version, err = store.LatestVersion(t.Context(), r.db.SQL(), "crt")
				r.must(err)
			}
			adapter := c.adapter
			if adapter == nil {
				adapter = vcenter.New()
			}
			err := checkPlaceIssuers(t.Context(), r.db.SQL(), adapter, adapters.Binding{Kind: vcenter.KindMachineSSL}, cert, version)
			if !c.refused {
				r.must(err)
				return
			}
			why := causes.Of(err)
			text := causes.Sentence(why, false)
			if why.Code != causes.SetupIssuerUnsuitable || !strings.Contains(text, "RSA") || !strings.Contains(text, "Lab CA") || strings.Contains(text, "Portal") != c.existing {
				t.Fatalf("refused with %q: %s", why.Code, text)
			}
		})
	}
}

// Without a certificate at the place, the review has nothing to warn about.
func TestSetupReplacesNothing(t *testing.T) {
	if got := setupReplaces(&store.Replaced{Notice: "It is lost."}); got.Notice != "" {
		t.Errorf("an empty place warns: %q", got.Notice)
	}
	if got := setupReplaces(&store.Replaced{Notice: "It is lost.", Current: []string{"other"}}); got.Notice == "" {
		t.Error("a certificate that could not be read is not mentioned")
	}
}
