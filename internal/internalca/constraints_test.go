package internalca_test

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestVerifierEnforcesConsoleNameConstraintsIndependentlyOfIssuer(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	ctx := t.Context()
	ca, _, err := r.auth.Ensure(ctx, store.NewID("inst"))
	if err != nil {
		t.Fatal(err)
	}
	row, err := store.GetInternalCA(ctx, r.db.SQL())
	if err != nil {
		t.Fatal(err)
	}
	// Open the test CA's own key, then sign a leaf directly. This bypasses
	// IssueServer's request checks so it isolates the verifier's constraints.
	encoded, err := r.auth.Keys.Get(ctx, r.db.SQL(), row.KeySecretID, "internal-ca", internalca.PurposeKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.ParsePKCS8(encoded)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	now := r.clk.Now()
	for i, tc := range []struct {
		name    string
		allowed bool
	}{
		{"console.lab.test", true}, {"child.console.lab.test", true}, {"sibling.lab.test", false}, {"lab.test", false},
	} {
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), DNSNames: []string{tc.name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca.Certificate(), leafKey.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		err = verify(t, ca, pki.EncodeCertificatesPEM(parsed), tc.name, now, x509.ExtKeyUsageServerAuth)
		if (err == nil) != tc.allowed {
			t.Errorf("verification for %s: %v", tc.name, err)
		}
	}
}
