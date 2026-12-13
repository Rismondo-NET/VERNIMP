package azurekeyvault

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestKeyVaultRollbackExpiryMatchesLeaf(t *testing.T) {
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"vault.example.test"},
		NotBefore: time.Unix(1800000000, 0), NotAfter: time.Unix(1800086400, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	target := adapters.Target{Config: map[string]string{vaultField: "example"}}
	sum := sha1.Sum(der)
	doc := certificateDocument{
		ID:  "https://example.vault.azure.net/certificates/site/0123456789abcdef0123456789abcdef",
		DER: der, Thumbprint: base64.RawURLEncoding.EncodeToString(sum[:]),
	}
	doc.Attributes.Enabled = new(true)
	doc.Attributes.Expires = leaf.NotAfter.Unix()
	if got, err := doc.certificate(target, "site"); err != nil || !got.notAfter.Equal(leaf.NotAfter) {
		t.Fatalf("matching version and leaf expiry refused: %v", err)
	}
	for _, delta := range []int64{-1, 1} {
		doc.Attributes.Expires = leaf.NotAfter.Unix() + delta
		got, err := doc.certificate(target, "site")
		if got.fingerprint != "" || remote.KindOf(err) != remote.Retryable || cause.Of(err).Code != cause.KeyvaultResponseInvalid {
			t.Errorf("inconsistent expiry (%+ds) yielded a rollback selection or wrong error: %v", delta, err)
		}
	}
}
