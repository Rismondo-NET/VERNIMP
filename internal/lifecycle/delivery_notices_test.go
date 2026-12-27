package lifecycle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// L3: an earlier version counts for the Exchange notice only if the names being
// delivered cover its names. Exchange does not take a certificate without the
// name of its service, so a change that drops the mail name warns of nothing.
func TestEarlierVersionsCoverTheNames(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 0)
	f.certificate(store.Certificate{ID: "app"})
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.must(err)
	leaf := func(id string, names ...string) {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(len(id))), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
			NotBefore: f.clk.Now(), NotAfter: f.clk.Now().Add(24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		f.must(err)
		f.must(store.CreateVersion(t.Context(), f.db.SQL(), store.Version{ID: id, CertificateID: "app", OrderID: "order_" + id,
			LeafPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), ChainPEM: "-", KeySecretID: "key", Fingerprint: "fp_" + id,
			NotBefore: f.clk.Now(), NotAfter: f.clk.Now().Add(24 * time.Hour), Serial: id, Created: f.clk.Now()}))
	}
	leaf("mail", "mail.example.test")
	leaf("both", "mail.example.test", "www.example.test")
	got, err := earlierVersions(t.Context(), f.db.SQL(), "app", "", []string{"www.example.test", "MAIL.example.test"})
	f.must(err)
	if !slices.Contains(got, "fp_mail") || !slices.Contains(got, "fp_both") {
		t.Errorf("names covered: %v", got)
	}
	got, err = earlierVersions(t.Context(), f.db.SQL(), "app", "", []string{"www.example.test"})
	f.must(err)
	if slices.Contains(got, "fp_mail") || slices.Contains(got, "fp_both") {
		t.Errorf("the mail name is gone, still %v", got)
	}
}
