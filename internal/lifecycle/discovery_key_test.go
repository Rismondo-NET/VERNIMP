package lifecycle

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"math/big"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestDiscoveryImportKeyPolicy(t *testing.T) {
	t.Parallel()
	// Public key shapes only. The import path separately checks the actual pair.
	rsaBits := func(bits int) *rsa.PublicKey {
		return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
	}
	p384 := &ecdsa.PublicKey{Curve: elliptic.P384()}
	p256 := &ecdsa.PublicKey{Curve: elliptic.P256()}
	for _, tc := range []struct {
		policy pki.KeyPolicy
		key    crypto.PublicKey
		want   string
	}{
		{pki.RSA4096, rsaBits(4096), ""},
		{pki.RSA4096, rsaBits(3072), store.DiscoveryImportBelowPolicy},
		{pki.RSA3072, rsaBits(4096), ""},
		{pki.RSA2048, rsaBits(2048), ""},
		{pki.RSA2048, rsaBits(2047), store.DiscoveryImportBelowPolicy},
		{pki.RSA3072, rsaBits(2048), store.DiscoveryImportBelowPolicy},
		{pki.ECDSAP384, p384, ""},
		{pki.ECDSAP384, p256, store.DiscoveryImportBelowPolicy},
		{pki.ECDSAP256, p384, store.DiscoveryImportBelowPolicy},
		{pki.RSA4096, p384, store.DiscoveryImportBelowPolicy},
	} {
		if got := importRestriction(tc.policy, tc.key, false); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.policy, got, tc.want)
		}
		if importRestriction(tc.policy, tc.key, true) != store.DiscoveryImportExpired {
			t.Error("expiry must remain restrictive regardless of key policy")
		}
	}
}
