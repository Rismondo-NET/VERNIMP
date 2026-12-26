package e2e_test

import (
	"crypto/x509"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuingLeafKeyEnciphermentAppliesOnlyToRSA(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Leaf key usage CA", "environment": "lab",
		"keyUsages": []string{"digital_signature", "key_encipherment"},
	}))
	for _, tt := range []struct {
		policy string
		want   x509.KeyUsage
	}{
		{"ecdsa-p256", x509.KeyUsageDigitalSignature},
		{"ecdsa-p384", x509.KeyUsageDigitalSignature},
		{"rsa-3072", x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
		{"rsa-4096", x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
	} {
		t.Run(tt.policy, func(t *testing.T) {
			path := "/api/v1/certificates"
			certID := id(w, c.must(201, "POST", path, map[string]any{
				"name": "Leaf " + tt.policy, "caProfileId": caID, "names": []string{tt.policy + ".lab.example.test"},
				"keyPolicy": tt.policy,
			}))
			c.must(202, "POST", path+"/"+certID+"/issue", nil)
			w.drive()
			v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID)
			if err != nil {
				t.Fatalf("the profile should issue %s: %v\n%s", tt.policy, err, w.jobs())
			}
			bundle, err := pki.ParseBundle([]byte(v.LeafPEM))
			backupOK(t, err)
			if got := pki.KeyPolicyOf(bundle.Leaf.PublicKey); string(got) != tt.policy {
				t.Fatalf("issued key = %s, want %s", got, tt.policy)
			}
			if bundle.Leaf.KeyUsage != tt.want {
				t.Errorf("leaf key usage = %v, want %v", bundle.Leaf.KeyUsage, tt.want)
			}
		})
	}
}
