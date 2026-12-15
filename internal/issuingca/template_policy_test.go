package issuingca

import (
	"crypto/x509"
	"encoding/asn1"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

func TestTemplateUsageBounds(t *testing.T) {
	t.Parallel()
	policy := Policy{EKUTemplate: "tls_both", KeyUsages: []string{"digital_signature", "key_encipherment"}}
	leafPolicy := templates.Policy{ExtendedKeyUsages: []string{"server_auth", "rdp"}, KeyUsages: []string{"digital_signature"}}
	serverOnly := &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leaf := &x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	if err := applyTemplateUsageBounds(leaf, policy, []*x509.Certificate{serverOnly}, leafPolicy); err == nil {
		t.Fatal("a constrained parent did not refuse the RDP EKU")
	}
	serverOnly.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 311, 54, 1, 2}}
	if err := applyTemplateUsageBounds(leaf, policy, []*x509.Certificate{serverOnly}, leafPolicy); err != nil {
		t.Fatal(err)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(leaf.ExtKeyUsage, serverOnly.ExtKeyUsage) ||
		len(leaf.UnknownExtKeyUsage) != 1 || !leaf.UnknownExtKeyUsage[0].Equal(serverOnly.UnknownExtKeyUsage[0]) {
		t.Fatalf("leaf usages = %v, %v, %v", leaf.KeyUsage, leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage)
	}
	leafPolicy.ExtendedKeyUsages = []string{"kdc_auth", "smartcard_logon"}
	if err := applyTemplateUsageBounds(leaf, policy, nil, leafPolicy); err == nil {
		t.Fatal("the CA admitted logon usages without a policy opt-in")
	}
	policy.AllowKerberosLogon = true
	if err := applyTemplateUsageBounds(leaf, policy, nil, leafPolicy); err != nil {
		t.Fatal(err)
	}
	if err := applyTemplateUsageBounds(leaf, policy, []*x509.Certificate{serverOnly}, leafPolicy); err == nil {
		t.Fatal("the CA opt-in exceeded the parent's EKU constraint")
	}
}
