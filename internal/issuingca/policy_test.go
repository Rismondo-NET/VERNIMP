package issuingca

import (
	"strings"
	"testing"
)

func TestIssuingPolicyRequiresDigitalSignature(t *testing.T) {
	t.Parallel()
	p := Policy{KeyUsages: []string{"key_encipherment"}}
	p.SetDefaults("Lab CA")
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "digital_signature") {
		t.Fatalf("want a refusal explaining the required digital_signature usage, got %v", err)
	}
	p.KeyUsages = append(p.KeyUsages, "digital_signature")
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestIssuingPolicyRefusals(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		set  func(*Policy)
	}{
		{"leaf lifetime", func(p *Policy) { p.LeafValidityDays = -1 }},
		{"CRL lifetime", func(p *Policy) { p.CRLValidityDays = 31 }},
		{"non-HTTP publication", func(p *Policy) { p.CRLURL = "https://pki.example.test/root.crl" }},
		{"publication credentials", func(p *Policy) { p.IssuerURL = "http://example@pki.example.test/root.crt" }},
		{"wildcard constraint", func(p *Policy) { p.PermittedDNSDomains = []string{"*.example.test"} }},
		{"unknown key", func(p *Policy) { p.KeyPolicy = "rsa-2048" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := Policy{}
			p.SetDefaults("Test issuing CA")
			tt.set(&p)
			if err := p.Validate(); err == nil {
				t.Fatal("invalid CA policy was accepted")
			}
		})
	}
}
