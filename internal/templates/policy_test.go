package templates

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func TestTemplateRefusals(t *testing.T) {
	policy := Policy{
		KeyPolicies:         []pki.KeyPolicy{pki.ECDSAP256},
		SANTypes:            []pki.SANType{pki.SANDNS, pki.SANIP},
		AllowedNamePatterns: []string{"*.example.test", "192.0.2.0/24"},
		SubjectFields:       map[string]FieldRule{"O": Required, "C": Optional},
	}
	good := pki.Identity{CommonName: "node.example.test", Subject: pki.Subject{Organization: "Example", Country: "AT"},
		SANs: []pki.SAN{{Type: pki.SANDNS, Value: "node.example.test"}, {Type: pki.SANIP, Value: "192.0.2.12"}}}
	for _, tc := range []struct {
		name, reason string
		change       func(*Policy, *pki.Identity, *pki.KeyPolicy)
	}{
		{name: "accepted"},
		{"disabled", "disabled", func(p *Policy, _ *pki.Identity, _ *pki.KeyPolicy) { p.Disabled = true }},
		{"key size", "key_policy", func(_ *Policy, _ *pki.Identity, k *pki.KeyPolicy) { *k = pki.RSA3072 }},
		{"SAN type", "san_type", func(p *Policy, _ *pki.Identity, _ *pki.KeyPolicy) { p.SANTypes = []pki.SANType{pki.SANDNS} }},
		{"DNS pattern", "name_pattern", func(_ *Policy, i *pki.Identity, _ *pki.KeyPolicy) { i.SANs[0].Value = "a.b.example.test" }},
		{"IP pattern", "name_pattern", func(_ *Policy, i *pki.Identity, _ *pki.KeyPolicy) { i.SANs[1].Value = "192.0.3.12" }},
		{"required field", "subject_required", func(_ *Policy, i *pki.Identity, _ *pki.KeyPolicy) { i.Subject.Organization = "" }},
		{"forbidden field", "subject_forbidden", func(_ *Policy, i *pki.Identity, _ *pki.KeyPolicy) { i.Subject.Locality = "Vienna" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, i, k := policy, good, pki.ECDSAP256
			i.SANs = append([]pki.SAN(nil), good.SANs...)
			if tc.change != nil {
				tc.change(&p, &i, &k)
			}
			err := p.Check(i, k)
			if tc.reason == "" && err == nil {
				return
			}
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Reason != tc.reason {
				t.Fatalf("wanted %q, got %v", tc.reason, err)
			}
		})
	}
}

func TestCanonicalIdentity(t *testing.T) {
	id := pki.Identity{CommonName: "NODE.Example.Test.",
		SANs: []pki.SAN{{Type: pki.SANDNS, Value: "node.example.test"}, {Type: pki.SANIP, Value: "::ffff:192.0.2.1"}, {Type: pki.SANIP, Value: "192.0.2.1"}}}
	got, err := NormalizeIdentity(id)
	if err != nil || got.CommonName != "node.example.test" || len(got.SANs) != 2 || got.SANs[1].Value != "192.0.2.1" {
		t.Fatalf("identity = %+v, %v", got, err)
	}
	id.CommonName = "missing.example.test"
	if _, err := NormalizeIdentity(id); err == nil {
		t.Fatal("accepted CN outside SANs")
	}
	id.CommonName = ""
	id.SANs[0].Value = "192.0.2.1"
	if _, err := NormalizeIdentity(id); err == nil {
		t.Fatal("accepted an IP labeled as DNS")
	}
	id.SANs[0].Value = "*.*.example.test"
	if _, err := NormalizeIdentity(id); err == nil {
		t.Fatal("accepted a DNS SAN with more than one wildcard label")
	}
}

func TestTemplatePolicyValidation(t *testing.T) {
	for _, tt := range []struct {
		name string
		edit func(*Policy)
	}{
		{"ECDSA key encipherment", func(p *Policy) { p.KeyUsages = []string{"digital_signature", "key_encipherment"} }},
		{"unknown extended key usage", func(p *Policy) { p.ExtendedKeyUsages = []string{"code_signing"} }},
		{"IP network with DNS-only SANs", func(p *Policy) { p.AllowedNamePatterns = []string{"192.0.2.0/24"} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := Policy{KeyPolicies: []pki.KeyPolicy{pki.ECDSAP256}, SANTypes: []pki.SANType{pki.SANDNS}}
			tt.edit(&p)
			if err := p.Validate(pki.StandardLeafKeyPolicies()); err == nil {
				t.Fatal("invalid template policy was accepted")
			}
		})
	}
}

func TestTemplateLeafKeyLimits(t *testing.T) {
	standard := pki.StandardLeafKeyPolicies()
	acme := append(standard, pki.RSA4096, pki.ECDSAP384)
	p := Policy{ACMEProfile: "default", KeyPolicies: acme, SANTypes: []pki.SANType{pki.SANDNS}}
	if err := p.Validate(acme); err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(standard); err == nil {
		t.Fatal("declaring an ACME profile bypassed the source key limit")
	}
	for _, key := range []pki.KeyPolicy{pki.RSA4096, pki.ECDSAP384} {
		p.KeyPolicies = []pki.KeyPolicy{key}
		if err := p.Validate(standard); err == nil {
			t.Fatalf("standard template accepted %s", key)
		}
		if err := p.Validate(acme); err != nil {
			t.Fatalf("ACME template refused %s: %v", key, err)
		}
	}
	p.KeyUsages = []string{"key_encipherment"}
	p.KeyPolicies = []pki.KeyPolicy{pki.RSA4096, pki.ECDSAP384}
	if err := p.Validate(acme); err == nil {
		t.Fatal("key encipherment allowed for ECDSA P-384")
	}
	p.KeyUsages = nil
	p.KeyPolicies = []pki.KeyPolicy{"rsa-2048"}
	if err := p.Validate(acme); err == nil {
		t.Fatal("unknown ACME leaf key accepted")
	}
}

func TestTemplateWildcardOptIn(t *testing.T) {
	id := pki.Identity{SANs: []pki.SAN{{Type: pki.SANDNS, Value: "*.example.test"}}}
	p := Policy{KeyPolicies: []pki.KeyPolicy{pki.ECDSAP256}, SANTypes: []pki.SANType{pki.SANDNS}}
	for _, patterns := range [][]string{nil, {"*.example.test"}} {
		p.AllowedNamePatterns, p.AllowWildcard = patterns, false
		var refusal *Refusal
		if err := p.Check(id, pki.ECDSAP256); !errors.As(err, &refusal) || refusal.Reason != "wildcard" {
			t.Fatalf("wildcard with patterns %v: got %v", patterns, err)
		}
		p.AllowWildcard = true
		if err := p.Check(id, pki.ECDSAP256); err != nil {
			t.Fatal(err)
		}
	}
}
