// Package issuingca manages VERNIMP's issuing CAs.
package issuingca

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// Policy controls one CA and the TLS certificates it issues.
type Policy struct {
	Subject             string        `json:"subject"`
	KeyPolicy           pki.KeyPolicy `json:"keyPolicy"`
	PathLength          int           `json:"pathLength"`
	CAValidityDays      int           `json:"caValidityDays,omitempty"`
	LeafValidityDays    int           `json:"leafValidityDays"`
	CRLValidityDays     int           `json:"crlValidityDays"`
	ExpiryNoticeDays    int           `json:"expiryNoticeDays,omitempty"`
	AllowedNamePatterns []string      `json:"allowedNamePatterns,omitempty"`
	PermittedDNSDomains []string      `json:"permittedDNSDomains,omitempty"`
	ExcludedDNSDomains  []string      `json:"excludedDNSDomains,omitempty"`
	EKUTemplate         string        `json:"ekuTemplate"`
	AllowKerberosLogon  bool          `json:"allowKerberosLogon,omitempty"`
	KeyUsages           []string      `json:"keyUsages"`
	IssuerURL           string        `json:"issuerUrl,omitempty"`
	CRLURL              string        `json:"crlUrl,omitempty"`
}

func (p Policy) extendedKeyUsages() []x509.ExtKeyUsage {
	switch p.EKUTemplate {
	case "tls_client":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case "tls_both":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	default:
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
}

func (p *Policy) SetDefaults(name string) {
	if p.Subject == "" {
		p.Subject = name
	}
	if p.KeyPolicy == "" {
		p.KeyPolicy = pki.ECDSAP256
	}
	if p.CAValidityDays == 0 {
		p.CAValidityDays = 3650
	}
	if p.LeafValidityDays == 0 {
		p.LeafValidityDays = 90
	}
	if p.CRLValidityDays == 0 {
		p.CRLValidityDays = 7
	}
	if p.ExpiryNoticeDays == 0 {
		p.ExpiryNoticeDays = 30
	}
	if p.EKUTemplate == "" {
		p.EKUTemplate = "tls_server"
	}
	if len(p.KeyUsages) == 0 {
		p.KeyUsages = []string{"digital_signature"}
	}
}

func (p Policy) Validate() error {
	if p.Subject == "" || len(p.Subject) > 64 || strings.ContainsAny(p.Subject, "\r\n\x00") {
		return errors.New("subject must be a CA common name of 1 to 64 bytes")
	}
	if !p.KeyPolicy.ValidCA() {
		return errors.New("keyPolicy must be ecdsa-p256, ecdsa-p384, rsa-3072 or rsa-4096")
	}
	if p.PathLength < 0 || p.PathLength > 255 {
		return errors.New("pathLength must be between 0 and 255")
	}
	if p.LeafValidityDays < 1 || p.LeafValidityDays > 10950 {
		return errors.New("leafValidityDays must be between 1 and 10950")
	}
	if p.CAValidityDays < 0 || p.CAValidityDays > 10950 || (p.CAValidityDays > 0 && p.LeafValidityDays >= p.CAValidityDays) {
		return errors.New("caValidityDays must be greater than leafValidityDays and at most 10950")
	}
	if p.CRLValidityDays < 1 || p.CRLValidityDays > 30 {
		return errors.New("crlValidityDays must be between 1 and 30")
	}
	if p.ExpiryNoticeDays < 0 || p.ExpiryNoticeDays > 10950 {
		return errors.New("expiryNoticeDays must be between 0 and 10950")
	}
	switch p.EKUTemplate {
	case "tls_server", "tls_client", "tls_both":
	default:
		return errors.New("ekuTemplate must be tls_server, tls_client or tls_both")
	}
	for _, k := range p.KeyUsages {
		if k != "digital_signature" && k != "key_encipherment" {
			return errors.New("keyUsages must contain only digital_signature or key_encipherment")
		}
	}
	if !slices.Contains(p.KeyUsages, "digital_signature") {
		return errors.New("leaf keyUsages must include digital_signature")
	}
	for _, field := range []struct {
		name, prefix string
		names        []string
	}{
		{"allowedNamePatterns", "*.", p.AllowedNamePatterns},
		{"permittedDNSDomains", ".", p.PermittedDNSDomains},
		{"excludedDNSDomains", ".", p.ExcludedDNSDomains},
	} {
		if len(field.names) > 100 {
			return fmt.Errorf("%s may contain up to 100 DNS names", field.name)
		}
		for _, name := range field.names {
			if !namepolicy.ValidDNSName(strings.TrimPrefix(name, field.prefix)) {
				return fmt.Errorf("invalid DNS name %q in %s", name, field.name)
			}
		}
	}
	for _, raw := range []string{p.IssuerURL, p.CRLURL} {
		if raw == "" {
			continue
		}
		if !validPublicationURL(raw) {
			return errors.New("publication URLs must be absolute HTTP URLs with a path, without credentials, queries or fragments")
		}
	}
	return nil
}

func validPublicationURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 2048 && u.Scheme == "http" && u.Hostname() != "" && u.User == nil &&
		u.Fragment == "" && u.RawQuery == "" && !u.ForceQuery && u.Path != "" && asciiURL(raw)
}

func asciiURL(s string) bool {
	for _, c := range s {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}
