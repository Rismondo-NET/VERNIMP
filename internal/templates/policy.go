// Package templates describes leaf certificate policy independently of storage
// and issuer dispatch.
package templates

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

const DefaultID = "default"
const JobVersionParam = "template_version"

type FieldRule string

const (
	Optional FieldRule = "optional"
	Required FieldRule = "required"
)

// Policy restricts a managed certificate. An empty name pattern list allows
// every name of the permitted SAN types. Zero validity inherits the CA limit.
type Policy struct {
	Disabled            bool                 `json:"disabled"`
	AllowWildcard       bool                 `json:"allowWildcard"`
	ExtendedKeyUsages   []string             `json:"extendedKeyUsages"`
	KeyUsages           []string             `json:"keyUsages"`
	KeyPolicies         []pki.KeyPolicy      `json:"keyPolicies"`
	ValidityDays        int                  `json:"validityDays"`
	AllowedNamePatterns []string             `json:"allowedNamePatterns"`
	SubjectFields       map[string]FieldRule `json:"subjectFields"`
	SANTypes            []pki.SANType        `json:"sanTypes"`
	ACMEProfile         string               `json:"acmeProfile,omitempty"`
	ADCSTemplate        string               `json:"adcsTemplate,omitempty"`
}

type Refusal struct {
	Reason, Field, Message string
}

func (r *Refusal) Error() string { return r.Message }
func (r *Refusal) Cause() cause.Cause {
	return cause.Cause{Code: cause.CertificateTemplateRefused, Evidence: map[string]any{"reason": r.Reason, "field": r.Field}}
}

var (
	label     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	shortName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	country   = regexp.MustCompile(`^[A-Z]{2}$`)
)

var fields = []string{"O", "OU", "C", "ST", "L"}

func validDNS(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func dnsName(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func parseIP(s string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(s)
	return ip.Unmap(), err == nil && ip.Zone() == ""
}

// NormalizeIdentity checks identity syntax, independently of any template.
func NormalizeIdentity(i pki.Identity) (pki.Identity, error) {
	if len(i.SANs) == 0 || len(i.SANs) > 100 {
		return i, &Refusal{"san_count", "sans", "Enter between 1 and 100 SANs."}
	}
	sans := make([]pki.SAN, 0, len(i.SANs))
	for _, san := range i.SANs {
		switch san.Type {
		case pki.SANDNS:
			san.Value = dnsName(strings.TrimSpace(san.Value))
			if !validDNS(strings.TrimPrefix(san.Value, "*.")) {
				return i, &Refusal{"san_syntax", "sans", "Enter a valid DNS name in each DNS SAN."}
			}
		case pki.SANIP:
			ip, ok := parseIP(strings.TrimSpace(san.Value))
			if !ok {
				return i, &Refusal{"san_syntax", "sans", "Enter an IPv4 or IPv6 address in each IP SAN."}
			}
			san.Value = ip.String()
		default:
			return i, &Refusal{"san_type", "sans", "Choose DNS or IP for each SAN."}
		}
		if !slices.Contains(sans, san) {
			sans = append(sans, san)
		}
	}
	i.SANs = sans
	i.CommonName = strings.TrimSpace(i.CommonName)
	if i.CommonName != "" {
		i.CommonName = dnsName(i.CommonName)
		if ip, ok := parseIP(i.CommonName); ok {
			i.CommonName = ip.String()
		}
		if len(i.CommonName) > 64 || !slices.ContainsFunc(sans, func(s pki.SAN) bool { return s.Value == i.CommonName }) {
			return i, &Refusal{"common_name", "commonName", "Choose a SAN of at most 64 bytes as the common name, or leave it empty."}
		}
	}
	for index, value := range []*string{&i.Subject.Organization, &i.Subject.OrganizationalUnit, &i.Subject.Country, &i.Subject.State, &i.Subject.Locality} {
		*value = strings.TrimSpace(*value)
		if len(*value) > 64 || strings.ContainsFunc(*value, unicode.IsControl) {
			return i, &Refusal{"subject_syntax", fields[index], fmt.Sprintf("Enter up to 64 bytes of text for subject field %s.", fields[index])}
		}
	}
	i.Subject.Country = strings.ToUpper(i.Subject.Country)
	if i.Subject.Country != "" && !country.MatchString(i.Subject.Country) {
		return i, &Refusal{"subject_syntax", "C", "Enter a two-letter country code."}
	}
	return i, nil
}

// Check enforces template restrictions on a normalized certificate identity.
func (p Policy) Check(i pki.Identity, key pki.KeyPolicy) error {
	if p.Disabled {
		return &Refusal{"disabled", "templateId", "The certificate template is disabled."}
	}
	if !slices.Contains(p.KeyPolicies, key) {
		return &Refusal{"key_policy", "keyPolicy", "The certificate template does not allow this key type or size."}
	}
	for _, san := range i.SANs {
		if san.Type == pki.SANDNS && strings.HasPrefix(san.Value, "*.") && !p.AllowWildcard {
			return &Refusal{"wildcard", "sans", "The certificate template does not allow wildcard certificates."}
		}
		if !slices.Contains(p.SANTypes, san.Type) {
			return &Refusal{"san_type", "sans", fmt.Sprintf("The certificate template does not allow %s SANs.", san.Type)}
		}
		if len(p.AllowedNamePatterns) != 0 && !slices.ContainsFunc(p.AllowedNamePatterns, func(pattern string) bool { return matches(san, pattern) }) {
			return &Refusal{"name_pattern", "sans", fmt.Sprintf("SAN %q is outside the certificate template's allowed name patterns.", san.Value)}
		}
	}
	for index, value := range []string{i.Subject.Organization, i.Subject.OrganizationalUnit, i.Subject.Country, i.Subject.State, i.Subject.Locality} {
		field := fields[index]
		switch {
		case p.SubjectFields[field] == Required && value == "":
			return &Refusal{"subject_required", field, "The certificate template requires subject field " + field + "."}
		case p.SubjectFields[field] == "" && value != "":
			return &Refusal{"subject_forbidden", field, "The certificate template does not allow subject field " + field + "."}
		}
	}
	return nil
}

func matches(san pki.SAN, pattern string) bool {
	switch san.Type {
	case pki.SANDNS:
		pattern = dnsName(pattern)
		_, suffix, dotted := strings.Cut(san.Value, ".")
		return san.Value == pattern || (dotted && pattern == "*."+suffix)
	case pki.SANIP:
		ip, _ := parseIP(san.Value)
		if exact, ok := parseIP(pattern); ok {
			return ip == exact
		}
		network, err := netip.ParsePrefix(pattern)
		return err == nil && network.Contains(ip)
	}
	return false
}

// Validate checks a proposed template against the owning source's leaf keys.
func (p Policy) Validate(allowedKeys []pki.KeyPolicy) error {
	if len(p.KeyPolicies) == 0 || len(p.KeyPolicies) > len(allowedKeys) ||
		slices.ContainsFunc(p.KeyPolicies, func(k pki.KeyPolicy) bool { return !slices.Contains(allowedKeys, k) }) {
		return fmt.Errorf("choose supported key policies")
	}
	if len(p.SANTypes) == 0 || len(p.SANTypes) > 2 || slices.ContainsFunc(p.SANTypes, func(s pki.SANType) bool { return s != pki.SANDNS && s != pki.SANIP }) {
		return fmt.Errorf("choose DNS or IP SAN types")
	}
	for field, rule := range p.SubjectFields {
		if !slices.Contains(fields, field) || (rule != Optional && rule != Required) {
			return fmt.Errorf("subject fields must be O, OU, C, ST or L and optional or required")
		}
	}
	if p.ValidityDays < 0 || p.ValidityDays > 10950 {
		return fmt.Errorf("validityDays must be from 0 to 10950")
	}
	if len(p.AllowedNamePatterns) > 100 {
		return fmt.Errorf("enter at most 100 name patterns")
	}
	for _, pattern := range p.AllowedNamePatterns {
		_, ip := parseIP(pattern)
		net, err := netip.ParsePrefix(pattern)
		switch {
		case ip || (err == nil && !net.Addr().Is4In6()):
			if slices.Contains(p.SANTypes, pki.SANIP) {
				continue
			}
		case validDNS(strings.TrimPrefix(dnsName(pattern), "*.")):
			if slices.Contains(p.SANTypes, pki.SANDNS) {
				continue
			}
		}
		return fmt.Errorf("enter DNS names, one-label DNS wildcards, IP addresses or CIDR ranges for the selected SAN types")
	}
	if (p.ACMEProfile != "" && !shortName.MatchString(p.ACMEProfile)) || (p.ADCSTemplate != "" && !shortName.MatchString(p.ADCSTemplate)) {
		return fmt.Errorf("enter an issuer profile or template name of up to 64 letters, digits, dots, underscores or hyphens")
	}
	if err := distinct(p.KeyUsages, len(keyUsages), func(s string) bool { return keyUsages[s] != 0 }); err != nil {
		return fmt.Errorf("keyUsages must contain distinct supported leaf key usages")
	}
	if err := distinct(p.ExtendedKeyUsages, len(extended)+len(extraExtended), func(s string) bool {
		return extended[s] != 0 || len(extraExtended[s]) != 0
	}); err != nil {
		return fmt.Errorf("extendedKeyUsages must contain distinct supported leaf usages")
	}
	if slices.Contains(p.KeyUsages, "key_encipherment") &&
		(slices.Contains(p.KeyPolicies, pki.ECDSAP256) || slices.Contains(p.KeyPolicies, pki.ECDSAP384)) {
		return fmt.Errorf("key encipherment requires an RSA leaf key")
	}
	return nil
}

func distinct(values []string, limit int, valid func(string) bool) error {
	if len(values) > limit {
		return fmt.Errorf("too many choices")
	}
	for i, value := range values {
		if !valid(value) || slices.Contains(values[:i], value) {
			return fmt.Errorf("invalid choice")
		}
	}
	return nil
}

var keyUsages = map[string]x509.KeyUsage{
	"digital_signature": x509.KeyUsageDigitalSignature,
	"key_encipherment":  x509.KeyUsageKeyEncipherment,
}

var extended = map[string]x509.ExtKeyUsage{
	"server_auth": x509.ExtKeyUsageServerAuth,
	"client_auth": x509.ExtKeyUsageClientAuth,
}

var extraExtended = map[string]asn1.ObjectIdentifier{
	"kdc_auth":        {1, 3, 6, 1, 5, 2, 3, 5},
	"smartcard_logon": {1, 3, 6, 1, 4, 1, 311, 20, 2, 2},
	"rdp":             {1, 3, 6, 1, 4, 1, 311, 54, 1, 2},
}

// Usages converts the leaf-only names to their standard certificate fields.
func (p Policy) Usages() (x509.KeyUsage, []x509.ExtKeyUsage, []asn1.ObjectIdentifier) {
	var keys x509.KeyUsage
	var eku []x509.ExtKeyUsage
	var extra []asn1.ObjectIdentifier
	for _, usage := range p.KeyUsages {
		keys |= keyUsages[usage]
	}
	for _, usage := range p.ExtendedKeyUsages {
		if known := extended[usage]; known != 0 {
			eku = append(eku, known)
		} else if oid := extraExtended[usage]; oid != nil {
			extra = append(extra, oid)
		}
	}
	return keys, eku, extra
}
