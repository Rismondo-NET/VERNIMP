package issuingca

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

func allowedNames(p Policy, chain []*x509.Certificate, names []string) error {
	for _, original := range names {
		name := strings.ToLower(original)
		if !namepolicy.ValidDNSName(strings.TrimPrefix(name, "*.")) {
			return fmt.Errorf("%q is not a DNS certificate name", original)
		}
		if len(p.AllowedNamePatterns) > 0 && !slices.ContainsFunc(p.AllowedNamePatterns, func(pattern string) bool {
			return namepolicy.MatchesDNSPattern(name, pattern)
		}) {
			return fmt.Errorf("name %q is outside the CA profile's allowed name patterns", original)
		}
		for _, ca := range chain {
			if len(ca.PermittedDNSDomains) > 0 && !slices.ContainsFunc(ca.PermittedDNSDomains, func(constraint string) bool {
				return dnsWithin(name, constraint)
			}) {
				return fmt.Errorf("name constraint on %q: %q is outside the permitted DNS domains", ca.Subject.CommonName, original)
			}
			for _, constraint := range ca.ExcludedDNSDomains {
				if dnsWithin(name, constraint) || wildcardCoversExcluded(name, constraint) {
					return fmt.Errorf("name constraint on %q: %q covers an excluded DNS domain", ca.Subject.CommonName, original)
				}
			}
		}
	}
	return nil
}

func dnsWithin(name, constraint string) bool {
	domain := strings.ToLower(strings.TrimPrefix(constraint, "."))
	return constraint == "" || strings.HasSuffix(name, "."+domain) || (!strings.HasPrefix(constraint, ".") && name == domain)
}

// A wildcard covers every next label, including an excluded name at that level.
func wildcardCoversExcluded(name, constraint string) bool {
	base, wildcard := strings.CutPrefix(name, "*.")
	_, excludedBase, dotted := strings.Cut(strings.ToLower(constraint), ".")
	return wildcard && dotted && excludedBase == base && !strings.HasPrefix(constraint, ".")
}
