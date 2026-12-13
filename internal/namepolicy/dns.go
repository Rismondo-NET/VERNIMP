// Package namepolicy implements DNS name patterns used by certificate policy.
package namepolicy

import (
	"regexp"
	"strings"
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ASCII reports whether a DNS name uses only ASCII octets. Check before
// case conversion, which can turn e.g. a Kelvin sign into the letter k.
func ASCII(name string) bool {
	for i := 0; i < len(name); i++ {
		if name[i] >= 128 {
			return false
		}
	}
	return true
}

// ValidDNSName reports whether name is a multi-label DNS name without a wildcard.
func ValidDNSName(name string) bool {
	if len(name) > 253 || !ASCII(name) || !strings.Contains(name, ".") {
		return false
	}
	for _, label := range strings.Split(strings.ToLower(name), ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// MatchesDNSPattern matches a literal DNS name or a wildcard in the first label.
// Callers validate the name and pattern before using them.
func MatchesDNSPattern(name, pattern string) bool {
	name, pattern = strings.ToLower(name), strings.ToLower(pattern)
	if name == pattern {
		return true
	}
	_, suffix, found := strings.Cut(name, ".")
	return found && pattern == "*."+suffix
}
