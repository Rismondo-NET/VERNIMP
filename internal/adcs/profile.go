package adcs

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type Profile store.ADCSProfile

func dnsName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// Validate normalizes a profile's explicit DNS names and strict subdomain suffixes.
func Validate(p *store.ADCSProfile) error {
	if p.HostID != "" && len(p.HostIDs) == 0 {
		p.HostIDs = []string{p.HostID}
	}
	if len(p.HostIDs) > store.MaxADCSAgents {
		return fmt.Errorf("select at most %d Windows agents", store.MaxADCSAgents)
	}
	seen := map[string]bool{}
	for _, host := range p.HostIDs {
		if seen[host] {
			return errors.New("each Windows agent can be selected once")
		}
		seen[host] = true
	}
	if len(p.HostIDs) == 0 || seen[""] || !workerchan.ValidEnrollmentPair(p.CAConfig, p.Template) {
		return errors.New("select an enrolled Windows agent and enter a CA configuration (host\\CA name) and template name")
	}
	if p.RenewalDays < 0 || p.RenewalDays > 3650 {
		return errors.New("template renewal period must be between 0 and 3650 days")
	}
	if len(p.AllowedNames)+len(p.AllowedSuffixes) == 0 || len(p.AllowedNames)+len(p.AllowedSuffixes) > 256 {
		return errors.New("configure between 1 and 256 allowed DNS names or suffixes")
	}
	for i, name := range p.AllowedNames {
		name = dnsName(name)
		if !internalca.ValidDNSName(strings.TrimPrefix(name, "*.")) {
			return errors.New("allowed names must be DNS names or explicit wildcard DNS names")
		}
		p.AllowedNames[i] = name
	}
	for i, suffix := range p.AllowedSuffixes {
		suffix = dnsName(strings.TrimPrefix(strings.TrimSpace(suffix), "."))
		if !internalca.ValidDNSName(suffix) {
			return errors.New("allowed suffixes must be DNS names")
		}
		p.AllowedSuffixes[i] = suffix
	}
	slices.Sort(p.AllowedNames)
	slices.Sort(p.AllowedSuffixes)
	p.AllowedNames = slices.Compact(p.AllowedNames)
	p.AllowedSuffixes = slices.Compact(p.AllowedSuffixes)
	return nil
}

func (p Profile) Allows(name string) bool {
	name = dnsName(name)
	if !internalca.ValidDNSName(strings.TrimPrefix(name, "*.")) {
		return false
	}
	if slices.Contains(p.AllowedNames, name) {
		return true
	}
	if strings.HasPrefix(name, "*.") {
		return false
	}
	return slices.ContainsFunc(p.AllowedSuffixes, func(suffix string) bool {
		return strings.HasSuffix(name, "."+suffix)
	})
}
