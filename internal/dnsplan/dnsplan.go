// Package dnsplan decides, name by name, which DNS profile answers the
// validation of a certificate: the profile whose zone list has the longest
// suffix match for the name where the challenge record will end up, after an
// _acme-challenge CNAME has been followed.
package dnsplan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
)

// Profile is a DNS profile as far as resolution is concerned.
type Profile struct {
	ID, Name, Status string
	Zones            []string
	CheckRecord      func(fqdn, zone string) error
	// Delegation is set for a profile that answers a challenge name only when it
	// is a CNAME to a name of the profile's own (acme-dns): the name the CNAME at
	// challenge has to point to, and false when the profile has nothing for it.
	Delegation func(challenge string) (target string, ok bool)
	// Method is the ACME challenge type of a profile whose answers come from a
	// listener of this server; its zones are the names it answers for. Empty is
	// dns-01.
	Method string
}

// Assignment is the decision for one validated domain.
type Assignment struct {
	// Domain is the identifier the CA validates (a wildcard is its base domain).
	Domain string
	// Names are the certificate names that need this validation.
	Names []string
	// Method is the ACME challenge type when it is not dns-01. Challenge and
	// Record are then the domain itself, and Names holds no wildcard.
	Method string
	// Challenge is the name the CA looks up: _acme-challenge.<domain>.
	Challenge string
	// Record is where the TXT record is written: Challenge, or the end of the
	// CNAME chain that starts there.
	Record string
	// ViaCNAME is true when Record differs from Challenge.
	ViaCNAME bool
	// WildcardCNAME is the target of a wildcard CNAME that answers for the
	// challenge name while no record exists there ("*.example.com CNAME
	// example.com"). It is not a delegation and is not followed: the record is
	// written at the challenge name itself, which the wildcard then no longer
	// answers for. Empty when there is none.
	WildcardCNAME string
	// Profile is the DNS profile that writes it, and Zone the zone of that profile
	// the record lies in.
	Profile Profile
	Zone    string
}

// CNAMEs follows a CNAME at a challenge name. A nil CNAMEs, or one that says
// it is not configured, is not asked.
type CNAMEs interface {
	Configured() bool
	CNAME(ctx context.Context, fqdn string) (target string, found bool, err error)
}

// Error is a refusal in words an operator can act on.
type Error struct {
	Msg string
	// Names are the ones whose domain was refused.
	Names []string
	// Delegation is set when the refusal is a CNAME record that has to be created
	// or changed.
	Delegation *Delegation
	// Uncovered are the names that no given profile can answer.
	Uncovered []string
	// Delegated is where a CNAME leads the challenge of the Uncovered names.
	Delegated string
	// Owners are the profiles that all list Zone, so that nothing says which of
	// them answers.
	Owners []Profile
	Zone   string
	// Lookup is true when DNS could not be asked, which may pass, rather than
	// the names being unanswerable.
	Lookup bool
}

func (e *Error) Error() string { return e.Msg }

// wildcardProbe is a label nobody creates. A name that does not exist and still
// answers with a CNAME is answered by a wildcard record.
const wildcardProbe = "_vernimp-no-such-name"

func fqdn(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) + "." }

// ZoneOf returns the longest zone of the list that contains name, or "".
func ZoneOf(name string, zones []string) string {
	if !namepolicy.ASCII(name) {
		return ""
	}
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	best := ""
	for _, z := range zones {
		if !namepolicy.ASCII(z) {
			continue
		}
		z = strings.ToLower(strings.TrimSuffix(z, "."))
		if z != "" && (n == z || strings.HasSuffix(n, "."+z)) && len(z) > len(best) {
			best = z
		}
	}
	return best
}

// Domains lists the distinct identifiers a certificate's names need validated,
// with the names that lead to each.
func Domains(names []string) (domains []string, byDomain map[string][]string) {
	byDomain = map[string][]string{}
	for _, n := range names {
		d := strings.TrimPrefix(strings.ToLower(n), "*.")
		if !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
		byDomain[d] = append(byDomain[d], n)
	}
	return domains, byDomain
}

// Resolve answers every domain of the names through one of the profiles, or
// refuses with the first name it cannot answer. cnames may be nil.
func Resolve(ctx context.Context, names []string, profiles []Profile, cnames CNAMEs) (out []Assignment, err error) {
	for _, name := range names {
		if !namepolicy.ASCII(name) {
			return nil, &Error{Msg: "use ASCII DNS names, with Punycode for internationalized labels"}
		}
	}
	domains, byDomain := Domains(names)
	var dns, listeners []Profile
	for _, p := range profiles {
		if p.Method == "" {
			dns = append(dns, p)
		} else {
			listeners = append(listeners, p)
		}
	}
	var domain string
	defer func() {
		if refusal := (*Error)(nil); errors.As(err, &refusal) {
			refusal.Names, out = byDomain[domain], nil
		}
	}()
	for _, d := range domains {
		domain = d
		if len(listeners) != 0 {
			a, ok, err := listening(d, byDomain[d], dns, listeners)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, a)
				// A wildcard of the same domain is a validation of its own.
				byDomain[d] = slices.DeleteFunc(byDomain[d], func(n string) bool { return !wildcardName(n) })
				if len(byDomain[d]) == 0 {
					continue
				}
			}
		}
		a := Assignment{Domain: d, Names: byDomain[d], Challenge: fqdn("_acme-challenge." + d)}
		a.Record = a.Challenge
		if cnames != nil && cnames.Configured() {
			target, found, err := cnames.CNAME(ctx, a.Challenge)
			if err != nil {
				return nil, &Error{Msg: fmt.Sprintf("could not check whether %s is a CNAME: %v", strings.TrimSuffix(a.Challenge, "."), err), Lookup: true}
			}
			if found {
				if !namepolicy.ASCII(target) {
					return nil, &Error{Msg: "the challenge CNAME must use ASCII DNS labels"}
				}
				// A wildcard record answers for every name that does not exist,
				// this one included. Following it would put the record at the
				// wildcard's target (often the top of the zone) instead of at the
				// challenge name. A sibling name that cannot exist tells the two
				// apart: if it has the same CNAME, nobody delegated this name.
				probe, probed, err := cnames.CNAME(ctx, fqdn(wildcardProbe+"."+d))
				if err != nil {
					return nil, &Error{Msg: fmt.Sprintf("could not check whether the CNAME at %s comes from a wildcard record: %v", strings.TrimSuffix(a.Challenge, "."), err), Lookup: true}
				}
				if probed && namepolicy.ASCII(probe) && fqdn(probe) == fqdn(target) {
					a.WildcardCNAME = fqdn(target)
				} else {
					a.Record, a.ViaCNAME = fqdn(target), true
				}
			}
		}
		profilesForZone := dns
		if dp, target, ok := delegating(dns, a.Challenge); ok {
			checked := cnames != nil && cnames.Configured()
			switch {
			case !checked:
				// The CNAME cannot be looked at; the profile writes at the account
				// and the delegation is trusted. The plan says the CNAMEs were not
				// checked.
				a.Profile, a.Zone = dp, ZoneOf(a.Challenge, dp.Zones)
				// Record where the provider writes and check propagation there.
				// ViaCNAME remains false until the resolver observes delegation.
				a.Record = target
				out = append(out, a)
				continue
			case a.ViaCNAME && a.Record == target:
				a.Profile, a.Zone = dp, ZoneOf(a.Challenge, dp.Zones)
				out = append(out, a)
				continue
			}
			// The CNAME is missing or leads elsewhere: another profile may answer
			// there; otherwise the operator is told the record to create.
			profilesForZone = nil
			for _, p := range dns {
				if p.ID != dp.ID {
					profilesForZone = append(profilesForZone, p)
				}
			}
			var zones []string
			for _, p := range profilesForZone {
				zones = append(zones, p.Zones...)
			}
			if ZoneOf(a.Record, zones) == "" {
				return nil, delegationError(a, dp, target)
			}
		}
		var zones []string
		for _, p := range profilesForZone {
			zones = append(zones, p.Zones...)
		}
		zone := ZoneOf(a.Record, zones)
		if zone == "" {
			refusal := &Error{Msg: noProfile(a, profiles), Uncovered: a.Names}
			if a.ViaCNAME {
				refusal.Delegated = strings.TrimSuffix(a.Record, ".")
			}
			return nil, refusal
		}
		var owners []Profile
		for _, p := range profilesForZone {
			if slices.ContainsFunc(p.Zones, func(z string) bool { return namepolicy.ASCII(z) && strings.EqualFold(strings.TrimSuffix(z, "."), zone) }) {
				owners = append(owners, p)
			}
		}
		if len(owners) > 1 {
			var n []string
			for _, o := range owners {
				n = append(n, o.Name)
			}
			return nil, &Error{Owners: owners, Zone: zone, Msg: fmt.Sprintf("the zone %s is listed by more than one of the DNS profiles of this certificate (%s), so %s could be answered through any of them: remove all but one from the certificate", zone, strings.Join(n, ", "), strings.Join(a.Names, ", "))}
		}
		a.Profile, a.Zone = owners[0], zone
		if check := a.Profile.CheckRecord; check != nil {
			if err := check(a.Record, zone); err != nil {
				return nil, &Error{Msg: fmt.Sprintf("DNS profile %s cannot use %s. %s", a.Profile.Name, a.Record, err)}
			}
		}
		out = append(out, a)
	}
	return out, nil
}

func wildcardName(n string) bool { return strings.HasPrefix(n, "*.") }

// listening assigns a domain to a profile that answers on a listener of this
// server. The entry that matches the name most exactly decides, also between a
// listener and a DNS profile. A wildcard is never answered this way.
func listening(domain string, names []string, dns, listeners []Profile) (a Assignment, ok bool, err error) {
	wildcard := slices.IndexFunc(names, wildcardName)
	zoneOf := func(ps []Profile) string {
		var zones []string
		for _, p := range ps {
			zones = append(zones, p.Zones...)
		}
		return ZoneOf(domain, zones)
	}
	zone, other := zoneOf(listeners), zoneOf(dns)
	if zone == "" {
		return a, false, nil
	}
	if wildcard >= 0 && len(dns) == 0 {
		return a, false, &Error{Msg: fmt.Sprintf("%s is a wildcard: a CA validates it through a DNS record only (DNS-01). Add a DNS provider that covers %s to the certificate", names[wildcard], domain)}
	}
	if len(other) > len(zone) || !slices.ContainsFunc(names, func(n string) bool { return !wildcardName(n) }) {
		return a, false, nil
	}
	var owners []Profile
	for _, p := range slices.Concat(listeners, dns) {
		if ZoneOf(domain, p.Zones) == zone {
			owners = append(owners, p)
		}
	}
	if len(owners) > 1 {
		var n []string
		for _, o := range owners {
			n = append(n, o.Name)
		}
		return a, false, &Error{Owners: owners, Zone: zone, Msg: fmt.Sprintf("%s could be validated through more than one of the profiles of this certificate (%s), which all list %s: remove all but one, or use a profile that lists %s itself", domain, strings.Join(n, ", "), zone, domain)}
	}
	return Assignment{Domain: domain, Names: []string{domain}, Method: owners[0].Method, Challenge: fqdn(domain), Record: fqdn(domain),
		Profile: owners[0], Zone: zone}, true, nil
}

// For returns the assignment that answers one authorization of the CA. A domain
// and its wildcard are two authorizations and can have different methods.
func For(plan []Assignment, domain string, wildcard bool) (Assignment, bool) {
	i := slices.IndexFunc(plan, func(a Assignment) bool {
		return namepolicy.ASCII(domain) && strings.EqualFold(a.Domain, strings.TrimSuffix(domain, ".")) && (a.Method == "" || !wildcard)
	})
	if i < 0 {
		return Assignment{}, false
	}
	return plan[i], true
}

func noProfile(a Assignment, profiles []Profile) string {
	where := strings.TrimSuffix(a.Record, ".")
	var msg string
	if a.ViaCNAME {
		msg = fmt.Sprintf("%s has its challenge record delegated by a CNAME to %s, and no DNS profile of this certificate covers the zone of %s", strings.Join(a.Names, ", "), where, where)
	} else {
		msg = fmt.Sprintf("no DNS profile of this certificate covers %s: its challenge record would be %s", strings.Join(a.Names, ", "), where)
		if a.WildcardCNAME != "" {
			msg += fmt.Sprintf(" (the CNAME to %s that DNS shows there comes from a wildcard record and is not a delegation)", strings.TrimSuffix(a.WildcardCNAME, "."))
		}
	}
	if len(profiles) == 0 {
		return msg + "; the certificate names no DNS profile"
	}
	var zones []string
	for _, p := range profiles {
		zones = append(zones, p.Zones...)
	}
	slices.Sort(zones)
	return msg + fmt.Sprintf(" (zones offered: %s). Add a DNS profile whose zones include the zone of %s to the certificate, or create one", strings.Join(zones, ", "), where)
}

// Delegation is the CNAME record an operator has to create: Name must be a CNAME
// to Target. Found is where it points today, empty when there is none.
type Delegation struct {
	Name, Target, Found string
}

// delegating returns the profile that answers the challenge through a CNAME of
// its own, and the name the CNAME must point to.
func delegating(profiles []Profile, challenge string) (p Profile, target string, ok bool) {
	for _, c := range profiles {
		if c.Delegation == nil {
			continue
		}
		if t, found := c.Delegation(challenge); found {
			return c, fqdn(t), true
		}
	}
	return Profile{}, "", false
}

func delegationError(a Assignment, p Profile, target string) *Error {
	name := strings.TrimSuffix(a.Challenge, ".")
	to := strings.TrimSuffix(target, ".")
	d := &Delegation{Name: name, Target: to}
	if a.ViaCNAME {
		d.Found = strings.TrimSuffix(a.Record, ".")
		return &Error{Delegation: d, Msg: fmt.Sprintf("%s: the CNAME at %s points to %s, but the acme-dns account of profile %s needs it to point to %s: change the DNS record to %s CNAME %s",
			strings.Join(a.Names, ", "), name, d.Found, p.Name, to, name, to)}
	}
	return &Error{Delegation: d, Msg: fmt.Sprintf("%s: there is no CNAME at %s, and the acme-dns account of profile %s needs one: create the DNS record %s CNAME %s",
		strings.Join(a.Names, ", "), name, p.Name, name, to)}
}
