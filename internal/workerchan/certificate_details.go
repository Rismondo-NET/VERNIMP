package workerchan

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
)

// WorkerFeatures is the feature list every worker response advertises.
const WorkerFeatures = "shared-binding, failure-reason, failure-detail, binding-discovery, extended-discovery"

// CertificateDetailsFeature asks for display names in one inventory report.
// The server adds it to Vernimp-Worker-Features only on the poll response that
// leases an explicit host inspection's inventory (no fingerprint, no selectors,
// no delivery). An agent that sees the token may add Installed.Details to the
// report for that lease; an older agent ignores the token, and a newer agent
// sends nothing new to a server that never names it. The operation itself is
// unchanged, so an agent that checks lease fields strictly still accepts it.
const CertificateDetailsFeature = "certificate-details"

// Features is the Vernimp-Worker-Features value for this poll's response.
func (l Lease) Features() string {
	features := WorkerFeatures
	if l.CertificateDetails {
		features += ", " + CertificateDetailsFeature
	}
	if l.BindingInitialization {
		features += ", " + BindingInitializationFeature
	}
	return features
}

const (
	// MaxDetailDNSNames is how many DNS names one certificate may list.
	MaxDetailDNSNames = 4
	// MaxCertificateDetailsBytes bounds all details of one report, encoded.
	MaxCertificateDetailsBytes = 48 << 10
)

// CertificateDetails is display text for an inspection. It never selects,
// matches, verifies or authorizes anything: the fingerprint identifies the
// leaf. Name and Issuer are each one simple name (normally the common name),
// not a distinguished name. DNSNames are subject alternative dNSName entries
// only, never e-mail, UPN, URI, IP or directory names. An empty object means
// the agent looked and found nothing it may show; no details means none were
// supplied (an older agent, no request, or the report's size budget).
type CertificateDetails struct {
	Name         string   `json:"name,omitempty"`
	Issuer       string   `json:"issuer,omitempty"`
	DNSNames     []string `json:"dns_names,omitempty"`
	MoreDNSNames bool     `json:"more_dns_names,omitempty"`
}

// Latin letters (ASCII, Latin-1 and Latin Extended-A), digits and a few
// separators; no '@', '=', quotes, '<', '>' or '&'. The Windows agent uses the
// same class, so a name it sends is always accepted here. 64 is the X.520
// upper bound for a common name.
const displayNameChars = `A-Za-z0-9\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}`

var displayName = regexp.MustCompile(`^[` + displayNameChars + `*][` + displayNameChars + ` ._*(),:/+-]{0,63}$`)

func validDisplayName(s string) bool {
	return s == "" || (displayName.MatchString(s) && strings.TrimSpace(s) == s)
}

func validDetailDNSName(s string) bool {
	if len(s) > 253 {
		return false
	}
	if rest, wildcard := strings.CutPrefix(s, "*."); wildcard {
		s = rest
	}
	return internalca.ValidDNSName(s)
}

func (d *CertificateDetails) valid() bool {
	if !validDisplayName(d.Name) || !validDisplayName(d.Issuer) || len(d.DNSNames) > MaxDetailDNSNames ||
		(d.MoreDNSNames && len(d.DNSNames) != MaxDetailDNSNames) {
		return false
	}
	seen := map[string]bool{}
	for _, n := range d.DNSNames {
		if !validDetailDNSName(n) || seen[n] {
			return false
		}
		seen[n] = true
	}
	return true
}

// certificateDetails reports whether a lease of r may carry certificate
// details: an explicit inspection's inventory, never a delivery read-back.
func certificateDetails(r record, o Operation) bool {
	return r.delivery == "" && o.Kind == Inventory && o.Enrollment == nil && o.Fingerprint == "" && len(o.Bindings) == 0
}

func validCertificateDetails(certificates []Installed, allowed bool) bool {
	total := 0
	for _, c := range certificates {
		if c.Details == nil {
			continue
		}
		if !allowed || !c.Details.valid() {
			return false
		}
		raw, err := json.Marshal(c.Details)
		if err != nil {
			return false
		}
		if total += len(raw); total > MaxCertificateDetailsBytes {
			return false
		}
	}
	return true
}
