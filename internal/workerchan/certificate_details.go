package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
)

// WorkerFeatures is the feature list every worker response advertises.
const WorkerFeatures = "shared-binding, failure-reason, failure-detail, binding-discovery, extended-discovery, " + UncheckedUnitsFeature + ", " + WindowsKeyRules

// UncheckedUnitsFeature says that the server knows Linux units without a live
// check. An agent offers them only to such a server, because an older one
// refuses the whole poll.
const UncheckedUnitsFeature = "unchecked-units"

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
		features += ", certificate-labels, " + ServiceCatalogueFeature + ", " + PolicyNamesFeature + ", " + ExchangeFeature + ", " + ExchangePlanFeature + ", " + CertificateDetailsFeature
	}
	if l.HeldBindings {
		features += ", " + HeldBindingsFeature
	}
	if l.LegacyKey {
		features += ", " + LegacyKeyFeature
	}
	if l.LinuxServices {
		features += ", " + LinuxServicesFeature
	}
	if l.BindingInitialization {
		if l.Operation.Kind == PreflightBinding || (l.Operation.Kind == InitializeBinding && l.Operation.Initialize == InitializeAdoptServed) {
			features += ", " + LDAPSSelectServedFeature
		}
		if l.LDAPSServedNames && l.Operation.Kind == PreflightBinding {
			features += ", " + LDAPSNamesFeature
		}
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
	FriendlyName string   `json:"friendly_name,omitempty"`
	CommonName   string   `json:"common_name,omitempty"`
	Name         string   `json:"name,omitempty"`
	Issuer       string   `json:"issuer,omitempty"`
	DNSNames     []string `json:"dns_names,omitempty"`
	MoreDNSNames bool     `json:"more_dns_names,omitempty"`
}

func validDisplayName(s string) bool {
	return leafnames.ValidLabel(s)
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
	if !validDisplayName(d.FriendlyName) || !validDisplayName(d.CommonName) ||
		!validDisplayName(d.Name) || !validDisplayName(d.Issuer) || len(d.DNSNames) > MaxDetailDNSNames ||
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

// A preparation also reads without a deployment. Only an explicit preflight
// job may collect display names.
func ldapsServedNames(ctx context.Context, tx *sql.Tx, r record, o Operation) bool {
	if r.delivery != "" || o.Kind != PreflightBinding {
		return false
	}
	var kind string
	return tx.QueryRowContext(ctx, "SELECT kind FROM jobs WHERE id=?", r.job).Scan(&kind) == nil && kind == PreflightJobKind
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
