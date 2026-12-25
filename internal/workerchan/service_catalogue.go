package workerchan

import (
	"slices"
	"strings"
	"time"
)

// ServiceCatalogueFeature asks a Windows agent for the services on the host
// that use certificates beyond the bindings VERNIMP can select. The server
// names it only on the lease of an explicit host inspection, next to
// certificate-details. An older agent ignores the token.
const ServiceCatalogueFeature = "service-catalogue"

// PolicyNamesFeature asks for the exact name of each policy of Network Policy
// Server beside its label. A server before it refuses a report with these
// fields, so an agent sends them only to one that asks.
const PolicyNamesFeature = "service-policy-names"

const (
	maxServiceUses       = 24
	maxCatalogueServices = 40
)

// ServiceCertificates is one service of the catalogue. It is an observation for
// display: it never selects, matches, verifies or authorizes anything.
type ServiceCertificates struct {
	Service string           `json:"service"`
	State   string           `json:"state"`
	Uses    []ServiceUseSeen `json:"uses"`
}

// ServiceUseSeen is one place of a service. NotAfter is what the certificate at
// that place says; the leaf need not be in the personal store.
type ServiceUseSeen struct {
	Place       string     `json:"place"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
	// Note says why a place has no certificate: automatic (the service picks
	// or creates one itself), missing (configured, but not found locally),
	// no_tls (no certificate configured) or central_store (IIS central store).
	Note string `json:"note,omitempty"`
	// Policy is the exact name of a policy of Network Policy Server. Place has it
	// only as a label, in which different names can look the same. An agent that
	// was not asked for it says nothing, and then the policy cannot be chosen.
	Policy string `json:"policy,omitempty"`
	// Manual says why the agent cannot change the certificate of the policy: form
	// (not one certificate for Protected EAP) or name (one that cannot be sent).
	Manual string `json:"manual,omitempty"`
}

const (
	manualForm = "form"
	manualName = "name"
)

// PolicyPlace is a place of Network Policy Server with the exact name of its
// policy, and any other place as it is.
func PolicyPlace(place, policy string) string {
	switch {
	case policy == "":
		return place
	case strings.HasPrefix(place, npsPolicyPlace):
		return npsPolicyPlace + policy
	}
	return "Policy " + policy
}

// changeable reports whether the agent said that it can change the certificate
// of this network policy.
func (u ServiceUseSeen) changeable() bool {
	return u.Policy != "" && u.Manual == "" && strings.HasPrefix(u.Place, npsPolicyPlace)
}

// KnownService reports whether an agent may report the service. The agent's
// list is $script:WorkerServiceCatalogue in worker/windows/Services.ps1.
func KnownService(name string) bool {
	switch name {
	case "iis_ftp", "iis_ccs", "wmsvc", "wsus", "mecm", "rd_web", "adcs_web", "storefront",
		"reporting_services", "wap", "direct_access", "http_sys_app", "nps", "sql_server",
		"hyperv_replica", "smb_quic", "ikev2", "admin_center", "entra_connector", "entra_connect",
		"prtg", "horizon", "veeam", "citrix_broker", "web_hosting_store", "service_stores":
		return true
	}
	return false
}

// validServices also marks a policy whose name cannot be used, so that one such
// name is shown with its reason and does not cost the whole report.
func (d *Discovery) validServices(offered bool) bool {
	if d == nil || d.Services == nil {
		return true
	}
	if !offered || len(d.Services) > maxCatalogueServices {
		return false
	}
	seen := map[string]bool{}
	for _, s := range d.Services {
		if !KnownService(s.Service) || seen[s.Service] || s.Uses == nil || len(s.Uses) > maxServiceUses {
			return false
		}
		seen[s.Service] = true
		switch s.State {
		case "read", "partial", "truncated":
		case "present", "unavailable":
			if len(s.Uses) != 0 {
				return false
			}
		default:
			return false
		}
		for i := range s.Uses {
			u := &s.Uses[i]
			if !discoveryLabel.MatchString(u.Place) || strings.TrimSpace(u.Place) == "" ||
				(u.Fingerprint != "" && !fingerprint(u.Fingerprint)) ||
				(u.NotAfter != nil && (u.Fingerprint == "" || u.NotAfter.Year() < 1900 || u.NotAfter.Year() > 9999)) ||
				!slices.Contains([]string{"", "automatic", "missing", "no_tls", "central_store"}, u.Note) ||
				(u.Note != "" && u.Fingerprint != "") ||
				!slices.Contains([]string{"", manualForm, manualName}, u.Manual) || (s.Service != NPSBinding && (u.Policy != "" || u.Manual != "")) {
				return false
			}
			if u.Policy != "" && !policyName(u.Policy) {
				u.Policy, u.Manual = "", manualName
			}
		}
	}
	return true
}
