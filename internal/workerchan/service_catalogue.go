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
		for _, u := range s.Uses {
			if !discoveryLabel.MatchString(u.Place) || strings.TrimSpace(u.Place) == "" ||
				(u.Fingerprint != "" && !fingerprint(u.Fingerprint)) ||
				(u.NotAfter != nil && (u.Fingerprint == "" || u.NotAfter.Year() < 1900 || u.NotAfter.Year() > 9999)) ||
				!slices.Contains([]string{"", "automatic", "missing", "no_tls", "central_store"}, u.Note) ||
				(u.Note != "" && u.Fingerprint != "") {
				return false
			}
		}
	}
	return true
}
