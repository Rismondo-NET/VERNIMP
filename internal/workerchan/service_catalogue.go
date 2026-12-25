package workerchan

import (
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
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

// ExchangeFeature asks for the mail ports and connectors of Exchange. A server
// before it refuses a report with them, so without the token an agent does not
// even look for Exchange. With it the agent always reports the entry, also when
// there is no Exchange: an agent that says nothing did not look.
const ExchangeFeature = "service-exchange"

const (
	maxServiceUses       = 24
	maxCatalogueServices = 40
	maxNames             = 512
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
	// Names is what a connector of Exchange names where nobody saw a certificate:
	// <I>issuer<S>subject. It is only text to show.
	Names string `json:"names,omitempty"`
	// Policy is the exact name of a policy of Network Policy Server or of a
	// connector of Exchange. Place has it only as a label, in which different names
	// can look the same. An agent that was not asked for it says nothing, and then
	// the policy cannot be chosen.
	Policy string `json:"policy,omitempty"`
	// Connector is the ID that Exchange gave a connector. It stays when the name or
	// the role changes, and no other connector ever has it. A receive connector
	// always has it here, a send connector may.
	Connector string `json:"connector,omitempty"`
	// Manual says why the agent cannot change the certificate of the policy: form
	// (not one certificate for Protected EAP) or name (one that cannot be sent).
	Manual string `json:"manual,omitempty"`
}

const (
	manualForm = "form"
	manualName = "name"
)

// mailConnector begins the place of a connector of Exchange (worker/windows/Services.ps1).
// Its name follows.
var mailConnector = regexp.MustCompile(`^(Receive connector (between servers )?on port [0-9]{1,5}|Send connector): `)

var connectorID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// mailPort is the port in the place of a receive connector, and empty for others.
func mailPort(place string) string {
	_, port, _ := strings.Cut(mailConnector.FindString(place), " on port ")
	return strings.TrimSuffix(port, ": ")
}

// connectorPort is what a place of a receive connector is: this connector and this
// port, whatever name and role it has. It is empty for every other place.
func (u ServiceUseSeen) connectorPort() string {
	port := mailPort(u.Place)
	if u.Connector == "" || port == "" {
		return ""
	}
	return u.Connector + ":" + port
}

// PolicyPlace is a place of Network Policy Server or Exchange with the exact name
// of its policy or connector, and any other place as it is.
func PolicyPlace(place, policy string) string {
	switch {
	case policy == "":
		return place
	case strings.HasPrefix(place, npsPolicyPlace):
		return npsPolicyPlace + policy
	case mailConnector.MatchString(place):
		return mailConnector.FindString(place) + policy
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
		"prtg", "horizon", "veeam", "citrix_broker", "web_hosting_store", "service_stores", "exchange":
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
		case "present", "unavailable", "absent":
			if len(s.Uses) != 0 || s.State == "absent" && s.Service != exchange {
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
				(u.Names != "" && (s.Service != exchange || u.Fingerprint != "" || len([]rune(u.Names)) > maxNames || strings.ContainsFunc(u.Names, unicode.IsControl))) ||
				!slices.Contains([]string{"", manualForm, manualName}, u.Manual) || (s.Service != NPSBinding && s.Service != exchange && (u.Policy != "" || u.Manual != "")) ||
				(s.Service == exchange && mailPort(u.Place) != "" && u.Connector == "") ||
				(u.Connector != "" && (s.Service != exchange || !mailConnector.MatchString(u.Place) || !connectorID.MatchString(u.Connector))) {
				return false
			}
			if u.Policy != "" && !policyName(u.Policy) {
				u.Policy, u.Manual = "", manualName
			}
		}
	}
	return true
}
