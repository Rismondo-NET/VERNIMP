package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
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

// ExchangePlanFeature asks for the plan of Exchange beside what its ports
// present (ServiceCertificates.Plan). A server before it refuses a report with it.
const ExchangePlanFeature = "exchange-plan"

// ServiceInspection contains only display facts from the host behind one
// connection. Permission to change a service says nothing about its presence.
type ServiceInspection struct {
	Hostname   string
	ObservedAt time.Time
	Services   []ServiceCertificates
}

// Inspecting a delivery must also work before the first inventory. As in
// Observations, take the last accepted report, even after a clock correction.
// ErrServiceReport comes with the name of the host and without any service.
func LastServiceInspection(ctx context.Context, db store.Querier, connectionID string) (ServiceInspection, error) {
	var out ServiceInspection
	var ms int64
	var raw string
	err := db.QueryRowContext(ctx, `SELECT h.hostname, COALESCE(o.observed_ms,0), COALESCE(o.result,'{}')
		FROM worker_hosts h LEFT JOIN worker_observations o ON o.rowid=(
			SELECT rowid FROM worker_observations WHERE host_id=h.id AND kind=? AND binding='' ORDER BY rowid DESC LIMIT 1)
		WHERE h.connection_id=? AND h.deleted_ms IS NULL`, Inventory, connectionID).Scan(&out.Hostname, &ms, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	var result struct {
		Discovery struct {
			Services []ServiceCertificates `json:"services"`
		} `json:"discovery"`
	}
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		return out, fmt.Errorf("%w: %w", ErrServiceReport, err)
	}
	if ms != 0 {
		out.ObservedAt = store.T(ms)
	}
	out.Services = result.Discovery.Services
	return out, nil
}

// ErrServiceReport refuses a stored inspection that cannot be read. The next
// inspection replaces it.
var ErrServiceReport = errors.New("the stored inspection cannot be read")

const (
	maxServiceUses       = 24
	maxCatalogueServices = 40
	maxNames             = 512
	// maxPlannedServices are the 60 ports and send connectors that the agent
	// changes at most ($script:WorkerExchangeMost in ServiceTargets.ps1), IMAP and POP.
	maxPlannedServices = 62
)

// ServiceCertificates is one service of the catalogue. It is an observation for
// display: it never selects, matches, verifies or authorizes anything.
type ServiceCertificates struct {
	Service string           `json:"service"`
	State   string           `json:"state"`
	Uses    []ServiceUseSeen `json:"uses"`
	// Plan is what the settings of Exchange mean now. Nobody saw it on a port. It
	// names every service that a delivery can change, or it is not there.
	Plan []PlannedService `json:"plan,omitempty"`
}

// PlannedService is one service of Exchange that presents a certificate: a
// connector, IMAP or POP.
type PlannedService struct {
	// ID is the ID of the connector in Exchange, or IMAP or POP.
	ID string `json:"id"`
	// Kind is front (a receive connector of clients), hub (one between servers),
	// send or mail (IMAP and POP).
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	Ports []int  `json:"ports"`
	// Named: the connector names its certificate by issuer and subject.
	Named bool `json:"named"`
	// Moves: the service can take a new certificate with its name although it does
	// not use the one that is replaced. Only the agent knows that rule.
	Moves bool `json:"moves"`
	// Certificates is the one that the settings mean, several if it depends on
	// something that only Exchange knows, and none if there is no such one.
	Certificates []string `json:"certificates"`
}

func (p PlannedService) valid() bool {
	own := p.ID == "IMAP" || p.ID == "POP"
	return (own || connectorID.MatchString(p.ID)) && own == (p.Kind == "mail") && slices.Contains([]string{"front", "hub", "send", "mail"}, p.Kind) && policyName(p.Name) &&
		p.Ports != nil && len(p.Ports) <= maxPlannedServices && (len(p.Ports) > 0) == (p.Kind == "front" || p.Kind == "hub") && !slices.ContainsFunc(p.Ports, func(n int) bool { return n < 1 || n > 65535 }) &&
		p.Certificates != nil && len(p.Certificates) <= 8 && !slices.ContainsFunc(p.Certificates, func(fp string) bool { return !fingerprint(fp) })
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

// MailPort is the receive port of an observed connector, if any.
func (u ServiceUseSeen) MailPort() string { return mailPort(u.Place) }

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
		planned := map[string]bool{}
		for _, p := range s.Plan {
			if s.Service != ExchangeBinding || len(s.Plan) > maxPlannedServices || planned[p.ID] || !p.valid() {
				return false
			}
			planned[p.ID] = true
		}
		switch s.State {
		case "read", "partial", "truncated":
		case "present", "unavailable", "absent":
			if len(s.Uses) != 0 || s.State == "absent" && s.Service != ExchangeBinding {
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
				(u.Names != "" && (s.Service != ExchangeBinding || u.Fingerprint != "" || len([]rune(u.Names)) > maxNames || strings.ContainsFunc(u.Names, unicode.IsControl))) ||
				!slices.Contains([]string{"", manualForm, manualName}, u.Manual) || (s.Service != NPSBinding && s.Service != ExchangeBinding && (u.Policy != "" || u.Manual != "")) ||
				(s.Service == ExchangeBinding && mailPort(u.Place) != "" && u.Connector == "") ||
				(u.Connector != "" && (s.Service != ExchangeBinding || !mailConnector.MatchString(u.Place) || !connectorID.MatchString(u.Connector))) {
				return false
			}
			if u.Policy != "" && !policyName(u.Policy) {
				u.Policy, u.Manual = "", manualName
			}
		}
	}
	return true
}
