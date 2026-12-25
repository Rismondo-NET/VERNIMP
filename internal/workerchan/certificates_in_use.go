package workerchan

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CertificateInUse is one certificate that services of a host use, as the host
// reported it. It is an observation: it proves nothing about the network.
type CertificateInUse struct {
	Fingerprint string `json:"fingerprint"`
	// Name is what the certificate is called, empty when the agent did not say.
	Name string `json:"name,omitempty"`
	// Issuer is the name of the issuer, empty when the agent did not say.
	Issuer string `json:"issuer,omitempty"`
	// Names are the DNS names the agent said. More: it has others too.
	Names    []string  `json:"names,omitempty"`
	More     bool      `json:"more,omitempty"`
	NotAfter time.Time `json:"notAfter"`
	// Installed: the certificate is in the inventory of the host, so it can be
	// taken over from there.
	Installed bool `json:"installed,omitempty"`
	// Seen is when the host last said that a service uses it.
	Seen time.Time `json:"seen"`
	// Named is when an inspection last said that a self-renewing service uses it.
	// To find it in a store is less, and does not count. Zero if that is not known.
	Named  time.Time    `json:"named,omitzero"`
	Places []PlaceInUse `json:"places"`
}

// PlaceInUse is one place that uses a certificate. Service is the key of the
// inspection. For a service VERNIMP can change it is also the binding kind.
type PlaceInUse struct {
	Service string `json:"service"`
	Label   string `json:"label"`
	Place   string `json:"place,omitempty"`
	// Kind is the binding kind that can change this place, empty if none can.
	Kind string `json:"kind,omitempty"`
	// Connector is the receive connector of Exchange and its port. Place has only
	// its name, which can change or go to another connector.
	Connector string `json:"connector,omitempty"`
}

const (
	connector = "entra_connector"
	// connectorInUse is the certificate that the settings of the Entra private
	// network connector name.
	connectorInUse = "Connector certificate"
	// connectorUnsure is a certificate of the connector while nothing says
	// whether it is the one in use: from an agent before 1.1.44, or when the
	// agent cannot read the settings.
	connectorUnsure = "Connector identity"
	// replaced is a certificate that the connector had: its settings name another.
	replaced = "Replaced certificate"
)

// Unsure reports whether the inspection could not tell if the certificate at
// this place is still in use.
func (p PlaceInUse) Unsure() bool {
	return p.Service == connector && p.Place == connectorUnsure
}

// SelfRenewing names the services that renew their certificate by themselves, so
// that nobody has to. VERNIMP warns about their certificates only where somebody
// chose to watch them. A service belongs here only if its vendor says so for every
// installation of it:
//   - the Microsoft Entra private network connector: "automatically renewed every
//     couple of months", https://learn.microsoft.com/entra/global-secure-access/concept-connectors#connector-authentication
//
// AD FS renews its token certificates only while AutoCertificateRollover is on,
// and the inspection does not read that.
func SelfRenewing() []string { return []string{connector} }

// RenewsItself reports whether a service renews its certificate by itself.
func RenewsItself(service string) bool { return slices.Contains(SelfRenewing(), service) }

// What the latest inspection says about the certificate of a self-renewing service.
const (
	SelfRenewalRead   = "read"   // it names the one in use
	SelfRenewalUnread = "unread" // the service names one that the agent could not read
	SelfRenewalUnsure = "unsure" // it cannot tell which one is in use
)

// SelfRenewal is what is known about a service that renews its certificate by itself.
type SelfRenewal struct {
	Service string `json:"service"`
	Name    string `json:"name"`
	State   string `json:"state"`
	// Last is the certificate in use, or else the last one that was seen in use.
	Last *LastSeen `json:"last,omitempty"`
}

// LastSeen is a certificate and when an inspection last found it.
type LastSeen struct {
	Fingerprint string    `json:"fingerprint"`
	NotAfter    time.Time `json:"notAfter"`
	// Leftover: no inspection saw it in use. It lies in the store of the computer,
	// where a replaced one stays too.
	Leftover bool `json:"leftover,omitempty"`
	// SeenAt is missing if the time is not known.
	SeenAt *time.Time `json:"seenAt,omitempty"`
}

// LastInUse is the certificate that a service has as far as anybody knows: the
// one that was last seen in use, and only without one the latest that merely lies
// in the store, which is the case if the place is Unsure. Equal expiry dates
// break ties by the smaller fingerprint, matching alert ordering.
func LastInUse(uses []CertificateInUse, service string) (last CertificateInUse, place PlaceInUse, ok bool) {
	unsureRank := func(u bool) int {
		if u {
			return 0
		}
		return 1
	}
	for _, u := range uses {
		for _, p := range u.Places {
			if p.Service != service {
				continue
			}
			if !ok || cmp.Or(
				unsureRank(p.Unsure())-unsureRank(place.Unsure()),
				u.NotAfter.Compare(last.NotAfter),
				strings.Compare(last.Fingerprint, u.Fingerprint),
				strings.Compare(place.Place, p.Place),
			) > 0 {
				last, place, ok = u, p, true
			}
		}
	}
	return last, place, ok
}

// SelfRenewals lists the self-renewing services of a host, from its latest
// inspection and the list of the certificates in use. One that the inspection does
// not mention stays, unknown, as long as the list has a certificate of it.
func SelfRenewals(uses []CertificateInUse, r InventoryResult) []SelfRenewal {
	out := []SelfRenewal{}
	for _, service := range SelfRenewing() {
		v := SelfRenewal{Service: service, Name: ServiceLabel(service), State: SelfRenewalUnsure}
		last, place, found := LastInUse(uses, service)
		if d := r.Discovery; d != nil {
			for _, s := range d.Services {
				if s.Service != service || s.State == "absent" {
					continue
				}
				found = true
				for _, u := range s.Uses {
					if u.Place == connectorInUse && u.Fingerprint != "" {
						v.State = SelfRenewalRead
					} else if u.Place == connectorInUse {
						v.State = SelfRenewalUnread
					}
				}
			}
		}
		if !found {
			continue
		}
		if last.Fingerprint != "" {
			v.Last = &LastSeen{Fingerprint: last.Fingerprint, NotAfter: last.NotAfter, Leftover: place.Unsure()}
			// Another service that uses the same certificate has a time of its own.
			at := last.Named
			if v.Last.Leftover && !slices.ContainsFunc(last.Places, func(p PlaceInUse) bool { return p.Service != service }) {
				at = last.Seen
			}
			if !at.IsZero() {
				v.Last.SeenAt = &at
			}
		}
		out = append(out, v)
	}
	return out
}

// KeepCertificatesInUse takes the last inspection of a host into the list of the
// certificates that its services use. A host without a list, as after an update of
// the server, starts with every inspection that is still kept.
func KeepCertificatesInUse(ctx context.Context, tx *sql.Tx, hostID string) error {
	var raw string
	if err := tx.QueryRowContext(ctx, `SELECT certificates_in_use FROM worker_hosts WHERE id=?`, hostID).Scan(&raw); err != nil {
		return err
	}
	list, err := ParseCertificatesInUse(raw)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT result,observed_ms FROM worker_observations WHERE host_id=?1 AND kind=?2
		AND (?3='' OR rowid=(SELECT MAX(rowid) FROM worker_observations WHERE host_id=?1 AND kind=?2)) ORDER BY rowid`, hostID, Inventory, raw)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var result string
		var at int64
		if err := rows.Scan(&result, &at); err != nil {
			return err
		}
		// An inspection that cannot be read, or that looked at no services,
		// says nothing about them.
		var r InventoryResult
		if json.Unmarshal([]byte(result), &r) == nil && (r.Discovery != nil || r.LinuxServices != nil) {
			list = certificatesInUse(list, r, store.T(at))
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if list == nil {
		list = []CertificateInUse{}
	}
	_, err = tx.ExecContext(ctx, `UPDATE worker_hosts SET certificates_in_use=? WHERE id=?`, store.JSONString(list), hostID)
	return err
}

// ParseCertificatesInUse reads worker_hosts.certificates_in_use.
func ParseCertificatesInUse(raw string) ([]CertificateInUse, error) {
	if raw == "" {
		return nil, nil
	}
	var out []CertificateInUse
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("read the certificates in use: %w", err)
	}
	return out, nil
}

// described is an installed certificate as a person reads it.
func (c Installed) described() CertificateInUse {
	u := CertificateInUse{Fingerprint: c.Fingerprint, NotAfter: c.NotAfter, Installed: true}
	if d := c.Details; d != nil {
		u.Issuer, u.Names, u.More = d.Issuer, d.DNSNames, d.MoreDNSNames
		names := append([]string{d.CommonName}, d.DNSNames...)
		names = append(names, d.Name, d.FriendlyName)
		if i := slices.IndexFunc(names, func(n string) bool { return n != "" }); i >= 0 {
			u.Name = names[i]
		}
	}
	return u
}

// certificatesInUse lists the certificates that the services of a host use and
// whose end is known, each with all its places. A place of the last list stays
// until the host says what is there now.
func certificatesInUse(last []CertificateInUse, r InventoryResult, now time.Time) []CertificateInUse {
	known := map[string]*CertificateInUse{}
	var order []string
	at := func(fp string) *CertificateInUse {
		if known[fp] == nil {
			known[fp] = &CertificateInUse{Fingerprint: fp}
			order = append(order, fp)
		}
		return known[fp]
	}
	for _, c := range r.Certificates {
		*at(c.Fingerprint) = c.described()
	}
	use := func(fp string, end *time.Time, p PlaceInUse) {
		if fp == "" {
			return
		}
		u := at(fp)
		if u.NotAfter.IsZero() && end != nil {
			u.NotAfter = *end
		}
		u.Seen = now
		if RenewsItself(p.Service) && !p.Unsure() {
			u.Named = now
		}
		if !slices.Contains(u.Places, p) {
			u.Places = append(u.Places, p)
		}
	}
	replacedBy := map[string]string{}
	if d := r.Discovery; d != nil {
		for _, u := range d.Uses {
			// AD FS keeps the token certificate it has replaced until it ends. A
			// store of a domain controller can hold others than the one it serves.
			if u.Provider == "adfs" && strings.HasSuffix(u.Place, " secondary") || u.Place == ldapsCandidate && d.servesLDAPS() {
				continue
			}
			p := PlaceInUse{Service: u.Provider, Label: ServiceLabel(u.Provider), Place: u.Place}
			// The mail services of Exchange are in the catalogue. Here is its website.
			if windowsPlace(u.Provider) && u.Provider != ExchangeBinding && !strings.HasPrefix(u.Place, "Token-") {
				p.Kind = u.Provider
			}
			use(u.Fingerprint, nil, p)
		}
		for _, s := range d.Services {
			// A store is where certificates lie, not something that uses them.
			if s.Service == "web_hosting_store" {
				continue
			}
			for _, u := range s.Uses {
				if u.Place == replaced {
					replacedBy[u.Fingerprint] = s.Service
					continue
				}
				p := PlaceInUse{Service: s.Service, Label: ServiceLabel(s.Service), Place: PolicyPlace(u.Place, u.Policy), Connector: u.connectorPort()}
				if windowsPlace(s.Service) && (s.Service != NPSBinding || u.changeable()) && (s.Service != ExchangeBinding || p.exchangeMail()) {
					p.Kind = s.Service
				}
				use(u.Fingerprint, u.NotAfter, p)
			}
		}
	}
	if l := r.LinuxServices; l != nil {
		for _, s := range l.Services {
			if s.State != "running" && s.State != "unknown" {
				continue
			}
			for _, u := range s.Uses {
				use(u.Fingerprint, nil, PlaceInUse{Service: s.ID, Label: s.Label, Place: u.Certificate, Kind: u.Kind})
			}
		}
	}
	named := map[PlaceInUse]bool{}
	for _, u := range known {
		for _, p := range u.Places {
			named[p] = true
		}
	}
	for _, old := range last {
		kept := slices.DeleteFunc(slices.Clone(old.Places), func(p PlaceInUse) bool {
			return replacedBy[old.Fingerprint] == p.Service || r.complete(p, named[p]) || known[old.Fingerprint] != nil && slices.Contains(known[old.Fingerprint].Places, p)
		})
		if len(kept) == 0 && known[old.Fingerprint] == nil {
			continue
		}
		u := at(old.Fingerprint)
		if u.NotAfter.IsZero() {
			u.NotAfter = old.NotAfter
		}
		if u.Name == "" {
			u.Name = old.Name
		}
		if u.Issuer == "" {
			u.Issuer = old.Issuer
		}
		if u.Names == nil {
			u.Names, u.More = old.Names, old.More
		}
		if u.Seen.IsZero() {
			u.Seen = old.Seen
		}
		if u.Named.IsZero() {
			u.Named = old.Named
		}
		u.Places = append(u.Places, kept...)
	}
	out := []CertificateInUse{}
	for _, fp := range order {
		u := known[fp]
		if len(u.Places) == 0 || u.NotAfter.IsZero() {
			continue
		}
		out = append(out, *u)
	}
	return out
}

// complete reports whether the inventory has everything that is at a place. Only
// then does it end the use of what it does not have. A file and a listener have
// one certificate, so naming it is complete. Anything else can be a list, and
// only a service that was read as a whole shows what is missing in a list.
func (r InventoryResult) complete(p PlaceInUse, named bool) bool {
	if named && (strings.HasPrefix(p.Place, "/") || p.listener(nil) != "") {
		return true
	}
	if p.exchangeMail() {
		return r.mailComplete(p)
	}
	state := r.reading(p)
	switch {
	case p.Unsure() && r.namesConnector():
		return true
	case p.Service == connector && p.Place == connectorInUse:
		// An agent before 1.1.44 reads the service without knowing this place.
		return named || state == "absent"
	}
	return state == "read" || state == "absent"
}

// namesConnector reports whether the agent read the certificate that the Entra
// private network connector uses. If the settings name one that it could not read,
// an earlier one can still be it. One that is replaced the agent names itself.
func (r InventoryResult) namesConnector() bool {
	return r.Discovery != nil && slices.ContainsFunc(r.Discovery.Services, func(s ServiceCertificates) bool {
		return s.Service == connector && slices.ContainsFunc(s.Uses, func(u ServiceUseSeen) bool { return u.Place == connectorInUse && u.Fingerprint != "" })
	})
}

// ldapsCandidate is a certificate in the store that LDAPS picks from.
const ldapsCandidate = "NTDS candidate"

// servesLDAPS reports whether the host saw which certificate LDAPS serves.
func (d *Discovery) servesLDAPS() bool {
	return slices.ContainsFunc(d.Uses, func(u CertificateUse) bool {
		return u.Provider == LDAPSBinding && strings.HasPrefix(u.Place, "Local TLS ") && strings.HasSuffix(u.Place, ":636") && u.Fingerprint != ""
	})
}

// reading is how completely the service of a place was read.
func (r InventoryResult) reading(p PlaceInUse) string {
	if strings.HasPrefix(p.Place, "/") {
		l := r.LinuxServices
		if l == nil || l.Status != "read" && l.Status != "partial" && l.Status != "truncated" {
			return ""
		}
		i := slices.IndexFunc(l.Services, func(s LinuxService) bool { return s.ID == p.Service })
		switch {
		case i < 0 && l.Status == "truncated":
			return ""
		case i < 0 || l.Services[i].State == "stopped" || l.Services[i].State == "absent":
			return "absent"
		case l.Status == "truncated" || len(l.Services[i].Reasons) > 0 ||
			slices.ContainsFunc(l.Services[i].Uses, func(u LinuxServiceUse) bool { return u.Fingerprint == "" }):
			return "partial"
		}
		return "read"
	}
	d := r.Discovery
	if d == nil {
		return ""
	}
	if p.Place == ldapsCandidate && d.servesLDAPS() {
		return "read"
	}
	if !KnownService(p.Service) || p.Service == ExchangeBinding {
		return d.Coverage[p.Service]
	}
	if d.Services == nil {
		return ""
	}
	i := slices.IndexFunc(d.Services, func(s ServiceCertificates) bool { return s.Service == p.Service })
	if i < 0 {
		return "absent"
	}
	// The service names a certificate at this place that the host does not have.
	if slices.ContainsFunc(d.Services[i].Uses, func(u ServiceUseSeen) bool {
		return u.Note == "missing" && PolicyPlace(u.Place, u.Policy) == p.Place
	}) {
		return "partial"
	}
	return d.Services[i].State
}

// exchangeMail reports whether the place is a connector, IMAP or POP of Exchange.
// Its website, and what an inspection file names, have other words.
func (p PlaceInUse) exchangeMail() bool {
	return p.Service == ExchangeBinding && (p.Place == "IMAP" || p.Place == "POP" || mailConnector.MatchString(p.Place))
}

// mailComplete reports whether the inventory ends what was known at a mail place
// of Exchange, which is a connector and one of its ports, IMAP or POP: its row has
// a certificate or says that the port has none, or the list is complete and has no
// such row. A report without the entry is from an agent that did not look.
func (r InventoryResult) mailComplete(p PlaceInUse) bool {
	if r.Discovery == nil {
		return false
	}
	for _, s := range r.Discovery.Services {
		if s.Service != ExchangeBinding {
			continue
		}
		i := slices.IndexFunc(s.Uses, func(u ServiceUseSeen) bool {
			return u.connectorPort() == p.Connector && (p.Connector != "" || PolicyPlace(u.Place, u.Policy) == p.Place)
		})
		if i >= 0 {
			return s.Uses[i].Fingerprint != "" || s.Uses[i].Note == "no_tls"
		}
		return s.State == "read" || s.State == "absent"
	}
	return false
}

// UnmanagedPlaces leaves the places that none of the bindings delivers to. What
// the inspection reports a second time in other words is named once: an HTTP.sys
// listener of a listed service, and the IIS site of a product.
func UnmanagedPlaces(places []PlaceInUse, managed []Binding) []PlaceInUse {
	var registered []string
	for _, p := range places {
		if p.Service == "http_sys" {
			registered = append(registered, p.listener(nil))
		}
	}
	return slices.DeleteFunc(slices.Clone(places), func(p PlaceInUse) bool {
		listener := ""
		if p.Service == "http_sys" || ThroughIIS(p.Service) {
			listener = p.listener(registered)
		}
		return slices.ContainsFunc(managed, func(b Binding) bool {
			return b.changes(p) || listener != "" && listener == b.listener()
		}) || listener != "" && slices.ContainsFunc(places, func(q PlaceInUse) bool {
			return (q.Service == "iis" || p.Service == "http_sys" && q.Service != "http_sys") && listener == q.listener(registered)
		})
	})
}

// changes reports whether a delivery to the binding changes this place. A kind
// without a selector has one certificate for the whole service.
func (b Binding) changes(p PlaceInUse) bool {
	if strings.HasPrefix(p.Place, "/") {
		return slices.ContainsFunc([]string{"fullchain_path", "certificate_path", "combined_path", "pkcs12_path"},
			func(role string) bool { return b.Params[role] == p.Place })
	}
	if p.Kind != b.Kind {
		return false
	}
	first, rest, _ := strings.Cut(p.Place, " ")
	switch b.Kind {
	case "iis":
		m := iisPlace.FindStringSubmatch(p.Place)
		return m != nil && strings.EqualFold(m[1], b.Params["site"]) && strings.EqualFold(m[4], b.Params["hostname"]) &&
			listenerOf(m[2], m[3]) == listenerOf(b.Params["ip"], b.Params["port"])
	case HTTPSysAppBinding:
		return p.listener(nil) == b.listener()
	case WinRMHTTPSBinding:
		return strings.HasPrefix(p.Place, b.Params["address"]+":")
	case RDSRoleBinding:
		return strings.HasPrefix(rest, b.Params["role"]+" ")
	case SQLServerBinding:
		return strings.EqualFold(rest, b.Params["instance"])
	case ReportingServicesBinding:
		return strings.EqualFold(first, b.Params["instance"])
	case NPSBinding:
		return p.Place == npsPolicyPlace+b.Params[NPSPolicyParam]
	}
	return true
}

var (
	iisPlace      = regexp.MustCompile(`^(.*) (\[[^\]]+\]|[^ :]+):([0-9]+):([^:]*)$`)
	listenerPlace = regexp.MustCompile(`(?:^| )(?:ip|sni|ccs|TLS) ([^ ]+):([0-9]+)(?: app [^ ]+)?$`)
)

// listenerOf is one address or name and port of HTTP.sys. A wildcard is the
// same listener in IPv4 and IPv6.
func listenerOf(address, port string) string {
	address = strings.ToLower(strings.Trim(address, "[]"))
	if ip, err := netip.ParseAddr(address); err == nil {
		if address = ip.String(); ip.IsUnspecified() {
			address = "*"
		}
	}
	return address + " " + port
}

// listener is what a delivery to the binding changes in HTTP.sys, as far as the
// binding says it.
func (b Binding) listener() string {
	switch b.Kind {
	case "iis":
		if b.Params["hostname"] != "" && b.Params[IISSSLModeOption] != IISSSLModeIP {
			return listenerOf(b.Params["hostname"], b.Params["port"])
		}
		return listenerOf(b.Params["ip"], b.Params["port"])
	case HTTPSysAppBinding:
		return listenerOf(b.Params["address"], b.Params["port"])
	case "rdgw", SSTPBinding:
		return listenerOf("*", "443")
	}
	return ""
}

// listener is what a place has in HTTP.sys, empty if the place does not say.
// registered are the listeners that HTTP.sys reports with this certificate: they
// tell whether an IIS site with a host name has one of its own.
func (p PlaceInUse) listener(registered []string) string {
	switch {
	case p.Service == NPSBinding || p.exchangeMail():
		// The name of a policy or connector is free text and can read like an address.
	case p.Service == "iis" || ThroughIIS(p.Service):
		if m := iisPlace.FindStringSubmatch(p.Place); m != nil {
			if name := listenerOf(m[4], m[3]); slices.Contains(registered, name) {
				return name
			}
			return listenerOf(m[2], m[3])
		}
	case p.Service == "rdgw":
		if _, ports, ok := strings.Cut(p.Place, " HTTPS "); ok {
			port, _, _ := strings.Cut(ports, " ")
			return listenerOf("*", port)
		}
	case p.Service == SSTPBinding:
		return listenerOf("*", "443")
	case p.Service == ManagementServiceBinding:
		return listenerOf("*", strings.TrimPrefix(p.Place, "Port "))
	case p.Service == WinRMHTTPSBinding:
		if i := strings.LastIndex(p.Place, ":"); i > 0 {
			return listenerOf(strings.TrimPrefix(p.Place[:i], "IP:"), p.Place[i+1:])
		}
	default:
		if m := listenerPlace.FindStringSubmatch(p.Place); m != nil {
			return listenerOf(m[1], m[2])
		}
	}
	return ""
}

// ThroughIIS reports whether a service uses the certificate of its IIS site.
func ThroughIIS(service string) bool {
	switch service {
	case "wsus", "mecm", "rd_web", "adcs_web", "storefront", ExchangeBinding:
		return true
	}
	return false
}

func windowsPlace(service string) bool {
	switch service {
	case "iis", "rdgw", "rdp_listener", LDAPSBinding, WinRMHTTPSBinding, SSTPBinding, RDSRoleBinding, HTTPSysAppBinding:
		return true
	}
	return ServiceTarget(service)
}

// ServiceLabel is how a sentence names a service of the Windows inspection.
func ServiceLabel(service string) string {
	switch service {
	case "iis":
		return "IIS"
	case "rdgw":
		return "RD Gateway"
	case "rdp_listener":
		return "Remote Desktop"
	case LDAPSBinding:
		return "Active Directory LDAPS"
	case WinRMHTTPSBinding:
		return "WinRM HTTPS"
	case SSTPBinding:
		return "SSTP VPN"
	case RDSRoleBinding:
		return "Remote Desktop deployment role"
	case "http_sys", HTTPSysAppBinding:
		return "HTTP.sys application"
	case SQLServerBinding:
		return "SQL Server"
	case ReportingServicesBinding:
		return "Report server"
	case ManagementServiceBinding:
		return "IIS Management Service"
	case FederationBinding:
		return "AD FS"
	case FederationProxyBinding:
		return "Web Application Proxy"
	case ExchangeBinding:
		return "Exchange"
	case "tomcat":
		return "Tomcat"
	case "iis_ftp":
		return "IIS FTP"
	case "iis_ccs":
		return "IIS central certificate store"
	case "wsus":
		return "WSUS"
	case "mecm":
		return "Configuration Manager"
	case "rd_web":
		return "RD Web Access"
	case "adcs_web":
		return "AD CS web services"
	case "storefront":
		return "Citrix StoreFront"
	case "direct_access":
		return "DirectAccess"
	case NPSBinding:
		return "Network Policy Server"
	case "hyperv_replica":
		return "Hyper-V Replica"
	case "smb_quic":
		return "SMB over QUIC"
	case "ikev2":
		return "Routing and Remote Access"
	case "admin_center":
		return "Windows Admin Center"
	case "entra_connector":
		return "Microsoft Entra private network connector"
	case "entra_connect":
		return "Microsoft Entra Connect"
	case "prtg":
		return "PRTG"
	case "horizon":
		return "Horizon Connection Server"
	case "veeam":
		return "Veeam Backup & Replication"
	case "citrix_broker":
		return "Citrix Delivery Controller"
	case "service_stores":
		return "Service with its own certificate store"
	}
	return service
}
