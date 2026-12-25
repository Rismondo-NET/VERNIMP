// Package serversettings holds the settings of the server that a platform
// administrator changes in the console. The configuration file keeps the start
// values. The database keeps what the console changed, and the running server
// says for every setting which of the two applies.
package serversettings

import "encoding/json"

// The groups of the console page.
const (
	GroupConsole    = "console"
	GroupListeners  = "listeners"
	GroupAgents     = "agents"
	GroupDevices    = "devices"
	GroupDiscovery  = "discovery"
	GroupCAs        = "cas"
	GroupDNS        = "dns"
	GroupRequests   = "requests"
	GroupUpdates    = "updates"
	GroupBackground = "background"
	GroupFixed      = "fixed"
)

// Definition says how one key of the configuration file is changed.
type Definition struct {
	Key, Group string
	// Name is what the console calls the setting.
	Name string
	// Trial: a wrong value can lock everyone out, so a change is tried first
	// and goes back by itself unless it is confirmed at the new address.
	Trial bool
	// Confirm: a person confirms every change. A change that allows more is
	// confirmed for every setting. The sign-in counts as in approval.
	Confirm bool
	// Asks is why a change that allows more asks the person again, however
	// recently they confirmed something: it lets somebody in for good, or takes
	// a person out of a decision. It is empty for settings that do neither.
	Asks string
	// grants reports whether the second value allows more than the first. A
	// setting without it allows nothing.
	grants func(from, to json.RawMessage) bool
	// Reviewed: the next start compares the change with the value before it,
	// because addresses added in the console depend on it.
	Reviewed bool
	// Fixed is why the console cannot change it. Page is where it can.
	Fixed, Page string
}

// Reasons that several settings share.
const (
	hostsJoin  = "hosts can then ask to join without a code"
	noApproval = "what is listed needs no approval any more"
)

// Definitions names every key of the configuration file once. A test compares
// it with the configuration itself, so no key can be left out.
var Definitions = []Definition{
	{Key: "listen", Name: "Listen address", Group: GroupConsole, Trial: true, Confirm: true, grants: moreReach},
	{Key: "allow_public_listen", Name: "Public addresses", Group: GroupConsole, Trial: true, Confirm: true, grants: turnedOn,
		Asks: "the sign-in and EST can then be reached from public networks"},
	{Key: "allowed_hosts", Name: "Allowed names", Group: GroupConsole, Trial: true, Confirm: true},
	{Key: "public_url", Name: "Server address", Group: GroupConsole, Trial: true, Confirm: true},

	{Key: "worker_listen", Name: "Agents", Group: GroupListeners, grants: moreReach},
	{Key: "http_validation_listen", Name: "HTTP-01 checks", Group: GroupListeners, Confirm: true, grants: moreReach},
	{Key: "tls_validation_listen", Name: "TLS-ALPN-01 checks", Group: GroupListeners, Confirm: true, grants: moreReach},
	{Key: "est_listen", Name: "EST", Group: GroupListeners, grants: moreReach},

	{Key: "disable_worker_adoption", Name: "Enrollment without a code", Group: GroupAgents, grants: turnedOff, Asks: hostsJoin},
	{Key: "disable_unassigned_worker_adoption", Name: "Computers outside known networks", Group: GroupAgents, grants: turnedOff, Asks: hostsJoin},

	{Key: "device_allow_cidrs", Name: "Production", Group: GroupDevices, Confirm: true, Reviewed: true, grants: moreNetworks},
	{Key: "staging_device_networks", Name: "Staging", Group: GroupDevices, Confirm: true, Reviewed: true, grants: moreNetworks, Asks: noApproval},
	{Key: "lab_networks", Name: "Lab", Group: GroupDevices, Confirm: true, Reviewed: true, grants: moreNetworks, Asks: noApproval},

	{Key: "scan_allow_cidrs", Name: "Allowed scan networks", Group: GroupDiscovery, Confirm: true, grants: moreNetworks},

	{Key: "staging_directories", Name: "Test directories", Group: GroupCAs, Confirm: true, grants: moreDirectories, Asks: noApproval},
	{Key: "private_acme_directories", Name: "Private ACME directories", Group: GroupCAs, Confirm: true, Reviewed: true, grants: morePairs},
	{Key: "issuing_ca_trust_anchors", Name: "Roots of internal CAs", Group: GroupCAs, Confirm: true, grants: moreListed,
		Asks: "a CA below a staging or lab root needs no approval any more"},

	{Key: "dns_resolvers", Name: "DNS servers", Group: GroupDNS, Confirm: true, grants: moreServers},
	{Key: "acme_validation_resolvers", Name: "DNS servers for enrollment", Group: GroupDNS, Confirm: true, grants: moreServers},
	{Key: "dns_zone_servers", Name: "Name servers of a zone", Group: GroupDNS, Confirm: true, grants: moreListed},
	{Key: "staging_zones", Name: "Staging zones", Group: GroupDNS, Confirm: true, grants: moreZones, Asks: noApproval},

	{Key: "request_policy", Name: "Accept requests", Group: GroupRequests, Confirm: true, grants: moreRequests,
		Asks: "its rules approve certificate requests without a person"},
	{Key: "update_repository", Name: "Source of updates", Group: GroupUpdates, Confirm: true, grants: otherSource,
		Asks: "the programs of this server then come from somebody else"},
	{Key: "tick_seconds", Name: "Check interval", Group: GroupBackground},

	{Key: "acme_grant_warning_days", Group: GroupDNS, Page: "settings/acme",
		Fixed: "Changed together with the DNS servers in use, under DNS and issuance settings."},
	{Key: "tls_cert", Group: GroupFixed, Page: "settings/address",
		Fixed: "A file on the server that only the server administrator can replace. To use another certificate, select one that VERNIMP manages under Console address."},
	{Key: "tls_key", Group: GroupFixed, Page: "settings/address",
		Fixed: "The private key of that certificate. It never passes through the console."},
	{Key: "database", Group: GroupFixed,
		Fixed: "The settings themselves are stored in this file, so it has to be known before they can be read. To move it, restore a backup on the new location."},
	{Key: "kek_file", Group: GroupFixed,
		Fixed: "The key that opens the database. The service receives it from the operating system at the start."},
	{Key: "kek_source_file", Group: GroupFixed,
		Fixed: "The place of that key on the server. Only the server administrator may read it."},
	{Key: "kek_version", Group: GroupFixed,
		Fixed: "Belongs to that key. It changes only together with the key."},
	{Key: "service_user", Group: GroupFixed,
		Fixed: "The operating system account of the service. The installer creates it and gives it its files."},
	{Key: "bootstrap_token_file", Group: GroupFixed,
		Fixed: "Used once, to create the first administrator."},
	{Key: "preparing_tenants", Group: GroupFixed,
		Fixed: "Set by the installer for a server that is prepared for tenants. It has no effect after the first administrator exists."},
	{Key: "static_dir", Group: GroupFixed,
		Fixed: "The files of this console. They belong to the installed version and are replaced by an update."},
	{Key: "brand_dir", Group: GroupFixed,
		Fixed: "The logos of this console. They belong to the installed version and are replaced by an update."},
}

// groupNames are the groups an alert can name, as the console calls them.
var groupNames = map[string]string{
	GroupConsole: "Console access", GroupListeners: "Listeners", GroupAgents: "Computer enrollment", GroupDevices: "Device networks",
	GroupDiscovery: "Discovery", GroupCAs: "Certificate authorities", GroupDNS: "DNS", GroupRequests: "Certificate requests",
	GroupUpdates: "Updates", GroupBackground: "Background work",
}

// Place is where the console shows the setting, below Server settings.
func (d Definition) Place() string { return groupNames[d.Group] + " > " + d.Name }

// Find returns the definition of a key.
func Find(key string) (Definition, bool) {
	for _, d := range Definitions {
		if d.Key == key {
			return d, true
		}
	}
	return Definition{}, false
}

// Editable reports whether the console can change the key.
func (d Definition) Editable() bool { return d.Key != "" && d.Fixed == "" }
