package hostagent

import (
	"net"
	"net/netip"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func httpSysIP(ip, port string) string { return "HTTP.sys " + net.JoinHostPort(ip, port) }

func httpSysName(name, port string) string { return "HTTP.sys SNI " + net.JoinHostPort(name, port) }

func httpSysWildcard(port string) []string {
	return []string{httpSysIP("0.0.0.0", port), httpSysIP("::", port)}
}

func iisPlace(site, ip, port, hostname string) string {
	return "IIS " + site + " " + net.JoinHostPort(ip, port) + ":" + hostname
}

func iisWildcardPlace(port string) string { return "IIS HTTPS wildcard on TCP " + port }

// Each kind declares the Windows configuration it may change. The worker
// still checks the registrations and owners actually present before writing.
var windowsPlaces = map[string]func(map[string]string) []string{
	"iis": func(p map[string]string) []string {
		ip, port, hostname := p["ip"], p["port"], p["hostname"]
		places := []string{iisPlace(p["site"], ip, port, hostname)}
		mode := p[workerchan.IISSSLModeOption]
		if hostname != "" && mode != workerchan.IISSSLModeIP {
			places = append(places, httpSysName(hostname, port))
		}
		if mode == workerchan.IISSSLModeSNI {
			return places
		}
		if ip == "*" {
			places = append(places, iisWildcardPlace(port))
			return append(places, httpSysWildcard(port)...)
		}
		return append(places, httpSysIP(ip, port))
	},
	"rdgw": func(map[string]string) []string {
		// 443 is the standard gateway port. A gateway's customized ports
		// are available only to the worker at delivery time.
		return append(httpSysWildcard("443"), "RD Gateway listener")
	},
	"rdp_listener": func(map[string]string) []string { return []string{"RDP-Tcp listener"} },
	workerchan.LDAPSBinding: func(map[string]string) []string {
		return []string{"NTDS Personal and LDAPS on TCP 636"}
	},
	workerchan.WinRMHTTPSBinding: func(p map[string]string) []string {
		// WSMan exposes the actual listener port only on the host. The
		// worker checks that port against HTTP.sys and the other roles.
		return []string{"WinRM HTTPS listener " + p["address"]}
	},
	workerchan.SSTPBinding: func(p map[string]string) []string {
		places := []string{"RRAS SSTP"}
		if p[workerchan.SSTPOwnerOption] == workerchan.SSTPOwnerShared {
			// The selected IIS site's name is discovered by the worker.
			places = append(places, iisWildcardPlace("443"))
		}
		return append(places, httpSysWildcard("443")...)
	},
	workerchan.RDSRoleBinding: func(p map[string]string) []string {
		places := []string{"RDS " + p["role"]}
		switch p["role"] {
		case "RDWebAccess":
			places = append(places, iisWildcardPlace("443"))
			places = append(places, httpSysWildcard("443")...)
		case "RDRedirector":
			places = append(places, "RDP-Tcp listener")
		}
		return places
	},
	workerchan.SQLServerBinding:         func(p map[string]string) []string { return []string{"SQL Server instance " + p["instance"]} },
	workerchan.ReportingServicesBinding: func(p map[string]string) []string { return []string{"Report server " + p["instance"]} },
	workerchan.ManagementServiceBinding: func(map[string]string) []string { return []string{"IIS Management Service"} },
	workerchan.FederationBinding:        func(map[string]string) []string { return []string{"AD FS TLS certificate"} },
	workerchan.FederationProxyBinding:   func(map[string]string) []string { return []string{"Web Application Proxy TLS certificate"} },
	workerchan.NPSBinding: func(p map[string]string) []string {
		return []string{"Network Policy Server policy " + p[workerchan.NPSPolicyParam]}
	},
	workerchan.ExchangeBinding: func(map[string]string) []string { return []string{"Mail services of Exchange"} },
	workerchan.HTTPSysAppBinding: func(p map[string]string) []string {
		if _, err := netip.ParseAddr(p["address"]); err != nil {
			return []string{httpSysName(p["address"], p["port"])}
		}
		return []string{httpSysIP(p["address"], p["port"])}
	},
}

func windowsBindingOverlap(first, second adapters.Binding) string {
	a, b := windowsPlaces[first.Kind], windowsPlaces[second.Kind]
	if a == nil || b == nil {
		return ""
	}
	other := b(second.Params)
	for _, place := range a(first.Params) {
		if slices.Contains(other, place) {
			return place
		}
	}
	return ""
}
