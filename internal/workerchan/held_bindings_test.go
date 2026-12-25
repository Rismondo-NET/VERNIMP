package workerchan

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestHeldBindingsReport(t *testing.T) {
	t.Parallel()
	service := Binding{Kind: SQLServerBinding, Params: map[string]string{"instance": "PROD01"}}
	gateway := Binding{Kind: "rdgw"}
	fp := strings.Repeat("a", 64)
	report := func(b Binding, rest string) (string, error) {
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		result := fmt.Sprintf(`{"certificates":[],"bindings":[{"binding":%s%s}]}`, raw, rest)
		return resultFor(Operation{Kind: Inventory, Bindings: []Binding{b}}, Report{Status: "ok", Result: json.RawMessage(result)})
	}
	got, err := report(service, `,"fingerprint":"","held":{"reason":"binding_service_changed","detail":"MSSQL$PROD01"}`)
	var saved InventoryResult
	if err != nil || json.Unmarshal([]byte(got), &saved) != nil || saved.Bindings[0].Held == nil || saved.Bindings[0].Held.Detail != "MSSQL$PROD01" {
		t.Fatalf("held service: %s %v", got, err)
	}
	if err := saved.Bindings[0].HeldError(); err == nil || (Selection{}).HeldError() != nil {
		t.Fatalf("held place reads as %v", err)
	}
	// What the server does not know is not stored as sent.
	if got, err := report(service, `,"fingerprint":"","held":{"reason":"SECRET","detail":"SECRET"}`); err != nil || strings.Contains(got, "SECRET") {
		t.Fatalf("unknown reason: %s %v", got, err)
	}
	for name, refused := range map[string]struct {
		b    Binding
		rest string
	}{
		"another place":     {gateway, `,"fingerprint":"","held":{"reason":"binding_service_changed"}`},
		"with a selection":  {service, `,"fingerprint":"` + fp + `","held":{"reason":"binding_service_changed"}`},
		"without a reason":  {service, `,"fingerprint":"","held":{}`},
		"with other causes": {service, `,"fingerprint":"","held":{"reason":"binding_service_changed","also":["binding_failed"]}`},
		"an IIS write hold": {service, `,"fingerprint":"","held":{"reason":"binding_service_changed","held":true}`},
	} {
		if got, err := report(refused.b, refused.rest); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted %s", name, got)
		}
	}
}

// Only an inventory that names bindings of a Windows host asks for it, so an
// older agent and every other operation see what they saw before.
func TestHeldBindingsFeatureIsOffered(t *testing.T) {
	t.Parallel()
	b := []Binding{{Kind: "rdgw"}}
	linux := identity{Host: Host{Linux: &linuxbinding.HostScope{}}}
	for name, x := range map[string]struct {
		h    identity
		o    Operation
		want bool
	}{
		"inventory of bindings": {identity{}, Operation{Kind: Inventory, Bindings: b}, true},
		"inspection":            {identity{}, Operation{Kind: Inventory}, false},
		"single read":           {identity{}, Operation{Kind: ReadBinding, Binding: &b[0]}, false},
		"Linux host":            {linux, Operation{Kind: Inventory, Bindings: b}, false},
	} {
		got := heldBindings(x.h, x.o)
		if got != x.want || strings.Contains((Lease{HeldBindings: got}).Features(), HeldBindingsFeature) != x.want {
			t.Errorf("%s: offered %t", name, got)
		}
	}
}

func TestCertificatesInUse(t *testing.T) {
	t.Parallel()
	end := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	fp := func(c string) string { return strings.Repeat(c, 64) }
	got := certificatesInUse(nil, InventoryResult{
		Certificates: []Installed{
			{Fingerprint: fp("a"), NotAfter: end, Details: &CertificateDetails{CommonName: "radius.example.test"}},
			{Fingerprint: fp("b"), NotAfter: end}, {Fingerprint: fp("c"), NotAfter: end}, {Fingerprint: fp("d"), NotAfter: end}},
		Discovery: &Discovery{
			Uses: []CertificateUse{
				{Provider: "iis", Place: "Default Web Site *:443:", Fingerprint: fp("b")}, {Provider: "http_sys", Place: "ip 0.0.0.0:443", Fingerprint: fp("b")},
				{Provider: "adfs", Place: "Token-Signing primary", Fingerprint: fp("c")}, {Provider: "adfs", Place: "Token-Signing secondary", Fingerprint: fp("d")}, {Provider: "exchange", Place: "Exchange SMTP assigned", Fingerprint: fp("c")}},
			Services: []ServiceCertificates{
				{Service: "nps", Uses: []ServiceUseSeen{{Place: "Policy 1", Policy: "1", Manual: "form", Fingerprint: fp("a"), NotAfter: &end}, {Place: "Network policy 2", Fingerprint: fp("a"), NotAfter: &end},
					{Place: "Network policy B_ro _ TLS a:443", Policy: "Büro & TLS a:443", Fingerprint: fp("a"), NotAfter: &end}, {Place: "Network policy 4", Policy: "4", Manual: "form", Fingerprint: fp("a"), NotAfter: &end},
					{Place: "Network policy 5", Manual: "name", Fingerprint: fp("a"), NotAfter: &end}, {Place: "Policy 3", Note: "missing"}}},
				{Service: "wsus", Uses: []ServiceUseSeen{{Place: "WSUS Administration *:8531:", Fingerprint: fp("b"), NotAfter: &end}}},
				{Service: "sql_server", Uses: []ServiceUseSeen{{Place: "Instance PROD01", Fingerprint: fp("e"), NotAfter: &end}, {Place: "Instance OLD", Fingerprint: fp("f")}}},
				{Service: "exchange", Uses: []ServiceUseSeen{{Place: frontend, Fingerprint: fp("8"), NotAfter: &end}, {Place: "IMAP", Fingerprint: fp("8"), NotAfter: &end}, {Place: "Send connector: Outbound", Fingerprint: fp("8"), NotAfter: &end}}},
				{Service: "web_hosting_store", Uses: []ServiceUseSeen{{Place: "Web Hosting", Fingerprint: fp("d"), NotAfter: &end}}}},
		},
	}, end)
	var seen []string
	for _, c := range got {
		var places []string
		for _, p := range c.Places {
			places = append(places, p.Service+"/"+p.Kind)
		}
		seen = append(seen, fmt.Sprintf("%s %t %q %s", c.Fingerprint[:1], c.Installed, c.Name, strings.Join(places, ",")))
	}
	// A replaced token certificate, a certificate that only lies in a store and
	// one whose end nobody reported are not in the list. A delivery changes the mail
	// services of Exchange, not what its snapshot names. A network policy can be
	// changed only if the agent gave its exact name and no reason against it.
	want := []string{`a true "radius.example.test" nps/,nps/,nps/nps,nps/,nps/`, `b true "" iis/iis,http_sys/,wsus/`, `c true "" adfs/,exchange/`, `e false "" sql_server/sql_server`,
		`8 false "" exchange/exchange,exchange/exchange,exchange/exchange`}
	if !slices.Equal(seen, want) {
		t.Fatalf("got  %q\nwant %q", seen, want)
	}
	if at := got[0].Places[2]; at.Place != "Network policy Büro & TLS a:443" || at.listener(nil) != "" {
		t.Fatalf("the place of a policy: %+v", at)
	}
}

const frontend = "Receive connector on port 25: Default Frontend EX1"

// Only a positive reading of a place replaces what is known about it.
func TestUnreadPlacesStayInUse(t *testing.T) {
	t.Parallel()
	end := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	old, fresh := strings.Repeat("a", 64), strings.Repeat("b", 64)
	windows := func(state string, uses ...CertificateUse) InventoryResult {
		return InventoryResult{Certificates: []Installed{{Fingerprint: old, NotAfter: end}, {Fingerprint: fresh, NotAfter: end}},
			Discovery: &Discovery{Coverage: map[string]string{uses[0].Provider: state}, Uses: uses}}
	}
	catalogue := func(service, state string, uses ...ServiceUseSeen) InventoryResult {
		r := windows("read", CertificateUse{Provider: "rdgw", Place: "RD Gateway HTTPS 443 RPC 3388"})
		r.Discovery.Services = []ServiceCertificates{{Service: service, State: state, Uses: uses}}
		return r
	}
	linux := func(status string, services ...LinuxService) InventoryResult {
		return InventoryResult{Certificates: []Installed{{Fingerprint: old, NotAfter: end}, {Fingerprint: fresh, NotAfter: end}},
			LinuxServices: &LinuxServices{Status: status, Services: services}}
	}
	nginx := func(state, fp string, reasons ...string) LinuxService {
		return LinuxService{ID: "nginx", Label: "nginx", State: state, Reasons: reasons, Uses: []LinuxServiceUse{{Certificate: "/etc/tls/site.pem", Fingerprint: fp}}}
	}
	use := func(provider, place, fp string) CertificateUse {
		return CertificateUse{Provider: provider, Place: place, Fingerprint: fp}
	}
	seen := func(place, fp, note string) ServiceUseSeen {
		return ServiceUseSeen{Place: place, Fingerprint: fp, Note: note}
	}
	iis, site := use("iis", "Site *:443:", old), "Site *:443:"
	nps, eap := catalogue("nps", "partial", seen("Network policy EAP", old, "")), "Network policy EAP"
	dc := func(uses ...CertificateUse) InventoryResult {
		return windows("partial", append(uses, use("ldaps", "NTDS candidate", old), use("ldaps", "NTDS candidate", fresh))...)
	}
	named := func(place, name, fp, note string) ServiceUseSeen {
		return ServiceUseSeen{Place: place, Policy: name, Fingerprint: fp, Note: note}
	}
	mail := func(state string, uses ...ServiceUseSeen) InventoryResult {
		return catalogue("exchange", state, uses...)
	}
	relay := func(name, fp, note string) ServiceUseSeen { return named("Send connector: B_ro", name, fp, note) }
	policies := func(a, b ServiceUseSeen) InventoryResult { return catalogue("nps", "read", a, b) }
	for name, c := range map[string]struct {
		last, now InventoryResult
		kept      bool
	}{
		"IIS read":                       {windows("read", iis), windows("read", use("iis", "Other *:443:", fresh)), false},
		"IIS absent":                     {windows("read", iis), windows("absent", use("iis", "x", "")), false},
		"IIS unavailable":                {windows("read", iis), windows("unavailable", use("iis", "x", "")), true},
		"IIS not mentioned":              {windows("read", iis), windows("read", use("rdgw", "RD Gateway", fresh)), true},
		"IIS partial, another site":      {windows("read", iis), windows("partial", use("iis", "Other *:443:", fresh)), true},
		"IIS partial, replaced":          {windows("read", iis), windows("partial", use("iis", site, fresh)), false},
		"IIS partial, site unread":       {windows("read", iis), windows("partial", use("iis", site, "")), true},
		"LDAPS replaced":                 {windows("partial", use("ldaps", "NTDS candidate", old), use("ldaps", "NTDS candidate", fresh)), windows("partial", use("ldaps", "NTDS candidate", fresh)), true},
		"LDAPS cut short":                {windows("partial", use("ldaps", "NTDS candidate", old), use("ldaps", "NTDS candidate", fresh)), windows("truncated", use("ldaps", "NTDS candidate", fresh)), true},
		"DC serves the new one":          {dc(use("ldaps", "Local TLS dc01.example.test:636", old)), dc(use("ldaps", "Local TLS dc01.example.test:636", fresh)), false},
		"DC was never seen serving":      {windows("partial", use("ldaps", "NTDS candidate", old)), dc(use("ldaps", "Local TLS dc01.example.test:636", fresh)), false},
		"DC does not answer":             {windows("partial", use("ldaps", "Local TLS dc01.example.test:636", old)), windows("partial", use("ldaps", "NTDS candidate", fresh)), true},
		"NPS policy A replaced":          {policies(seen("Network policy A", old, ""), seen("Network policy B", fresh, "")), policies(seen("Network policy A", fresh, ""), seen("Network policy B", "", "missing")), false},
		"NPS policy B without a key":     {policies(seen("Network policy A", fresh, ""), seen("Network policy B", old, "")), policies(seen("Network policy A", fresh, ""), seen("Network policy B", "", "missing")), true},
		"NPS policy removed":             {policies(seen("Network policy A", old, ""), seen("Network policy B", fresh, "")), policies(seen("Network policy B", "", "missing"), seen("Network policy C", fresh, "")), false},
		"NPS policy with this name kept": {policies(named("Network policy B_ro", "Büro", old, ""), seen("Network policy C", fresh, "")), policies(named("Network policy B_ro", "Büro", "", "missing"), named("Network policy B_ro (2)", "Bäro", fresh, "")), true},
		"NPS policy with a similar name": {policies(named("Network policy B_ro", "Büro", old, ""), seen("Network policy C", fresh, "")), policies(named("Network policy B_ro", "Bäro", "", "missing"), seen("Network policy C", fresh, "")), false},
		"NPS replaced":                   {nps, catalogue("nps", "partial", seen(eap, fresh, "")), true},
		"NPS partial, nothing found":     {nps, catalogue("nps", "partial"), true},
		"NPS unavailable":                {nps, catalogue("nps", "unavailable"), true},
		"NPS removed":                    {nps, catalogue("sql_server", "read"), false},
		"Exchange connector replaced":    {catalogue("exchange", "read", seen(frontend, old, "")), catalogue("exchange", "read", seen(frontend, fresh, "")), false},
		"Exchange port does not answer":  {catalogue("exchange", "read", seen(frontend, old, "")), catalogue("exchange", "partial", seen(frontend, "", ""), seen("IMAP", fresh, "")), true},
		"Exchange connector without TLS": {catalogue("exchange", "read", seen(frontend, old, "")), catalogue("exchange", "read", seen(frontend, "", "no_tls")), false},
		"Exchange port with a guess":     {mail("read", seen(frontend, old, "")), mail("read", ServiceUseSeen{Place: frontend, Names: "<I>CN=Example CA<S>CN=mail.example.test"}), true},
		"Exchange connector not asked":   {mail("read", seen(frontend, old, "")), mail("read", seen(frontend, "", "automatic")), true},
		"Exchange connector asked":       {mail("read", seen(frontend, old, "")), mail("truncated", seen(frontend, fresh, "")), false},
		"Exchange connector removed":     {mail("read", seen(frontend, old, "")), mail("read", seen("IMAP", fresh, "")), false},
		"Exchange list cut short":        {mail("read", seen(frontend, old, "")), mail("truncated", seen("IMAP", fresh, "")), true},
		"Exchange unavailable":           {mail("read", seen("IMAP", old, "")), mail("unavailable"), true},
		"Exchange removed":               {mail("read", seen("IMAP", old, "")), mail("absent"), false},
		"IMAP, agent does not look":      {mail("read", seen("IMAP", old, "")), catalogue("sql_server", "read"), true},
		"IMAP, agent finds no service":   {mail("read", seen("IMAP", old, "")), InventoryResult{Discovery: &Discovery{Services: []ServiceCertificates{}}}, true},
		"connector with a similar name":  {mail("read", relay("Büro", old, "")), mail("partial", relay("Bäro", fresh, "")), true},
		"connector with this name":       {mail("read", relay("Büro", old, "")), mail("partial", relay("Büro", fresh, "")), false},
		"Exchange of an older agent":     {windows("read", use("exchange", "IIS Exchange Back End *:444:", old)), windows("read", use("rdgw", "RD Gateway", fresh)), true},
		"no catalogue":                   {nps, windows("read", use("iis", site, fresh)), true},
		"SQL picks its own certificate":  {catalogue("sql_server", "read", seen("Instance A", old, "")), catalogue("sql_server", "read", seen("Instance A", "", "automatic")), false},
		"SQL certificate not found":      {catalogue("sql_server", "read", seen("Instance A", old, "")), catalogue("sql_server", "partial", seen("Instance A", "", "missing")), true},
		"service store with a bad entry": {catalogue("service_stores", "read", seen("Service store X", old, ""), seen("Service store X", fresh, "")), catalogue("service_stores", "partial", seen("Service store X", fresh, "")), true},
		"service store, another entry":   {catalogue("service_stores", "read", seen("Service store X", old, "")), catalogue("service_stores", "partial", seen("Service store X", fresh, "")), true},
		"service store, another store":   {catalogue("service_stores", "read", seen("Service store X", old, "")), catalogue("service_stores", "truncated", seen("Service store Y", fresh, "")), true},
		"service store read":             {catalogue("service_stores", "read", seen("Service store X", old, "")), catalogue("service_stores", "read", seen("Service store X", fresh, ""), seen("Service store Y", fresh, "")), false},
		"connector, one of several":      {catalogue("entra_connector", "read", seen("Connector identity", old, "")), catalogue("entra_connector", "partial", seen("Connector identity", fresh, "")), true},
		"NPS cut short":                  {nps, catalogue("nps", "truncated", seen(eap, fresh, "")), true},
		"nginx replaced beside a gap":    {linux("read", nginx("running", old)), linux("partial", nginx("running", fresh, "include_missing")), false},
		"nginx replaced":                 {linux("read", nginx("running", old)), linux("read", nginx("running", fresh)), false},
		"nginx stopped":                  {linux("read", nginx("running", old)), linux("read", nginx("stopped", old)), false},
		"nginx removed":                  {linux("read", nginx("running", old)), linux("read"), false},
		"nginx file unreadable":          {linux("read", nginx("running", old)), linux("read", nginx("running", "")), true},
		"nginx partly read":              {linux("read", nginx("running", old)), linux("partial", LinuxService{ID: "nginx", State: "running", Reasons: []string{"syntax"}}), true},
		"nginx cut off":                  {linux("read", nginx("running", old)), linux("truncated"), true},
		"Linux inspection off":           {linux("read", nginx("running", old)), linux("off"), true},
		"inventory of bindings":          {linux("read", nginx("running", old)), InventoryResult{}, true},
	} {
		first := certificatesInUse(nil, c.last, end)
		// Twice: what is kept must not grow either.
		got := certificatesInUse(certificatesInUse(first, c.now, end.Add(time.Hour)), c.now, end.Add(2*time.Hour))
		i := slices.IndexFunc(got, func(u CertificateInUse) bool { return u.Fingerprint == old })
		if (i >= 0) != c.kept {
			t.Errorf("%s: kept %t, want %t", name, i >= 0, c.kept)
		} else if c.kept && (len(got[i].Places) != 1 || !got[i].NotAfter.Equal(end) || !got[i].Seen.Equal(end)) {
			t.Errorf("%s: %+v", name, got[i])
		}
	}
}

func TestUnmanagedPlaces(t *testing.T) {
	t.Parallel()
	place := func(service, at string) PlaceInUse {
		p := PlaceInUse{Service: service, Place: at}
		if windowsPlace(service) {
			p.Kind = service
		}
		return p
	}
	iis := func(site, port, host string) Binding {
		return Binding{Kind: "iis", Params: map[string]string{"site": site, "ip": "*", "port": port, "hostname": host}}
	}
	for name, c := range map[string]struct {
		places  []PlaceInUse
		managed []Binding
		want    string
	}{
		"IIS and its listeners":          {[]PlaceInUse{place("iis", "Site *:443:"), place("http_sys", "ip 0.0.0.0:443"), place("http_sys", "ip [::]:443")}, nil, "iis"},
		"IIS with SNI":                   {[]PlaceInUse{place("iis", "Site *:443:a.example.test"), place("http_sys", "sni A.example.test:443")}, nil, "iis"},
		"another port":                   {[]PlaceInUse{place("iis", "Site *:443:"), place("http_sys", "ip 0.0.0.0:8443")}, nil, "iis,http_sys"},
		"another address":                {[]PlaceInUse{place("iis", "Site 192.0.2.1:443:"), place("http_sys", "ip 192.0.2.2:443")}, nil, "iis,http_sys"},
		"another name":                   {[]PlaceInUse{place("iis", "Site *:443:a.example.test"), place("http_sys", "sni a.example.test:443"), place("http_sys", "sni b.example.test:443")}, nil, "iis,http_sys"},
		"product on IIS":                 {[]PlaceInUse{place("iis", "WSUS Administration *:8531:"), place("wsus", "WSUS Administration *:8531:")}, nil, "iis"},
		"product on another site":        {[]PlaceInUse{place("iis", "Site *:443:"), place("wsus", "WSUS Administration *:8531:")}, nil, "iis,wsus"},
		"mail beside IIS":                {[]PlaceInUse{place("iis", "Site *:443:"), place("exchange", "Exchange SMTP assigned")}, nil, "iis,exchange"},
		"gateway":                        {[]PlaceInUse{place("rdgw", "RD Gateway HTTPS 8443 RPC 3388"), place("http_sys", "ip 0.0.0.0:8443")}, nil, "rdgw"},
		"WinRM":                          {[]PlaceInUse{place("winrm_https", "IP:192.0.2.1:5986"), place("http_sys", "ip 192.0.2.1:5986")}, nil, "winrm_https"},
		"application":                    {[]PlaceInUse{place("http_sys_app", "ip 0.0.0.0:8443 app 00000000-0000-0000-0000-000000000001"), place("http_sys", "ip 0.0.0.0:8443")}, nil, "http_sys_app"},
		"LDAPS and a listener":           {[]PlaceInUse{place("ldaps", "Local TLS dc01.example.test:636"), place("ldaps", "NTDS candidate"), place("http_sys", "ip 0.0.0.0:8443")}, []Binding{{Kind: "ldaps"}}, "http_sys"},
		"managed site":                   {[]PlaceInUse{place("iis", "Site *:443:"), place("http_sys", "ip 0.0.0.0:443")}, []Binding{iis("Site", "443", "")}, ""},
		"managed site that was not read": {[]PlaceInUse{place("http_sys", "sni a.example.test:443")}, []Binding{iis("Site", "443", "a.example.test")}, ""},
		"SNI site beside an address":     {[]PlaceInUse{place("http_sys", "ip 0.0.0.0:443")}, []Binding{iis("Site", "443", "a.example.test")}, "http_sys"},
		"one of two sites":               {[]PlaceInUse{place("iis", "Site *:443:"), place("iis", "Other *:8443:"), place("http_sys", "ip 0.0.0.0:443"), place("http_sys", "ip 0.0.0.0:8443")}, []Binding{iis("Site", "443", "")}, "iis"},
		"the other site only":            {[]PlaceInUse{place("iis", "Other *:8443:")}, []Binding{iis("Site", "443", "")}, "iis"},
		"another SQL instance":           {[]PlaceInUse{place("sql_server", "Instance A")}, []Binding{{Kind: SQLServerBinding, Params: map[string]string{"instance": "B"}}}, "sql_server"},
		"this SQL instance":              {[]PlaceInUse{place("sql_server", "Instance A")}, []Binding{{Kind: SQLServerBinding, Params: map[string]string{"instance": "a"}}}, ""},
		"report server":                  {[]PlaceInUse{place("reporting_services", "SSRS ReportServerWebApp ip 0.0.0.0:443")}, []Binding{{Kind: ReportingServicesBinding, Params: map[string]string{"instance": "SSRS"}}}, ""},
		"WinRM address":                  {[]PlaceInUse{place("winrm_https", "*:5986"), place("winrm_https", "IP:192.0.2.1:5986")}, []Binding{{Kind: "winrm_https", Params: map[string]string{"address": "*"}}}, "winrm_https"},
		"deployment role":                {[]PlaceInUse{place("rds_role", "RDS RDWebAccess deployment"), place("rds_role", "RDS RDPublishing deployment")}, []Binding{{Kind: RDSRoleBinding, Params: map[string]string{"role": "RDWebAccess"}}}, "rds_role"},
		"AD FS tokens":                   {[]PlaceInUse{place(FederationBinding, "TLS sts.example.test:443"), {Service: FederationBinding, Place: "Token-Signing primary"}}, []Binding{{Kind: FederationBinding}}, FederationBinding},
		"Linux file":                     {[]PlaceInUse{{Service: "nginx", Place: "/etc/tls/a.pem", Kind: "nginx"}, {Service: "nginx", Place: "/etc/tls/b.pem", Kind: "nginx"}}, []Binding{{Kind: "nginx", Params: map[string]string{"fullchain_path": "/etc/tls/a.pem"}}}, "nginx"},
		"Exchange and its website":       {[]PlaceInUse{place("iis", "Default Web Site *:443:"), place("exchange", "IIS Default Web Site *:443:"), place("http_sys", "ip 0.0.0.0:443"), place("exchange", "IMAP")}, nil, "iis,exchange"},
		"named like an address":          {[]PlaceInUse{place("exchange", frontend+" 0.0.0.0:443:"), place("iis", "Default Web Site *:443:")}, nil, "exchange,iis"},
		"managed mail services":          {[]PlaceInUse{place("exchange", frontend), place("exchange", "IMAP"), {Service: "exchange", Place: "IIS Default Web Site *:443:"}}, []Binding{{Kind: ExchangeBinding}}, "exchange"},
		"managed network policy":         {[]PlaceInUse{place("nps", "Network policy Büro & Gast"), place("nps", "Network policy büro & gast"), place("nps", "Network policy Bäro & Gast")}, []Binding{{Kind: NPSBinding, Params: map[string]string{"policy": "Büro & Gast"}}}, "nps,nps"},
	} {
		var got []string
		for _, p := range UnmanagedPlaces(c.places, c.managed) {
			got = append(got, p.Service)
		}
		if strings.Join(got, ",") != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
