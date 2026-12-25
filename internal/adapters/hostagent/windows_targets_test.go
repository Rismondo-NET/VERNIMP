package hostagent

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestWindowsTargetManifestMatchesWorkerSelectors(t *testing.T) {
	t.Parallel()
	a := New()
	for _, b := range []adapters.Binding{
		{Kind: workerchan.LDAPSBinding, Params: map[string]string{"dc_fqdn": "dc.lab.example"}},
		{Kind: workerchan.WinRMHTTPSBinding, Params: map[string]string{"address": "*"}},
		{Kind: workerchan.SSTPBinding, Params: map[string]string{workerchan.SSTPOwnerOption: workerchan.SSTPOwnerShared}},
		{Kind: workerchan.RDSRoleBinding, Params: map[string]string{"role": "RDPublishing"}},
	} {
		kind, ok := a.Manifest().BindingKind(b.Kind)
		if !ok || a.CheckBinding(b) != nil || len(kind.Params)+len(kind.Options) != len(b.Params) {
			t.Fatalf("binding %v does not match manifest %v", b, kind)
		}
		for _, key := range kind.Params {
			if _, ok := b.Params[key]; !ok {
				t.Fatalf("%s selector missing %s", b.Kind, key)
			}
		}
		for _, opt := range kind.Options {
			if opt.Name != workerchan.SSTPOwnerOption || opt.Default != workerchan.SSTPOwnerOnly {
				t.Fatalf("unexpected %s option: %v", b.Kind, opt)
			}
		}
		plan, err := planSelections(adapters.Request{}, []adapters.Binding{b}, adapters.Inventory{Bindings: map[string][]string{b.Key(): {""}}})
		if err != nil || len(plan.Places) != 1 {
			t.Fatalf("plan: %v, %v", plan, err)
		}
		if b.Kind == workerchan.LDAPSBinding {
			endpoint := adapters.Endpoint{Host: b.Params["dc_fqdn"], SNI: b.Params["dc_fqdn"], Port: 636}
			if !kind.EndpointFromTarget || plan.Places[0].Endpoint == nil || *plan.Places[0].Endpoint != endpoint {
				t.Fatalf("wrong LDAPS endpoint: %v", plan.Places[0].Endpoint)
			}
		}
	}
}

func TestWindowsHTTPWildcardPlaceAliases(t *testing.T) {
	t.Parallel()
	a := New()
	webAccess := adapters.Binding{Kind: workerchan.RDSRoleBinding, Params: map[string]string{"role": "RDWebAccess"}}
	for _, tc := range []struct{ ip, want string }{
		{"0.0.0.0", "HTTP.sys 0.0.0.0:443"},
		{"::", "HTTP.sys [::]:443"},
		{"192.0.2.1", ""},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			iis := adapters.Binding{Kind: "iis", Params: map[string]string{
				"site": "Example Site", "ip": tc.ip, "port": "443", "hostname": "",
			}}
			for _, pair := range [][2]adapters.Binding{{iis, webAccess}, {webAccess, iis}} {
				if got := a.BindingOverlap(pair[0], pair[1]); got != tc.want {
					t.Fatalf("%s then %s overlap = %q, want %q", pair[0].Kind, pair[1].Kind, got, tc.want)
				}
			}
		})
	}
}

func TestWindowsIISModeSelection(t *testing.T) {
	t.Parallel()
	a := New()
	sstp := adapters.Binding{Kind: workerchan.SSTPBinding, Params: map[string]string{workerchan.SSTPOwnerOption: workerchan.SSTPOwnerShared}}
	for _, tc := range []struct {
		name, mode, overlap string
		modeOnWire          bool
	}{
		{name: "legacy", overlap: iisWildcardPlace("443")},
		{name: "auto", mode: workerchan.IISSSLModeAuto, overlap: iisWildcardPlace("443")},
		{name: "IP port", mode: workerchan.IISSSLModeIP, overlap: iisWildcardPlace("443"), modeOnWire: true},
		{name: "SNI", mode: workerchan.IISSSLModeSNI, modeOnWire: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			iis := adapters.Binding{Kind: "iis", Params: map[string]string{
				"site": "Example Site", "ip": "*", "port": "443", "hostname": "web.lab.example",
			}}
			if tc.mode != "" {
				iis.Params[workerchan.IISSSLModeOption] = tc.mode
			}
			if err := a.CheckBinding(iis); err != nil {
				t.Fatal(err)
			}
			wireMode, present := selection(iis).Params[workerchan.IISSSLModeOption]
			if present != tc.modeOnWire || (present && wireMode != tc.mode) {
				t.Fatalf("wire option = %q, present = %v", wireMode, present)
			}
			if got := iis.Params[workerchan.IISSSLModeOption]; got != tc.mode {
				t.Fatalf("wire selection changed the stored option to %q", got)
			}
			if got := a.BindingOverlap(iis, sstp); got != tc.overlap {
				t.Fatalf("overlap = %q, want %q", got, tc.overlap)
			}
			if tc.mode == workerchan.IISSSLModeIP {
				sni := adapters.Binding{Kind: "iis", Params: map[string]string{
					"site": "SNI Site", "ip": "*", "port": "443", "hostname": "web.lab.example", workerchan.IISSSLModeOption: workerchan.IISSSLModeSNI,
				}}
				if got := a.BindingOverlap(iis, sni); got != "" {
					t.Fatalf("IP:port overlaps SNI at %q", got)
				}
			}
		})
	}
}

func TestSQLServerNeedsAnRSAKeyBeforeItSharesACertificate(t *testing.T) {
	t.Parallel()
	a := New()
	sql := adapters.Binding{Kind: workerchan.SQLServerBinding, Params: map[string]string{"instance": "PROD01"}}
	for _, key := range []pki.KeyPolicy{"", pki.RSA3072, pki.RSA4096} {
		if err := a.CheckPlaceKey(sql, key); err != nil {
			t.Errorf("%q: %v", key, err)
		}
	}
	for _, key := range []pki.KeyPolicy{pki.ECDSAP256, pki.ECDSAP384} {
		wantParked(t, a.CheckPlaceKey(sql, key), "binding_service_key_type")
		for _, kind := range []string{"iis", workerchan.ManagementServiceBinding, workerchan.ReportingServicesBinding, workerchan.FederationProxyBinding} {
			if err := a.CheckPlaceKey(adapters.Binding{Kind: kind}, key); err != nil {
				t.Errorf("%s with %s: %v", kind, key, err)
			}
		}
	}
}

func TestServiceTargetsSayWhatADeliveryDoes(t *testing.T) {
	t.Parallel()
	a := New()
	sql := func(instance string) adapters.Binding {
		return adapters.Binding{Kind: workerchan.SQLServerBinding, Params: map[string]string{"instance": instance}}
	}
	if err := a.CheckBinding(sql("PROD01")); err != nil {
		t.Fatal(err)
	}
	if a.BindingOverlap(sql("PROD01"), sql("PROD01")) == "" || a.BindingOverlap(sql("PROD01"), sql("MSSQLSERVER")) != "" {
		t.Error("instances overlap by name only")
	}
	if got := a.PreviousStillServedCause(sql("PROD01")); got != "service_restart_needed" {
		t.Errorf("previous still served: %q", got)
	}
	if got, err := a.ProbeProtocol(sql("PROD01"), 1433); err != nil || got != "tds" {
		t.Errorf("live check %q, %v", got, err)
	}
	host := workerchan.Host{WindowsPayloadVersion: "1.1.41", AgentUpdateSupported: true, WindowsRoles: "sql_server", WindowsRoleReport: "managed:sql_server"}
	note := func(h workerchan.Host, changes ...string) string {
		p := adapters.Plan{Changes: changes}
		if err := nameServiceEffects(t.Context(), nil, &p, h, nil, []adapters.Binding{sql("PROD01")}); err != nil {
			t.Fatal(err)
		}
		return strings.Join(p.Changes[len(changes):], "\n")
	}
	key := sql("PROD01").Key()
	if got := note(host, key); !strings.Contains(got, "PROD01 is not restarted") || !strings.Contains(got, `NT SERVICE\MSSQL$PROD01 read access`) {
		t.Errorf("without the restart grant: %q", got)
	}
	host.WindowsRoles += "+sql_server_restart"
	if got := note(host, key); !strings.Contains(got, "Restart SQL Server instance PROD01") || !strings.Contains(got, "ends every connection") || !strings.Contains(got, "refuses the delivery and changes nothing") {
		t.Errorf("with the restart grant: %q", got)
	}
	if got := note(host); got != "" {
		t.Errorf("no change, but a note: %q", got)
	}
}

type issuers map[string]string

func (i issuers) IssuerInUse(_ context.Context, _ workerchan.Host, fingerprint string) (string, error) {
	return i[fingerprint], nil
}

func TestNetworkPolicies(t *testing.T) {
	t.Parallel()
	a := New()
	policy := func(name string) adapters.Binding {
		return adapters.Binding{Kind: workerchan.NPSBinding, Params: map[string]string{"policy": name}}
	}
	b := policy("Büro & Gast")
	if err := a.CheckBinding(b); err != nil {
		t.Fatal(err)
	}
	if a.BindingOverlap(b, policy("Büro & Gast")) == "" || a.BindingOverlap(b, policy("B_ro _ Gast")) != "" || a.BindingOverlap(b, policy("büro & gast")) != "" {
		t.Error("each policy is a place of its own")
	}
	if a.PreviousStillServedCause(b) != "" || a.CheckPlaceKey(b, pki.ECDSAP256) != nil {
		t.Error("no restart, and no classic key")
	}
	kind, _ := a.Manifest().BindingKind(workerchan.NPSBinding)
	if !kind.ReadBackOnly || !kind.OwnConsumer {
		t.Errorf("a sign-in cannot be checked over the network: %+v", kind)
	}
	leaf := func(issuer string) *x509.Certificate {
		return &x509.Certificate{Issuer: pkix.Name{CommonName: issuer}}
	}
	unnamed := func(unit []string, organization string) *x509.Certificate {
		return &x509.Certificate{Issuer: pkix.Name{OrganizationalUnit: unit, Organization: []string{organization}}}
	}
	for name, c := range map[string]struct {
		leaf    *x509.Certificate
		seen    issuers
		changes bool
		warns   bool
	}{
		"another issuer":              {leaf("Example CA 2"), issuers{"old": "Example CA 1"}, true, true},
		"the same issuer":             {leaf("Example CA 1"), issuers{"old": "Example CA 1"}, true, false},
		"no inspection named it":      {leaf("Example CA 2"), issuers{}, true, false},
		"nothing changes":             {leaf("Example CA 2"), issuers{"old": "Example CA 1"}, false, false},
		"an issuer without a name":    {leaf(""), issuers{"old": "Example CA 1"}, true, false},
		"another, organization only":  {unnamed(nil, "Example CA 2"), issuers{"old": "Example CA 1"}, true, true},
		"the same, organization only": {unnamed(nil, "Example CA 1"), issuers{"old": "Example CA 1"}, true, false},
		"the same, named by its unit": {unnamed([]string{"Example CA 1"}, "Example Ltd"), issuers{"old": "Example CA 1"}, true, false},
		"no certificate to compare":   {nil, issuers{"old": "Example CA 1"}, true, false},
	} {
		p := adapters.Plan{Places: []adapters.Place{{Key: b.Key(), ReplacesFingerprint: "old"}}}
		if c.changes {
			p.Changes = []string{b.Key()}
		}
		if err := nameServiceEffects(t.Context(), c.seen, &p, workerchan.Host{}, c.leaf, []adapters.Binding{b}); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(p.Changes, "\n")
		if strings.Contains(got, "The issuer changes from Example CA 1 to Example CA 2") != c.warns {
			t.Errorf("%s: %q", name, got)
		}
		for _, words := range []string{"network policy Büro & Gast", "is not restarted", "must accept the new certificate", "cannot check a sign-in", "SQL Server"} {
			if strings.Contains(got, words) != c.changes {
				t.Errorf("%s: %q, %q", name, words, got)
			}
		}
	}
}

func TestExchangeMailServices(t *testing.T) {
	t.Parallel()
	a := New()
	b := adapters.Binding{Kind: workerchan.ExchangeBinding, Params: map[string]string{workerchan.ExchangeReplacesOption: strings.Repeat("a", 64)}}
	open := adapters.Binding{Kind: workerchan.ExchangeBinding, Params: map[string]string{workerchan.ExchangeReplacesOption: ""}}
	if a.CheckBinding(b) != nil || a.CheckBinding(open) != nil || len(selection(open).Params) != 0 || len(selection(b).Params) != 1 || open.Key() != b.Key() {
		t.Error("the certificate to replace is a choice, and not a part of the place")
	}
	if a.CheckBinding(adapters.Binding{Kind: b.Kind, Params: map[string]string{workerchan.ExchangeReplacesOption: "mail.example.test"}}) == nil {
		t.Error("accepted something else than a fingerprint")
	}
	if a.BindingOverlap(b, open) != "Mail services of Exchange" || a.PlaceName(b) != "Mail services of Exchange" {
		t.Error("a computer has these services once")
	}
	if a.CheckPlaceKey(b, pki.ECDSAP256) == nil || a.CheckPlaceKey(b, pki.RSA3072) != nil || a.PreviousStillServedCause(b) != cause.ExchangeElsewhere {
		t.Error("it needs a classic RSA key, and no restart")
	}
	for port, want := range map[int]string{25: "smtp_starttls", 587: "smtp_starttls", 2525: "smtp_starttls", 993: "", 995: ""} {
		if got, err := a.ProbeProtocol(b, port); err != nil || got != want {
			t.Errorf("port %d: %q, %v", port, got, err)
		}
	}
	for _, port := range []int{110, 143} {
		if _, err := a.ProbeProtocol(b, port); err == nil {
			t.Errorf("port %d starts TLS in a way that the check does not know", port)
		}
	}
	p := adapters.Plan{Changes: []string{b.Key()}}
	if err := nameServiceEffects(t.Context(), nil, &p, workerchan.Host{}, nil, []adapters.Binding{b}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(p.Changes, "\n")
	for _, words := range []string{"every connector, IMAP and POP", "Services without a certificate and connectors between servers", "three changes", "changes no connector", "another issuer or subject, the agent refuses", "between each other, it stays visible", "goes back to the old certificate", "hidden again, unless IIS or the connection between Exchange servers uses it", "The access to its key that the agent gave stays"} {
		if !strings.Contains(got, words) {
			t.Errorf("%q is not in the review: %q", words, got)
		}
	}
	// The agent writes to no connector, and a connector between servers can have any port.
	for _, words := range []string{"465", "gets the new name", "source server"} {
		if strings.Contains(got, words) {
			t.Errorf("%q is still in the review: %q", words, got)
		}
	}
	// This one stands beside the approval.
	for _, words := range []string{"stays visible if Exchange servers use it between each other", "NETWORK SERVICE", "keeps that access even if", "hidden again, unless IIS"} {
		if !strings.Contains(effect(b.Kind), words) {
			t.Errorf("%q is not beside the approval: %q", words, effect(b.Kind))
		}
	}
}

// policyHost is a host whose inspections named the issuer of what it uses.
type policyHost struct {
	*storeHost
	issuers
}

// Nobody may approve a delivery on a preview that hides what the plan then says.
func TestPreviewWarnsAboutANewIssuerAsThePlanDoes(t *testing.T) {
	t.Parallel()
	h, target := newStoreHost(t)
	before, after := strings.Repeat("1", 64), strings.Repeat("2", 64)
	h.host = workerchan.Host{ID: "wrk", WindowsPayloadVersion: "1.1.99", AgentUpdateSupported: true, WindowsRoles: "nps", WindowsRoleReport: "managed:nps"}
	target.External = policyHost{h, issuers{before: "Example CA 1"}}
	b := adapters.Binding{Kind: workerchan.NPSBinding, Params: map[string]string{workerchan.NPSPolicyParam: "Wi-Fi"}}
	h.selected[b.Kind] = before
	inventory, _ := json.Marshal(workerchan.InventoryResult{Certificates: []workerchan.Installed{{Fingerprint: before}}, Bindings: []workerchan.Selection{}})
	read, _ := json.Marshal(workerchan.ReadResult{Fingerprint: &before})
	selected := selection(b)
	at := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	h.views = workerchan.InspectionView{Inventory: &workerchan.Observation{JobID: "inspect", ObservedAt: at, Result: inventory},
		Bindings: []workerchan.Observation{{JobID: "inspect", ObservedAt: at, Binding: &selected, Result: read}}}
	req := adapters.Request{Fingerprint: after, Bundle: pki.Bundle{Leaf: &x509.Certificate{Issuer: pkix.Name{CommonName: "Example CA 2"}}}}

	preview, _, _, err := New().PreviewFromInspection(t.Context(), target, req, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := New().Plan(t.Context(), target, req, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(preview.Changes, "\n"), "The issuer changes from Example CA 1 to Example CA 2") || !slices.Equal(preview.Changes, plan.Changes) {
		t.Errorf("the preview says %q, the plan %q", preview.Changes, plan.Changes)
	}
}

// The agent can hold a change of these services, which stops a whole delivery.
func TestServicesThatCanBeHeldHaveTheirOwnConsumer(t *testing.T) {
	t.Parallel()
	for _, kind := range New().Manifest().BindingKinds {
		if kind.OwnConsumer != workerchan.ServiceTarget(kind.Kind) {
			t.Errorf("%s: own consumer %v", kind.Kind, kind.OwnConsumer)
		}
	}
}

func TestReportServerPreview(t *testing.T) {
	t.Parallel()
	b := adapters.Binding{Kind: workerchan.ReportingServicesBinding, Params: map[string]string{"instance": "SSRS"}}
	if err := New().CheckBinding(b); err != nil {
		t.Fatal(err)
	}
	p := adapters.Plan{Changes: []string{b.Key()}}
	if err := nameServiceEffects(t.Context(), nil, &p, workerchan.Host{}, nil, []adapters.Binding{b}); err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) != 2 || !strings.Contains(p.Changes[1], "New HTTPS connections fail for that moment") {
		t.Errorf("preview %q", p.Changes)
	}
	b.Params["instance"] = "RS SSRS"
	if New().CheckBinding(b) == nil {
		t.Error("a name with a space was accepted")
	}
}

func TestManagementServiceTakesNoParameters(t *testing.T) {
	t.Parallel()
	b := adapters.Binding{Kind: workerchan.ManagementServiceBinding, Params: map[string]string{}}
	a := New()
	if err := a.CheckBinding(b); err != nil {
		t.Fatal(err)
	}
	if a.BindingOverlap(b, b) == "" || a.PreviousStillServedCause(b) != "" {
		t.Error("one selection per host, and no restart")
	}
	b.Params["port"] = "8172"
	if a.CheckBinding(b) == nil {
		t.Error("a parameter was accepted")
	}
}

func TestWebApplicationProxyNamesTheServersThatHaveToFollow(t *testing.T) {
	t.Parallel()
	a := New()
	b := adapters.Binding{Kind: workerchan.FederationProxyBinding, Params: map[string]string{}}
	if err := a.CheckBinding(b); err != nil {
		t.Fatal(err)
	}
	if a.BindingOverlap(b, b) == "" {
		t.Error("one selection per host")
	}
	if k, _ := a.Manifest().BindingKind(b.Kind); k.EndpointOptional || k.ReadBackOnly {
		t.Error("a delivery needs a live check")
	}
	p := adapters.Plan{Changes: []string{b.Key()}}
	if err := nameServiceEffects(t.Context(), nil, &p, workerchan.Host{}, nil, []adapters.Binding{b}); err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) != 2 || !strings.Contains(p.Changes[1], "of this Web Application Proxy only") || !strings.Contains(p.Changes[1], "Deliver to AD FS first") {
		t.Errorf("preview %q", p.Changes)
	}
}

func TestHTTPSysAppPlaces(t *testing.T) {
	t.Parallel()
	a := New()
	app := func(address, port string) adapters.Binding {
		return adapters.Binding{Kind: workerchan.HTTPSysAppBinding, Params: map[string]string{
			"address": address, "port": port, "app_id": "7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10",
		}}
	}
	iis := func(ip, port, hostname, mode string) adapters.Binding {
		return adapters.Binding{Kind: "iis", Params: map[string]string{
			"site": "Example Site", "ip": ip, "port": port, "hostname": hostname, workerchan.IISSSLModeOption: mode,
		}}
	}
	other := app("0.0.0.0", "8443")
	other.Params["app_id"] = "11111111-2222-4333-8444-555555555555"
	if err := a.CheckBinding(app("app.example.test", "8443")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		first, second adapters.Binding
		want          string
	}{
		{"IIS wildcard", app("0.0.0.0", "8443"), iis("*", "8443", "", workerchan.IISSSLModeIP), "HTTP.sys 0.0.0.0:8443"},
		{"another port", app("0.0.0.0", "8443"), iis("*", "443", "", workerchan.IISSSLModeIP), ""},
		{"IIS host name", app("app.example.test", "443"), iis("*", "443", "app.example.test", workerchan.IISSSLModeSNI), "HTTP.sys SNI app.example.test:443"},
		{"another application", app("0.0.0.0", "8443"), other, "HTTP.sys 0.0.0.0:8443"},
		{"RD Gateway", app("::", "443"), adapters.Binding{Kind: "rdgw", Params: map[string]string{}}, "HTTP.sys [::]:443"},
		{"a website on all addresses and on one", iis("*", "443", "", workerchan.IISSSLModeAuto), iis("127.0.0.1", "443", "", workerchan.IISSSLModeAuto), ""},
		{"a website on all addresses twice", iis("*", "443", "", workerchan.IISSSLModeAuto), iis("::", "443", "", workerchan.IISSSLModeAuto), "HTTP.sys [::]:443"},
		{"two host names", app("a.example.test", "443"), app("b.example.test", "443"), ""},
	} {
		if got := a.BindingOverlap(tc.first, tc.second); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if got := a.BindingOverlap(tc.second, tc.first); got != tc.want {
			t.Errorf("%s reversed: %q, want %q", tc.name, got, tc.want)
		}
	}
}
