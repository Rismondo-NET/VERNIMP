package hostagent

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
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
		if err := nameServiceEffects(t.Context(), nil, &p, h, []adapters.Binding{sql("PROD01")}); err != nil {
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
	if err := nameServiceEffects(t.Context(), nil, &p, workerchan.Host{}, []adapters.Binding{b}); err != nil {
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
	if err := nameServiceEffects(t.Context(), nil, &p, workerchan.Host{}, []adapters.Binding{b}); err != nil {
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
