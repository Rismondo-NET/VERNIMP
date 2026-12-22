package hostagent

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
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
