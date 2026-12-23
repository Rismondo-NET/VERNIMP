package workerchan

import (
	"encoding/json"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

func TestWindowsPayloadBindingModeCompatibility(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		host Host
		want bool
	}{
		{name: "unknown"},
		{name: "old task", host: Host{AgentVersion: "1.1.22+01234567"}},
		{name: "current task", host: Host{AgentVersion: "1.1.23+01234567"}, want: true},
		{name: "old service", host: Host{AgentVersion: "0.1.17", WindowsPayloadVersion: "1.1.22", AgentUpdateSupported: true}},
		{name: "current service", host: Host{AgentVersion: "0.1.17", WindowsPayloadVersion: "1.1.23", AgentUpdateSupported: true}, want: true},
		{name: "future payload", host: Host{WindowsPayloadVersion: "1.1.100"}, want: true},
		{name: "service version alone", host: Host{AgentVersion: "1.2.0", AgentUpdateSupported: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := Binding{Kind: "iis", Params: map[string]string{
				"site": "Default Web Site", "ip": "*", "port": "443", "hostname": "web.lab.example", IISSSLModeOption: IISSSLModeIP,
			}}
			err := tc.host.CheckBindingPayload(binding)
			if (err == nil) != tc.want || err != nil && cause.Of(err).Code != cause.IISPayloadRequired {
				t.Fatalf("binding check wanted support=%t, got %v", tc.want, err)
			}
			inventory := tc.host.compatibleRead(Operation{Kind: Inventory, Bindings: []Binding{binding}})
			read := tc.host.compatibleRead(Operation{Kind: ReadBinding, Binding: &binding})
			for _, got := range []Binding{inventory.Bindings[0], *read.Binding} {
				if _, present := got.Params[IISSSLModeOption]; present != tc.want {
					t.Fatalf("read selector %v, want explicit mode=%t", got, tc.want)
				}
			}
			raw, err := json.Marshal(InventoryResult{Certificates: []Installed{}, Bindings: []Selection{{Binding: inventory.Bindings[0]}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := resultFor(inventory, Report{Status: "ok", Result: raw}); err != nil {
				t.Fatalf("inventory rejected the binding that was sent: %v", err)
			}
			if binding.Params[IISSSLModeOption] != IISSSLModeIP {
				t.Fatal("read projection changed the paired binding")
			}
			binding.Params[IISSSLModeOption] = IISSSLModeAuto
			if err := tc.host.CheckBindingPayload(binding); err != nil {
				t.Fatalf("Auto needs no explicit mode support: %v", err)
			}
			if bindingKey(binding) != bindingKey(binding.withoutIISMode()) {
				t.Fatal("Auto changed the legacy binding identity")
			}
		})
	}
}

func httpSysAppBinding() Binding {
	return Binding{Kind: HTTPSysAppBinding, Params: map[string]string{
		"address": "0.0.0.0", "port": "8443", "app_id": "7f3c1a52-0b6e-4d18-9c47-2a5d8e6b9f10",
	}}
}

func TestHTTPSysAppBindingSelector(t *testing.T) {
	t.Parallel()
	for _, address := range []string{"0.0.0.0", "::", "192.0.2.4", "2001:db8::5", "app.example.test", "abc.de"} {
		b := httpSysAppBinding()
		b.Params["address"] = address
		if err := b.Validate(); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
	for name, change := range map[string]func(map[string]string){
		"IIS wildcard":     func(p map[string]string) { p["address"] = "*" },
		"short IPv4":       func(p map[string]string) { p["address"] = "192.0.2" },
		"number":           func(p map[string]string) { p["address"] = "8443" },
		"long IPv6":        func(p map[string]string) { p["address"] = "2001:db8:0:0:0:0:0:5" },
		"upper-case name":  func(p map[string]string) { p["address"] = "App.example.test" },
		"shell text":       func(p map[string]string) { p["address"] = "a;calc" },
		"port zero":        func(p map[string]string) { p["port"] = "0" },
		"port range":       func(p map[string]string) { p["port"] = "65536" },
		"no port":          func(p map[string]string) { delete(p, "port") },
		"GUID in braces":   func(p map[string]string) { p["app_id"] = "{" + p["app_id"] + "}" },
		"additional field": func(p map[string]string) { p["store"] = "My" },
	} {
		b := httpSysAppBinding()
		change(b.Params)
		if b.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSQLServerBindingSelector(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{"MSSQLSERVER": true, "PROD_01": true, "#a$1": true, "": false, "1PROD": false,
		"PROD-01": false, "PROD 01": false, "ABCDEFGHIJKLMNOPQ": false, `A\B`: false, "A\n": false} {
		b := Binding{Kind: SQLServerBinding, Params: map[string]string{"instance": name}}
		if err := b.Validate(); (err == nil) != want {
			t.Errorf("%q: %v", name, err)
		}
	}
	if (Binding{Kind: SQLServerBinding, Params: map[string]string{"instance": "PROD", "port": "1433"}}).Validate() == nil {
		t.Error("an additional field was accepted")
	}
}

func TestHTTPSysAppReadsNeedPayload(t *testing.T) {
	t.Parallel()
	b := httpSysAppBinding()
	iis := Binding{Kind: "iis", Params: map[string]string{}}
	for _, tc := range []struct {
		name string
		host Host
		want bool
	}{
		{"unknown", Host{}, false},
		{"old service", Host{WindowsPayloadVersion: "1.1.39", AgentUpdateSupported: true}, false},
		{"current service", Host{WindowsPayloadVersion: "1.1.40", AgentUpdateSupported: true}, true},
		{"current task", Host{AgentVersion: "1.1.40+01234567"}, true},
	} {
		for _, o := range []Operation{{Kind: ReadBinding, Binding: &b}, {Kind: Inventory, Bindings: []Binding{iis, b}}} {
			err := tc.host.checkKnownKinds(o)
			if (err == nil) != tc.want || (err != nil && cause.Of(err).Code != cause.HTTPSysAppPayloadRequired) {
				t.Errorf("%s, %s: %v", tc.name, o.Kind, err)
			}
		}
		if err := tc.host.checkKnownKinds(Operation{Kind: Inventory, Bindings: []Binding{iis}}); err != nil {
			t.Errorf("%s: a known kind was refused: %v", tc.name, err)
		}
	}
}
