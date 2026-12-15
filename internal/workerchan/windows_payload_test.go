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
