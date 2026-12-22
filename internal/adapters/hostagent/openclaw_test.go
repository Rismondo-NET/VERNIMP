package hostagent

import (
	"maps"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestOpenClawGatewayNeedsLiveEndpointAndExactLocalScope(t *testing.T) {
	t.Parallel()
	a := New()
	b := adapters.Binding{Kind: linuxbinding.OpenClaw, Params: map[string]string{
		"unit": "openclaw-gateway.service", "fullchain_path": "/etc/openclaw/tls/gateway.pem", "key_path": "/etc/openclaw/tls/gateway.key",
	}}
	k, ok := a.Manifest().BindingKind(b.Kind)
	if !ok || k.AgentPlatform != "linux" || k.EndpointOptional || k.EndpointFromTarget || k.ReadBackOnly || a.CheckBinding(b) != nil {
		t.Fatalf("OpenClaw must be a Linux service with a live TLS endpoint: %+v", k)
	}
	for _, required := range []string{"unit", "fullchain_path", "key_path"} {
		if !slices.Contains(k.Params, required) || slices.Contains(k.OptionalParams, required) {
			t.Errorf("%s must be a required field", required)
		}
	}
	if !slices.Contains(k.OptionalParams, "key_mode") || slices.Contains(k.Params, "chain_path") || slices.Contains(k.Params, "password_secret_id") {
		t.Fatalf("unexpected fields: %v optional %v", k.Params, k.OptionalParams)
	}
	missing := adapters.Binding{Kind: b.Kind, Params: maps.Clone(b.Params)}
	delete(missing.Params, "key_path")
	if a.CheckBinding(missing) == nil {
		t.Fatal("a binding without the key file was accepted")
	}

	scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/openclaw/tls"}, DirectPaths: []string{"/etc/openclaw/tls"},
		Units: []string{"openclaw-gateway.service"}}
	target := adapters.Target{ConnectionID: "connection", External: serviceTransport{host: workerchan.Host{Linux: scope}}}
	if a.CheckTargetBinding(t.Context(), target, b) == nil {
		t.Fatal("a unit without the local openclaw_gateway profile was accepted")
	}
	scope.PKCS12Units = scope.Units
	if a.CheckTargetBinding(t.Context(), target, b) == nil {
		t.Fatal("a PKCS#12 grant must not authorize the OpenClaw profile")
	}
	scope.PKCS12Units, scope.OpenClawUnits = nil, scope.Units
	if err := a.CheckTargetBinding(t.Context(), target, b); err != nil {
		t.Fatal(err)
	}
	outside := adapters.Binding{Kind: b.Kind, Params: maps.Clone(b.Params)}
	outside.Params["key_path"] = "/etc/openclaw/tls/private/gateway.key"
	if a.CheckTargetBinding(t.Context(), target, outside) == nil {
		t.Fatal("a key below a direct-only scope directory was accepted")
	}
	windows := adapters.Target{ConnectionID: "connection", External: serviceTransport{host: workerchan.Host{}}}
	if a.CheckTargetBinding(t.Context(), windows, b) == nil {
		t.Fatal("a host without a Linux scope was accepted")
	}
}

// VERNIMP cannot see the certificate of a VPN or RADIUS server, so the binding
// takes no endpoint and can never be verified.
func TestUncheckedServiceTakesNoEndpointAndNeedsItsOwnGrant(t *testing.T) {
	t.Parallel()
	a := New()
	b := adapters.Binding{Kind: linuxbinding.Unchecked, Params: map[string]string{"unit": "openvpn-server@site.service", "fullchain_path": "/tls/vpn.pem", "key_path": "/tls/vpn.key"}}
	k, ok := a.Manifest().BindingKind(b.Kind)
	if !ok || !k.ReadBackOnly || k.EndpointFromTarget || k.CertificateStore || k.AgentPlatform != "linux" || a.CheckBinding(b) != nil {
		t.Fatalf("manifest: %+v", k)
	}
	for _, other := range a.Manifest().BindingKinds {
		if other.AgentPlatform == "linux" && other.ReadBackOnly != (other.Kind == linuxbinding.Unchecked) {
			t.Errorf("%s: read back only is %t", other.Kind, other.ReadBackOnly)
		}
	}
	scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/tls"}, Units: []string{"openvpn-server@site.service"}}
	target := adapters.Target{ConnectionID: "connection", External: serviceTransport{host: workerchan.Host{Linux: scope}}}
	if a.CheckTargetBinding(t.Context(), target, b) == nil {
		t.Fatal("a grant for another profile was enough")
	}
	scope.UncheckedUnits = scope.Units
	if err := a.CheckTargetBinding(t.Context(), target, b); err != nil {
		t.Fatal(err)
	}
	scope.Paths = []string{"/other"}
	if a.CheckTargetBinding(t.Context(), target, b) == nil {
		t.Fatal("files outside the reported directories were accepted")
	}
}
