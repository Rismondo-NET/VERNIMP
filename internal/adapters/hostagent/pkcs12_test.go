package hostagent

import (
	"context"
	"maps"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

type serviceTransport struct {
	readBindingTransport
	host workerchan.Host
}

func (s serviceTransport) OutboundHost(context.Context, string) (workerchan.Host, error) {
	return s.host, nil
}

func TestPKCS12ServiceNeedsALiveEndpointAndLocalConsent(t *testing.T) {
	t.Parallel()
	a := New()
	b := adapters.Binding{Kind: linuxbinding.PFXUnit, Params: map[string]string{
		"unit": "app.service", "pkcs12_path": "/tls/app.pfx", "password_secret_id": "sec_app",
	}}
	k, ok := a.Manifest().BindingKind(b.Kind)
	if !ok || k.EndpointOptional || k.EndpointFromTarget || k.ReadBackOnly || a.CheckBinding(b) != nil {
		t.Fatal("service must require a live listener")
	}
	scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/tls"}, Units: []string{"app.service"}}
	target := adapters.Target{ConnectionID: "connection", External: serviceTransport{host: workerchan.Host{Linux: scope}}}
	if a.CheckTargetBinding(t.Context(), target, b) == nil {
		t.Fatal("an existing unit alone does not grant PKCS#12 service support")
	}
	scope.PKCS12Units = scope.Units
	if err := a.CheckTargetBinding(t.Context(), target, b); err != nil {
		t.Fatal(err)
	}
	file := adapters.Binding{Kind: linuxbinding.PFX, Params: maps.Clone(b.Params)}
	delete(file.Params, "unit")
	file.Params["password_secret_id"] = "sec_other"
	k, ok = a.Manifest().BindingKind(file.Kind)
	if !ok || !k.EndpointOptional || a.CheckBinding(file) != nil || a.BindingOverlap(file, b) == "" || a.BindingOverlap(b, file) == "" {
		t.Fatal("the service and a file-only delivery must not share a keystore")
	}
	file.Params["pkcs12_path"] = "/tls/other.pfx"
	if a.BindingOverlap(file, b) != "" {
		t.Fatal("separate output files should not conflict")
	}
}
