package hostagent

import (
	"maps"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestPEMTemplatesUseGenericUnitAndLiveTLS(t *testing.T) {
	t.Parallel()
	a := New()
	m := a.Manifest()
	for _, k := range m.BindingKinds {
		if k.Kind != linuxbinding.Generic && len(k.PEMTemplates) != 0 {
			t.Fatalf("unexpected templates on %s", k.Kind)
		}
	}
	k, ok := m.BindingKind(linuxbinding.Generic)
	if !ok || k.AgentPlatform != "linux" || k.EndpointOptional || k.EndpointFromTarget || k.ReadBackOnly || k.CertificateStore {
		t.Fatal("PEM service templates must require a live endpoint")
	}
	want := map[string]struct {
		port  int
		owner string
	}{
		"caddy.service":   {443, "service"},
		"dovecot.service": {993, "root"},
	}
	for _, template := range k.PEMTemplates {
		w, ok := want[template.Unit]
		if !ok || w.port != template.Port || w.owner != template.KeyOwner || template.Label == "" || template.Guidance == "" {
			t.Fatalf("unexpected PEM template %+v", template)
		}
		delete(want, template.Unit)
		params := map[string]string{"unit": template.Unit, "fullchain_path": "/etc/site-tls/fullchain.pem", "key_path": "/etc/site-tls/server.key"}
		if template.KeyOwner == "service" {
			params["key_uid"] = "1234"
		}
		b := adapters.Binding{Kind: k.Kind, Params: params}
		s, err := linuxbinding.Parse(b.Kind, params)
		if err != nil || a.CheckBinding(b) != nil || len(s.Files) != 2 || s.Files[0].Role != "fullchain" || s.Files[1].Role != "key" || s.Files[1].Mode != 0600 {
			t.Fatalf("unexpected file selection for %s: %+v, %v", template.Unit, s, err)
		}
		for name, value := range map[string]string{
			"template": template.Label, "test": "test", "action": "restart", "key_mode": "0644",
			"key_path": params["fullchain_path"], "fullchain_path": "/etc/site-tls/../other.pem", "unit": "bad unit",
		} {
			bad := adapters.Binding{Kind: b.Kind, Params: maps.Clone(params)}
			bad.Params[name] = value
			if a.CheckBinding(bad) == nil {
				t.Errorf("%s accepted invalid %s", template.Unit, name)
			}
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing PEM templates: %v", want)
	}
}
