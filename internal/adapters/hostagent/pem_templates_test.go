package hostagent

import (
	"maps"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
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
		"envoy.service":   {443, "service"},
		"postfix.service": {25, "root"},
		"traefik.service": {443, "service"},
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
		if template.ProbeProtocol != "" {
			params[linuxbinding.ProbeOption] = template.ProbeProtocol
		}
		if (template.Unit == "postfix.service") != (template.ProbeProtocol == "smtp_starttls") {
			t.Fatal("only Postfix requests an SMTP preface")
		}
		proxy := template.Unit == "envoy.service" || template.Unit == "traefik.service"
		if template.ProxyListener != proxy {
			t.Fatalf("unexpected listener setting for %s", template.Unit)
		}
		if proxy {
			for _, port := range []int{443, 8443} {
				if p, err := a.ProbeProtocol(b, port); err != nil || p != "" || template.ProbeProtocol != "" {
					t.Fatalf("%s on %d needs direct TLS, got %q, %v", template.Unit, port, p, err)
				}
			}
			wire := wireSelections([]adapters.Binding{b})[0]
			if wire.Kind != linuxbinding.Generic || len(wire.Params) != 4 || !maps.Equal(wire.Params, params) {
				t.Fatalf("unexpected proxy agent selection: %+v", wire)
			}
			mail := adapters.Binding{Kind: b.Kind, Params: maps.Clone(params)}
			mail.Params[linuxbinding.ProbeOption] = linuxbinding.SMTPStartTLS
			if a.CheckBinding(mail) == nil {
				t.Fatalf("accepted SMTP on %s", template.Unit)
			}
		}
		s, err := linuxbinding.Parse(b.Kind, selection(b).Params)
		if err != nil || a.CheckBinding(b) != nil || len(s.Files) != 2 || s.Files[0].Role != "fullchain" || s.Files[1].Role != "key" || s.Files[1].Mode != 0600 {
			t.Fatalf("unexpected file selection for %s: %+v, %v", template.Unit, s, err)
		}
		if proxy && (s.Files[0].UID != 0 || s.Files[0].Mode != 0644 || s.Files[1].UID != 1234 || s.Files[1].GID != 0) {
			t.Fatalf("unexpected proxy file ownership: %+v", s.Files)
		}
		for name, value := range map[string]string{
			"proxy_listener": "true",
			"template":       template.Label, "test": "test", "action": "restart", "key_mode": "0644",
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

func TestPostfixRequiresExplicitProtocolAndScope(t *testing.T) {
	t.Parallel()
	a := New()
	k, _ := a.Manifest().BindingKind(linuxbinding.Generic)
	if len(k.Options) != 1 || k.Options[0].Name != "option.probe_protocol" || k.Options[0].Default != "tls" {
		t.Fatal("missing server probe option")
	}
	b := adapters.Binding{Kind: k.Kind, Params: map[string]string{
		"unit": "postfix.service", "fullchain_path": "/tls/mail.pem", "key_path": "/tls/mail.key",
	}}
	legacy := b.Key()
	for _, mode := range []string{"", "tls"} {
		if mode != "" {
			b.Params[linuxbinding.ProbeOption] = mode
		}
		if p, err := a.ProbeProtocol(b, 25); err != nil || p != "" || a.CheckBinding(b) != nil {
			t.Fatal("existing direct TLS selection changed")
		}
	}
	b.Params[linuxbinding.ProbeOption] = "smtp_starttls"
	if p, err := a.ProbeProtocol(b, 25); err != nil || p != "smtp_starttls" {
		t.Fatalf("protocol %q, %v", p, err)
	}
	wire := wireSelections([]adapters.Binding{b})[0]
	if b.Key() != legacy || wire.Validate() != nil || len(wire.Params) != 3 || len(b.Params) != 4 {
		t.Fatal("probe changed agent selector, pairing identity or saved parameters")
	}
	for _, port := range []int{0, 443, 465, 587} {
		if _, err := a.ProbeProtocol(b, port); err == nil {
			t.Errorf("accepted port %d", port)
		}
	}
	for _, pair := range [][2]string{{linuxbinding.ProbeOption, ""}, {linuxbinding.ProbeOption, "smtp"}, {"unit", "other.service"},
		{"key_uid", "42"}, {"key_mode", "0640"}, {"key_path", "/tls/mail.pem"}, {"fullchain_path", ""}, {"action", "restart"}} {
		bad := adapters.Binding{Kind: b.Kind, Params: maps.Clone(b.Params)}
		bad.Params[pair[0]] = pair[1]
		if _, err := a.ProbeProtocol(bad, 25); err == nil || a.CheckBinding(bad) == nil {
			t.Errorf("accepted invalid %v", pair)
		}
	}
	other := adapters.Binding{Kind: linuxbinding.Nginx, Params: b.Params}
	if _, err := a.ProbeProtocol(other, 25); err == nil || a.CheckBinding(other) == nil {
		t.Fatal("accepted protocol on another profile")
	}
	scope := &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/tls"}, Units: []string{"postfix.service"}}
	target := adapters.Target{ConnectionID: "connection", External: serviceTransport{host: workerchan.Host{Linux: scope}}}
	if err := a.CheckTargetBinding(t.Context(), target, b); err != nil {
		t.Fatal(err)
	}
	scope.OpenClawUnits = scope.Units
	if a.CheckTargetBinding(t.Context(), target, b) == nil {
		t.Fatal("accepted an incompatible grant")
	}
	scope.OpenClawUnits = nil
	scope.Paths = []string{"/other"}
	if a.CheckTargetBinding(t.Context(), target, b) == nil {
		t.Fatal("accepted files outside reported scope")
	}
}

// A database or FTP server can listen on any port and own its key, so the
// explicit protocol is the only condition besides the reported scope.
func TestServiceProtocolsNeedTheReportedScope(t *testing.T) {
	t.Parallel()
	a := New()
	for protocol, unit := range map[string]string{linuxbinding.PostgreSQLStartTLS: "site.service", linuxbinding.FTPStartTLS: "site.service", linuxbinding.ZabbixTLS: "zabbix-agent2.service"} {
		b := adapters.Binding{Kind: linuxbinding.Generic, Params: map[string]string{"unit": unit, "fullchain_path": "/tls/site.pem",
			"key_path": "/tls/site.key", "key_uid": "42", "key_mode": "0600", linuxbinding.ProbeOption: protocol}}
		if p, err := a.ProbeProtocol(b, 5433); err != nil || p != protocol || a.CheckBinding(b) != nil {
			t.Fatalf("%s: %q, %v", protocol, p, err)
		}
		if wire := wireSelections([]adapters.Binding{b})[0]; wire.Validate() != nil || len(wire.Params) != 5 {
			t.Fatalf("the agent must not see the option: %+v", wire)
		}
		other := adapters.Binding{Kind: linuxbinding.Nginx, Params: b.Params}
		if a.CheckBinding(other) == nil {
			t.Fatal("accepted the protocol on another profile")
		}
		if protocol == linuxbinding.ZabbixTLS {
			// This check accepts a handshake that the service ends.
			other = adapters.Binding{Kind: b.Kind, Params: maps.Clone(b.Params)}
			other.Params["unit"] = "site.service"
			if _, err := a.ProbeProtocol(other, 10050); err == nil || a.CheckBinding(other) == nil {
				t.Fatal("accepted the Zabbix check for another unit")
			}
		}
		for name, tc := range map[string]struct {
			scope linuxbinding.HostScope
			ok    bool
		}{
			"allowed":     {linuxbinding.HostScope{Paths: []string{"/tls"}, Units: []string{unit}}, true},
			"other files": {linuxbinding.HostScope{Paths: []string{"/other"}, Units: []string{unit}}, false},
			"other unit":  {linuxbinding.HostScope{Paths: []string{"/tls"}, Units: []string{"else.service"}}, false},
			"other grant": {linuxbinding.HostScope{Paths: []string{"/tls"}, Units: []string{unit}, PKCS12Units: []string{unit}}, false},
		} {
			tc.scope.Arch = "amd64"
			target := adapters.Target{ConnectionID: "connection", External: serviceTransport{host: workerchan.Host{Linux: &tc.scope}}}
			if err := a.CheckTargetBinding(t.Context(), target, b); (err == nil) != tc.ok {
				t.Errorf("%s, %s: %v", protocol, name, err)
			}
		}
	}
}
