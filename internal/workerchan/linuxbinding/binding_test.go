package linuxbinding

import (
	"errors"
	"maps"
	"slices"
	"testing"
)

func TestPKCS12ServiceRequiresBothInputs(t *testing.T) {
	params := map[string]string{"unit": "tomcat.service", "pkcs12_path": "/etc/web-tls/app.p12", "password_secret_id": "sec_pfx"}
	got, err := Parse(PFXUnit, params)
	if err != nil || got.Unit != params["unit"] || got.PasswordRef != params["password_secret_id"] ||
		len(got.Files) != 1 || got.Files[0].Role != "pkcs12" || got.Files[0].Mode != 0600 || !got.Files[0].Private() {
		t.Fatalf("unexpected selection: %+v, %v", got, err)
	}
	for _, kind := range []string{PFX, Generic, Nginx} {
		if _, err := Parse(kind, params); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s unexpectedly permits PKCS#12 activation", kind)
		}
	}
	for _, invalid := range []struct{ field, value string }{
		{"unit", ""}, {"unit", "tomcat.socket"}, {"password_secret_id", ""}, {"password_secret_id", "not-a-reference"},
		{"pkcs12_path", ""}, {"pkcs12_path", "/etc/web-tls/app.jks"}, {"pkcs12_mode", "0644"},
		{"key_path", "/etc/web-tls/app.key"}, {"action", "restart"}, {"test", "/usr/bin/check"},
	} {
		bad := maps.Clone(params)
		bad[invalid.field] = invalid.value
		if _, err := Parse(PFXUnit, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("unexpectedly permitted %s = %q", invalid.field, invalid.value)
		}
	}
}

func TestPKCS12UnitScopeRequiresConsistentPoll(t *testing.T) {
	scope := HostScope{Arch: "amd64", Paths: []string{"/tls", "/tls/service"}, DirectPaths: []string{"/tls/service"},
		Units: []string{"a.service", "b.service"}}
	for _, bad := range [][]string{{"unlisted.service"}, {"a.service", "a.service"}, {"b.service", "a.service"}} {
		scope.PKCS12Units = bad
		if scope.Valid() {
			t.Errorf("invalid PKCS#12 grant accepted %v", bad)
		}
	}
	scope.PKCS12Units = []string{"a.service"}
	if !scope.Valid() {
		t.Fatal("valid service grant rejected")
	}
	for _, tt := range []struct {
		name string
		want bool
	}{
		{"/tls/service/app.p12", true}, {"/tls/service/subdir/app.p12", false}, {"/tls/other/app.p12", true},
		{"/tlscopy/app.p12", false}, {"/tls/service/../app.p12", false},
	} {
		if got := scope.AllowsPKCS12Unit(map[string]string{"unit": "a.service", "pkcs12_path": tt.name}); got != tt.want {
			t.Errorf("host scope for %s: got %t", tt.name, got)
		}
	}
}

func TestParseLinuxBinding(t *testing.T) {
	input := map[string]string{
		"unit": "nginx@site.service", "fullchain_path": "/etc/web-tls/site.pem",
		"key_path": "/etc/web-tls/site.key", "key_uid": "123", "key_gid": "456", "key_mode": "0640",
	}
	got, err := Parse(Nginx, input)
	if err != nil || got.Unit != input["unit"] || len(got.Files) != 2 {
		t.Fatalf("parse successful selection: %+v, %v", got, err)
	}
	if got.Files[0] != (File{Role: "fullchain", Path: input["fullchain_path"], Mode: 0644}) ||
		got.Files[1] != (File{Role: "key", Path: input["key_path"], UID: 123, GID: 456, Mode: 0640}) {
		t.Fatalf("unexpected file settings: %+v", got.Files)
	}
	got, err = Parse(PFX, map[string]string{"pkcs12_path": "/etc/web-tls/site.p12", "password_secret_id": "sec_pfx"})
	if err != nil || got.PasswordRef != "sec_pfx" || len(got.Files) != 1 || got.Files[0].Mode != 0600 || !got.Files[0].Private() {
		t.Fatalf("PKCS#12 selection: %+v, %v", got, err)
	}

	for _, invalid := range []struct{ field, value string }{
		{"unit", "nginx.service; id"}, {"unknown", "value"},
		{"fullchain_path", "/etc/web-tls/../other.pem"}, {"fullchain_path", "/etc/web-tls//site.pem"},
		{"fullchain_path", "/etc/web-tls/site.conf"}, {"fullchain_path", ""},
		{"key_path", input["fullchain_path"]}, {"key_path", ""}, {"key_mode", "0644"},
		{"key_mode", "06000"}, {"key_mode", "600"}, {"key_uid", "0123"}, {"key_gid", "-1"},
		{"key_gid", "2147483648"},
	} {
		t.Run(invalid.field+"="+invalid.value, func(t *testing.T) {
			params := maps.Clone(input)
			params[invalid.field] = invalid.value
			if _, err := Parse(Nginx, params); !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid selector passed: %v", err)
			}
		})
	}
	if _, err := Parse(PFX, map[string]string{"pkcs12_path": "/etc/web-tls/site.pfx", "password_secret_id": "cleartext"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected a password reference: %v", err)
	}
	if _, err := Parse(PEM, map[string]string{"certificate_path": "/etc/web-tls/site.pem", "unit": "nginx.service"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("write-only profile accepted a unit: %v", err)
	}
}

func TestOpenClawGatewayRequiresBothPEMFiles(t *testing.T) {
	params := map[string]string{
		"unit": "openclaw-gateway.service", "fullchain_path": "/etc/openclaw/tls/gateway.pem",
		"key_path": "/etc/openclaw/tls/gateway.key", "key_uid": "990", "key_gid": "990", "key_mode": "0640",
	}
	got, err := Parse(OpenClaw, params)
	if err != nil || got.Unit != params["unit"] || len(got.Files) != 2 || got.PasswordRef != "" {
		t.Fatalf("unexpected selection: %+v, %v", got, err)
	}
	if got.Files[0] != (File{Role: "fullchain", Path: params["fullchain_path"], Mode: 0644}) ||
		got.Files[1] != (File{Role: "key", Path: params["key_path"], UID: 990, GID: 990, Mode: 0640}) {
		t.Fatalf("unexpected files: %+v", got.Files)
	}
	if want := []string{"unit", "fullchain_path", "fullchain_uid", "fullchain_gid", "fullchain_mode", "key_path", "key_uid", "key_gid", "key_mode"}; !slices.Equal(Fields(OpenClaw), want) {
		t.Fatalf("fields: %v", Fields(OpenClaw))
	}
	if !Kind(OpenClaw) || FileOnly(OpenClaw) || PKCS12(OpenClaw) {
		t.Fatal("OpenClaw is a service profile")
	}
	for _, invalid := range []struct{ field, value string }{
		{"unit", ""}, {"unit", "openclaw-gateway.socket"}, {"fullchain_path", ""}, {"key_path", ""},
		{"key_path", params["fullchain_path"]}, {"fullchain_path", "gateway.pem"}, {"key_path", "/etc/openclaw/tls/../gateway.key"},
		{"key_path", "/etc/openclaw/tls/gateway.json"}, {"key_mode", "0644"}, {"key_mode", "0700"}, {"fullchain_mode", "0666"},
		{"certificate_path", "/etc/openclaw/tls/leaf.pem"}, {"chain_path", "/etc/openclaw/tls/chain.pem"},
		{"combined_path", "/etc/openclaw/tls/all.pem"}, {"password_secret_id", "sec_x"}, {"action", "reload"}, {"test", "/usr/bin/openclaw"},
	} {
		t.Run(invalid.field+"="+invalid.value, func(t *testing.T) {
			bad := maps.Clone(params)
			bad[invalid.field] = invalid.value
			if _, err := Parse(OpenClaw, bad); !errors.Is(err, ErrInvalid) {
				t.Fatalf("unexpectedly permitted %s = %q", invalid.field, invalid.value)
			}
		})
	}
	for _, field := range []string{"fullchain_path", "key_path"} {
		bad := maps.Clone(params)
		delete(bad, field)
		if _, err := Parse(OpenClaw, bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted without %s", field)
		}
	}
}

func TestOpenClawScopeNeedsLocalProfileAndBothPaths(t *testing.T) {
	scope := HostScope{Arch: "amd64", Paths: []string{"/etc/openclaw/tls", "/srv/tls"}, DirectPaths: []string{"/etc/openclaw/tls"},
		Units: []string{"a.service", "openclaw-gateway.service"}}
	params := map[string]string{"unit": "openclaw-gateway.service", "fullchain_path": "/etc/openclaw/tls/gw.pem", "key_path": "/etc/openclaw/tls/gw.key"}
	if scope.Allows(OpenClaw, params) {
		t.Fatal("a listed unit without the local profile was accepted")
	}
	for _, bad := range [][]string{{"unlisted.service"}, {"openclaw-gateway.service", "a.service"}, {"a.service", "a.service"}} {
		scope.OpenClawUnits = bad
		if scope.Valid() {
			t.Errorf("invalid OpenClaw grant accepted: %v", bad)
		}
	}
	scope.OpenClawUnits, scope.PKCS12Units = []string{"openclaw-gateway.service"}, []string{"openclaw-gateway.service"}
	if scope.Valid() {
		t.Fatal("one unit with two profiles accepted")
	}
	scope.PKCS12Units = nil
	if !scope.Valid() || !scope.Allows(OpenClaw, params) {
		t.Fatal("valid grant rejected")
	}
	if scope.Allows(PFXUnit, map[string]string{"unit": "openclaw-gateway.service", "pkcs12_path": "/srv/tls/x.p12"}) {
		t.Fatal("the OpenClaw grant permitted a PKCS#12 service")
	}
	for _, tt := range []struct{ field, value string }{
		{"key_path", "/etc/openclaw/tls/sub/gw.key"}, {"fullchain_path", "/etc/openclaw/other/gw.pem"},
		{"key_path", "/srv/tlscopy/gw.key"}, {"unit", "a.service"},
	} {
		bad := maps.Clone(params)
		bad[tt.field] = tt.value
		if scope.Allows(OpenClaw, bad) {
			t.Errorf("outside the local scope: %s = %s", tt.field, tt.value)
		}
	}
	params["key_path"] = "/srv/tls/deep/gw.key"
	if !scope.Allows(OpenClaw, params) {
		t.Fatal("recursive scope rejected")
	}
	var none *HostScope
	if none.Allows(OpenClaw, params) {
		t.Fatal("nil scope accepted")
	}
}

// Nothing confirms the certificate of such a unit, so the host administrator
// has to accept that with a grant of its own.
func TestUncheckedScopeNeedsItsOwnGrant(t *testing.T) {
	params := map[string]string{"unit": "vpn.service", "fullchain_path": "/srv/tls/vpn.pem", "key_path": "/srv/tls/vpn.key"}
	if got, err := Parse(Unchecked, params); err != nil || !Kind(Unchecked) || FileOnly(Unchecked) || PKCS12(Unchecked) {
		t.Fatalf("profile: %+v, %v", got, err)
	}
	probed := maps.Clone(params)
	probed[ProbeOption] = SMTPStartTLS
	if _, err := Parse(Unchecked, probed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted a check for a service that has none: %v", err)
	}
	scope := HostScope{Arch: "amd64", Paths: []string{"/srv/tls"}, Units: []string{"vpn.service", "web.service"}}
	if scope.Allows(Unchecked, params) {
		t.Fatal("an ordinary grant was enough")
	}
	for _, bad := range [][]string{{"unlisted.service"}, {"web.service", "vpn.service"}, {"vpn.service", "vpn.service"}} {
		if scope.UncheckedUnits = bad; scope.Valid() {
			t.Errorf("accepted the grants %v", bad)
		}
	}
	scope.UncheckedUnits = []string{"vpn.service"}
	if !scope.Valid() || !scope.Allows(Unchecked, params) {
		t.Fatal("the grant was refused")
	}
	for _, other := range []*[]string{&scope.PKCS12Units, &scope.OpenClawUnits} {
		*other = scope.UncheckedUnits
		if scope.Valid() {
			t.Error("one unit with two profiles")
		}
		*other = nil
	}
	if scope.AllowsServiceFiles(params) || scope.Allows(OpenClaw, params) || scope.Allows(Generic, probed) {
		t.Fatal("the grant counts for another profile")
	}
	for field, value := range map[string]string{"unit": "web.service", "key_path": "/srv/keys/vpn.key", "chain_path": "/srv/tlscopy/chain.pem"} {
		bad := maps.Clone(params)
		bad[field] = value
		if scope.Allows(Unchecked, bad) {
			t.Errorf("outside the local scope: %s = %s", field, value)
		}
	}
	var none *HostScope
	if none.Allows(Unchecked, params) {
		t.Fatal("nil scope accepted")
	}
}
