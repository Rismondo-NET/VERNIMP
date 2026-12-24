package opnsense

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type bindingKind struct {
	kind, description, group, field, get, set, search, apply string
}

var bindingKinds = []bindingKind{
	{KindCaptivePortal, "Captive Portal zone HTTPS certificate", "zone", "certificate",
		"/api/captiveportal/settings/get_zone", "/api/captiveportal/settings/set_zone",
		"/api/captiveportal/settings/search_zones", "/api/captiveportal/service/reconfigure"},
	{KindOpenVPN, "OpenVPN server instance certificate (read-back only)", "instance", "cert",
		"/api/openvpn/instances/get", "/api/openvpn/instances/set",
		"/api/openvpn/instances/search", "/api/openvpn/service/reconfigure"},
	{KindHAProxy, "HAProxy frontend default TLS certificate", "frontend", "ssl_default_certificate",
		"/api/haproxy/settings/get_frontend", "/api/haproxy/settings/set_frontend",
		"/api/haproxy/settings/search_frontends", "/api/haproxy/service/reconfigure"},
	{KindCaddy, "Caddy reverse proxy custom TLS certificate", "reverse", "CustomCertificate",
		"/api/caddy/reverse_proxy/get_reverse_proxy", "/api/caddy/reverse_proxy/set_reverse_proxy",
		"/api/caddy/reverse_proxy/search_reverse_proxy", "/api/caddy/service/reconfigure"},
}

func resolve(b adapters.Binding) (bindingKind, string, error) {
	uuid := b.Params[ParamUUID]
	i := slices.IndexFunc(bindingKinds, func(k bindingKind) bool { return k.kind == b.Kind })
	if i < 0 || !isUUID(uuid) || len(b.Params) != 1 {
		return bindingKind{}, "", remote.Errorf(remote.Terminal, "OPNsense binding requires a supported kind and one lowercase UUID")
	}
	return bindingKinds[i], uuid, nil
}

func selected(data json.RawMessage) (string, bool) {
	var options map[string]struct {
		Selected int `json:"selected"`
	}
	if len(data) == 0 || json.Unmarshal(data, &options) != nil || options == nil {
		return "", false
	}
	var value string
	count := 0
	for ref, opt := range options {
		if opt.Selected == 1 {
			value, count = ref, count+1
		} else if opt.Selected != 0 {
			return "", false
		}
	}
	return value, count == 1
}

func (k bindingKind) selection(ctx context.Context, target adapters.Target, uuid string) (string, error) {
	var reply json.RawMessage
	if err := call(ctx, target, http.MethodGet, k.get+"/"+uuid, nil, &reply); err != nil {
		return "", err
	}
	if string(bytes.TrimSpace(reply)) == "[]" { // how OPNsense answers for an unknown UUID
		return "", remote.Missing(remote.Terminal, "OPNsense does not have this %s", k.group)
	}
	var result map[string]map[string]json.RawMessage
	if err := json.Unmarshal(reply, &result); err != nil {
		return "", remote.Errorf(remote.Retryable, "OPNsense API returned an invalid response")
	}
	fields := result[k.group]
	if k.kind == KindOpenVPN {
		role, ok := selected(fields["role"])
		if !ok || role != "server" {
			return "", remote.Errorf(remote.Terminal, "OPNsense OpenVPN binding must be a server instance")
		}
	}
	ref, ok := selected(fields[k.field])
	if !ok || ref != "" && !refPattern.MatchString(ref) {
		return "", remote.Errorf(remote.Terminal, "OPNsense API did not return a valid certificate selection")
	}
	if ref == "" {
		return "", remote.Errorf(remote.Terminal, "OPNsense needs an existing explicit certificate selection for rollback")
	}
	return ref, nil
}
