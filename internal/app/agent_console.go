package app

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Browsers interpret a final numeric label as an IPv4 address, including
// abbreviated, octal and hexadecimal forms. Only canonical literals qualify.
var numericHostEnd = regexp.MustCompile(`(^|\.)([0-9]+|0x[0-9a-f]*)$`)

func agentConsoleHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return !ip.Is4In6() && ip.String() == host && (netguard.Policy{Hosts: []string{host}}).Check(host, ip) == nil
	}
	return internalca.ValidDNSName(host) && !numericHostEnd.MatchString(host) &&
		host != "localhost" && !strings.HasSuffix(host, ".localhost")
}

// Only the console listener supplies the port. The worker listener, browser
// request and forwarded headers cannot authorize a different service.
func consoleHTTPSOrigin(listen, name string) string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return ""
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return ""
	}
	// Do not let Unicode case folding turn a different name into an
	// authorized ASCII hostname.
	if strings.IndexFunc(name, func(r rune) bool { return r > 127 }) >= 0 {
		return ""
	}
	host := strings.ToLower(name)
	if !agentConsoleHost(host) {
		return ""
	}
	authority := net.JoinHostPort(host, strconv.FormatUint(n, 10))
	return "https://" + strings.TrimSuffix(authority, ":443")
}

// TLS coverage is checked when the preference is saved. The server loads
// its certificates later in Run. A temporary expiry must not change the
// registered callback address. A changed host allowlist or port takes effect
// immediately at startup, as does a new default set by the administrator.
func effectiveConsoleURL(cfg Config, defaultURL, selected, savedDefault string) string {
	if selected != "" && savedDefault == defaultURL {
		for _, name := range cfg.AllowedHosts {
			if consoleHTTPSOrigin(cfg.Listen, name) == selected {
				return selected
			}
		}
	}
	return defaultURL
}

// consoleURL is the address of the console this process uses. An address chosen
// with the older setting applies until the server settings name another one.
func (a *App) consoleURL(ctx context.Context, defaultURL string) (string, error) {
	selected, savedDefault, err := store.GetServerConsoleAddress(ctx, a.Platform.DB.SQL())
	if err != nil || slices.ContainsFunc(a.settingsResets, func(o serversettings.Order) bool { return o.Key == "public_url" }) {
		return defaultURL, err
	}
	return effectiveConsoleURL(a.Config, defaultURL, selected, savedDefault), nil
}

func (a *App) agentConsoleOptions(ctx context.Context) []string {
	var options []string
	for _, name := range a.ConsoleNames(ctx) {
		switch name.Certificate {
		case httpapi.NameConfigured, httpapi.NameInternalCA, httpapi.NameManaged:
			if origin := consoleHTTPSOrigin(a.Config.Listen, name.Name); origin != "" {
				options = append(options, origin)
			}
		}
	}
	return options
}
