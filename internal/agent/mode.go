package agent

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const (
	modeInspect = "inspect"
	modeDeliver = "deliver"
)

func consoleMode(value string) string {
	switch value {
	case modeInspect, modeDeliver:
		return value
	default:
		return ""
	}
}

var consoleAuthority = regexp.MustCompile(`\A(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]{1,5})?\z`)

var requestHost = regexp.MustCompile(`\A[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}\z`)

// RequestURL carries a selection hint, never a credential or a worker authorization.
// The signed-in person's team grants decide which consumers they can select.
func RequestURL(status Status) (string, error) {
	origin := consoleOrigin(status.ConsoleURL)
	if origin == "" || !requestHost.MatchString(status.Hostname) {
		return "", errors.New("certificate requests need a reported console address and hostname. Check the agent status")
	}
	return strings.TrimSuffix(origin, "/") + "/#requests?host=" + url.QueryEscape(status.Hostname), nil
}

// diagnosticsURL opens the authenticated host view. The hostname is only a
// selection hint. Opening the link cannot dispatch an inspection.
func diagnosticsURL(status Status) (string, error) {
	origin := consoleOrigin(status.ConsoleURL)
	if origin == "" || !requestHost.MatchString(status.Hostname) {
		return "", errors.New("agent diagnostics need a console address and hostname")
	}
	return strings.TrimSuffix(origin, "/") + "/#hosts?diagnostics=" + url.QueryEscape(status.Hostname), nil
}

// The tray passes only an HTTPS origin to the default browser. In particular,
// a path, userinfo, escapes, or a query never reaches the shell or status pipe.
func consoleOrigin(raw string) string {
	if len(raw) > 512 {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.ForceQuery ||
		u.RawQuery != "" || (u.Path != "" && u.Path != "/") ||
		u.RawPath != "" || u.Fragment != "" || !consoleAuthority.MatchString(u.Host) ||
		(raw != "https://"+u.Host && raw != "https://"+u.Host+"/") {
		return ""
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
	}
	if u.Host[0] == '[' {
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil || !ip.Is6() {
			return ""
		}
	}
	return raw
}
