package app

import (
	"slices"
	"testing"
)

func TestAgentConsoleHostIsUnambiguousInABrowser(t *testing.T) {
	t.Parallel()
	for _, host := range []string{"console.example.test", "console", siteIPv4().String(), "fd00::7", "service-1.lab"} {
		if !agentConsoleHost(host) {
			t.Errorf("refused %q", host)
		}
	}
	for _, host := range []string{
		"localhost", "browser.localhost", "127.0.0.1", "::1", "0.0.0.0", "::", "169.254.169.254",
		"::ffff:127.0.0.1", "[fd00::1]", "fd00::1%net0", "127.1", "010.0.0.1", "0x7f.1",
		"2130706433", "0x7f000001", "127.0.0.0x1", "192.0.2.256", "console.00", "console.0x",
		"console.test:443", "console@other.test", "console.test.", "console.test?x", "console.test#x",
		"console.test/other", "console.test\\other", "console%2etest", "*.test", "user:pass@console.test",
	} {
		if agentConsoleHost(host) {
			t.Errorf("offered %q", host)
		}
	}
}

func TestAgentConsoleOptionsUseCoveredNamesAndConsolePort(t *testing.T) {
	t.Parallel()
	s := newSeededSite(t)
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "fd00::7")
	s.mustInit()
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "uncovered.example.test")
	a := s.open()
	defer a.Close()
	ensure(t, a)
	for listen, want := range map[string][]string{
		"[fd00::7]:443": {"https://console.lab.test", "https://" + siteIPv4().String(), "https://[fd00::7]"},
		":8443":         {"https://console.lab.test:8443", "https://" + siteIPv4().String() + ":8443", "https://[fd00::7]:8443"},
		"":              nil, ":0": nil, ":65536": nil, ":https": nil,
	} {
		a.Config.Listen = listen
		if got := a.agentConsoleOptions(t.Context()); !slices.Equal(got, want) {
			t.Errorf("listen %q offered %v, want %v", listen, got, want)
		}
	}
	a.Config.Listen = ":443"
	s.clk.Set(current(t, a).NotAfter)
	if got := a.agentConsoleOptions(t.Context()); len(got) != 0 {
		t.Errorf("offered expired names %v", got)
	}
}
