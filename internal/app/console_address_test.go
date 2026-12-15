package app

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestServerConsoleAddressRechecksInstallationAtStartup(t *testing.T) {
	t.Parallel()
	const root = "https://proxy.lab.test"
	const selected = "https://console.lab.test:8443"
	cfg := Config{Listen: "127.0.0.1:8443", AllowedHosts: []string{"127.0.0.1", "CONSOLE.lab.test", "fd00::7", "127.1", "\u212a.lab.test"}}
	for _, origin := range []string{selected, "https://[fd00::7]:8443"} {
		if got := effectiveConsoleURL(cfg, root, origin, root); got != origin {
			t.Errorf("ignored configured origin %q, got %q", origin, got)
		}
	}
	for _, origin := range []string{
		"", "https://unlisted.lab.test:8443", "https://k.lab.test:8443", "https://console.lab.test:443", "https://console.lab.test",
		"https://127.1:8443", "https://127.0.0.1:8443", "http://console.lab.test:8443", "https://user@console.lab.test:8443",
		selected + "/path", selected + "#a", selected + "?a", selected + "@elsewhere.test", selected + "\r\n",
	} {
		if got := effectiveConsoleURL(cfg, root, origin, root); got != root {
			t.Errorf("activated an unapproved origin %q", got)
		}
	}
	if got := effectiveConsoleURL(cfg, root, selected, ""); got != root {
		t.Errorf("a changed installation default was ignored, got %q", got)
	}
	cfg.AllowedHosts = []string{"127.0.0.1"}
	if got := effectiveConsoleURL(cfg, "", selected, ""); got != "" {
		t.Errorf("kept a removed console name %q", got)
	}
}

func TestServerConsoleAddressReachesServicesWithoutChangingRootConfig(t *testing.T) {
	t.Parallel()
	const root = "https://proxy.lab.test"
	const selected = "https://console.lab.test:8443"
	s := newInitializedSite(t)
	s.cfg.Listen = "127.0.0.1:8443"
	s.cfg.PublicURL = root + "/"
	a := s.open()
	if _, err := store.SetServerConsoleAddress(t.Context(), a.DB.SQL(), selected, root); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	// No listener certificate has been loaded yet. The registered callback
	// and links must already reflect the committed identity.
	a = s.open()
	defer a.Close()
	if a.Config.PublicURL != s.cfg.PublicURL || a.Service.ConsoleDefaultURL != root {
		t.Error("overwrote the installation default")
	}
	if a.API.PublicURL != selected || a.Service.ConsolePublicURL != selected || a.Service.AgentConsoleURL(t.Context()) != selected ||
		a.API.SignIn.RedirectURI != selected+authn.SignInCallbackPath || a.Service.IssuingCA.PublicationOrigin != "http://console.lab.test:8443" {
		t.Error("the services disagree about the saved address")
	}
	if err := a.Audit.RaiseAlert(t.Context(), a.DB.SQL(), "system", "test", "test_link", "test notification"); err != nil {
		t.Fatal(err)
	}
	var link string
	if err := a.DB.SQL().QueryRowContext(t.Context(), `SELECT json_extract(payload,'$.url') FROM notification_alert_state WHERE condition='test_link'`).Scan(&link); err != nil || link != selected+"/#alerts" {
		t.Errorf("notification link %q, error %v", link, err)
	}
}
