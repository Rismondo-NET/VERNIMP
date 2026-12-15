package agent

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestDiagnosticsLinkCarriesOnlyAnExactHostHint(t *testing.T) {
	t.Parallel()
	s := Status{ConsoleURL: "https://console.example.test:8443/", Hostname: "DC01.example.test", Server: "private"}
	if link, err := diagnosticsURL(s); err != nil || link != "https://console.example.test:8443/#hosts?diagnostics=DC01.example.test" {
		t.Fatal(link, err)
	}
	for _, bad := range []Status{{Hostname: "dc", ConsoleURL: "http://example.test"}, {Hostname: "dc&op=inspect", ConsoleURL: s.ConsoleURL}, {Hostname: "dc", ConsoleURL: "https://example.test/?x=1"}, {ConsoleURL: s.ConsoleURL}} {
		if link, err := diagnosticsURL(bad); err == nil || link != "" {
			t.Fatal("unsafe link")
		}
	}
}

func TestLeaseUsesOnlyTheModeFromItsPoll(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	modes := []string{"deliver", "inspect", "", "deliver, inspect"}
	var sent []string
	poll := 0
	l := NewLoop(c, func(req Request, _ time.Duration) (Reply, error) {
		switch req.Action {
		case "poll":
			mode := modes[poll]
			poll++
			return Reply{Status: 200, Mode: mode, LeaseSeconds: 120}, nil
		case "execute":
			sent = append(sent, req.Mode)
		}
		return Reply{}, nil
	}, "0.0.0-dev", Reply{LegacyMode: "deliver", Expiry: c.Now().Add(30 * 24 * time.Hour)})
	for range modes {
		if _, err := l.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"deliver", "inspect", "inspect", "inspect"}; !reflect.DeepEqual(sent, want) {
		t.Fatalf("operation modes = %v, want %v", sent, want)
	}
	if s := l.Status(); s.Mode != "" {
		t.Fatalf("invalid server mode shown as current: %+v", s)
	}
}

func TestLegacyModeWaitsForSupportAndRetriesAnUncertainPoll(t *testing.T) {
	t.Parallel()
	c := clock.NewFake(time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC))
	polls := []Reply{{Status: 204}, {Status: 204, Mode: "inspect"}, {Status: 503},
		{Status: 204, Mode: "inspect"}, {Status: 204, Mode: "inspect"}}
	var sent []string
	l := NewLoop(c, func(req Request, _ time.Duration) (Reply, error) {
		if req.Action != "poll" {
			t.Fatalf("unexpected action %q", req.Action)
		}
		out := polls[len(sent)]
		sent = append(sent, req.LegacyMode)
		return out, nil
	}, "0.0.0-dev", Reply{LegacyMode: "deliver", Expiry: c.Now().Add(30 * 24 * time.Hour)})
	for range polls {
		if _, err := l.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"", "", "deliver", "deliver", ""}; !reflect.DeepEqual(sent, want) {
		t.Fatalf("legacy mode in polls = %v, want %v", sent, want)
	}
}

func TestConsoleLinkAcceptsOnlyAnHTTPSOrigin(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"https://console.lab:8443":      "https://console.lab:8443",
		"https://[2001:db8::1]:443/":    "https://[2001:db8::1]:443/",
		"http://host.lab":               "",
		"https://name@host.lab":         "",
		"https://host.lab:99999":        "",
		"https://host.lab/?token=value": "",
		"https://host.lab/path":         "",
		"https://host.lab/#fragment":    "",
		"https://[deadbeef]":            "",
		"https://host.lab\\@elsewhere":  "",
		"https://host.lab\r\nheader":    "",
	}
	for raw, want := range tests {
		if got := consoleOrigin(raw); got != want {
			t.Errorf("consoleOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
}
