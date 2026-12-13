package agent

import (
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestTrayPageGuidance(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	s := Status{Condition: "connected", Hostname: "win.lab.example", Mode: "inspect", LastContact: now}
	v := describeTray(s, now)
	overview := v.content(statusOverview, "", false)
	if overview.summary != "Inspect only" || overview.rows != [4][2]string{v.rows[0], v.rows[3]} || overview != v.content(statusOverview, "https://console.lab.example", true) {
		t.Fatal("status should show the mode once, host and contact regardless of console setup")
	}
	if got := v.content(statusConnection, "", false); !strings.Contains(got.summary, "Settings → Console address") || got.rows[2] != v.rows[1] {
		t.Fatal("connection should show the worker and how to enable console links")
	}
	v.trayVersion = "0.1.18"
	v.rows[4][1] = "0.1.19"
	if system := v.content(statusSystem, "", false); system.rows[1][1] != "0.1.18" || !strings.Contains(system.summary, "versions differ") || !strings.Contains(system.summary, "automatically") {
		t.Fatal("tray and service update mismatch should be visible even without a console URL")
	}
	got := v.content(statusRequests, "https://console.lab.example", false)
	if !strings.Contains(got.summary, "enrolled host") || got.rows[0][1] != s.Hostname {
		t.Fatal("request page needs a hostname and a reason when the action is unavailable")
	}
	stale := describeTray(s, now.Add(16*time.Minute))
	if got := stale.content(statusOverview, "", false); got.title != "Disconnected" || got.summary != stale.summary {
		t.Fatal("stale status should explain why a host is disconnected")
	}
	if stale.content(statusConnection, "", false).rows[1][0] != "Last access mode" {
		t.Fatal("stale status should label last known access")
	}
}

func TestTrayStatusUsesDistinctShapesAndWords(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		status Status
		glyph  trayGlyph
		text   string
	}{
		{Status{Condition: "connected", Mode: "deliver", LastContact: now}, trayDelivery, "Delivery allowed"},
		{Status{Condition: "connected", Mode: "inspect", LastContact: now}, trayInspect, "Inspect only"},
		{Status{Condition: "connected", LastContact: now}, trayInspect, "Mode unavailable"},
		{Status{Condition: "connected", Mode: "deliver", LastContact: now.Add(-16 * time.Minute)}, trayOffline, "Contact is overdue"},
		{Status{Condition: "local_hold", LastContact: now}, trayAttention, "A binding is on hold"},
		{Status{Condition: "operation_refused", LastContact: now}, trayAttention, "The agent refused an operation"},
		{Status{Condition: "identity_expiring", LastContact: now}, trayAttention, "The host identity expires soon"},
		{Status{Condition: "status_unavailable"}, trayOffline, "Service status is unavailable"},
	}
	for _, tt := range cases {
		got := describeTray(tt.status, now)
		if got.glyph != tt.glyph || !strings.Contains(got.detail, tt.text) {
			t.Errorf("%+v => %+v, want glyph %v and text %q", tt.status, got, tt.glyph, tt.text)
		}
	}
}

func TestTrayTooltipFitsShellAndDetailsKeepFullValues(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	s := Status{Hostname: strings.Repeat("long-host.", 22) + "lab", Server: strings.Repeat("worker.", 21) + "lab:8444",
		Version: "0.0.0-development.abcd1234", Condition: "connected", Mode: "deliver", LastContact: now}
	view := describeTray(s, now)
	if len(utf16.Encode([]rune(view.tooltip))) >= 128 {
		t.Fatalf("tooltip exceeds NOTIFYICONDATA: %q", view.tooltip)
	}
	for _, field := range []string{"Host: ", "Server: ", "Contact: ", "Agent: ", "Delivery"} {
		if !strings.Contains(view.tooltip, field) {
			t.Errorf("tooltip is missing %q: %q", field, view.tooltip)
		}
	}
	for _, field := range []string{s.Hostname, s.Server, s.Version} {
		if !strings.Contains(view.detail, field) {
			t.Errorf("detail is missing %q", field)
		}
	}
}
