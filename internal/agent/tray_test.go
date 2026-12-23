package agent

import (
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestTrayPageGuidance(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	s := Status{Condition: "connected", Hostname: "win.lab.example", Mode: "inspect", LastContact: now}
	v := describeTray(s, now)
	overview := v.content(statusOverview, "", false)
	if !strings.Contains(overview.summary, "can’t change them") || overview.rows != [4][2]string{v.rows[0], v.rows[2], v.rows[3]} || overview != v.content(statusOverview, "https://console.lab.example", true) {
		t.Fatal("status should say what the access allows, then host, access and contact regardless of console setup")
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
	if stale.content(statusConnection, "", false).rows[1][0] != "Last known access" {
		t.Fatal("stale status should label last known access")
	}
}

func TestTrayStatusUsesDistinctShapesAndWords(t *testing.T) {
	t.Parallel()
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
		{Status{Condition: "clock_wrong", ClockOffset: -7200, LastContact: now.Add(-16 * time.Minute)}, trayAttention, "The clock of this computer is 2 hours behind the server’s."},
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
	t.Parallel()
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

func TestTrayRequestPageWithCode(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	v := describeTray(Status{Condition: "connected", Hostname: "win.lab.example", Mode: "inspect", LastContact: now}, now)
	plain := v.content(statusRequests, "https://console.lab.example", true)
	if plain != v.contentWithCode(statusRequests, "https://console.lab.example", true, "", "") || plain.rows[1][1] != "Your VERNIMP account" {
		t.Fatal("the request page changed for servers without request codes")
	}
	if !strings.Contains(plain.summary, "Sign in to VERNIMP") || !strings.Contains(plain.summary, "No request code") {
		t.Fatalf("request page without a code: %+v", plain)
	}
	got := v.contentWithCode(statusRequests, "https://console.lab.example", true, "ABCDE FGHJK", "Up to 9 minutes")
	if got.rows[0] != v.rows[0] || got.rows[1] != [2]string{"Request code", "ABCDE FGHJK"} || got.rows[2] != [2]string{"Valid for", "Up to 9 minutes, one use"} ||
		got.rows[3] != [2]string{"Already sent?", "Ask an administrator"} ||
		!strings.Contains(got.summary, "shows this host") || !strings.Contains(got.summary, "An administrator decides") {
		t.Fatalf("request page with code: %+v", got)
	}
	if got := v.contentWithCode(statusRequests, "https://console.lab.example", false, "ABCDE FGHJK", "Up to 9 minutes"); got.rows[1][1] == "ABCDE FGHJK" {
		t.Fatal("code shown although the host cannot request")
	}
	for _, page := range []int{statusOverview, statusConnection, statusSystem} {
		if v.contentWithCode(page, "https://console.lab.example", true, "ABCDE FGHJK", "Up to 9 minutes") != v.content(page, "https://console.lab.example", true) {
			t.Fatalf("code leaked onto page %d", page)
		}
	}
}

// The code by itself cannot look up a decision. The fallback must not
// promise issuance, approval or a retry.
func TestTrayRequestPageMakesNoPromisesItCannotKeep(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	v := describeTray(Status{Condition: "connected", Hostname: "win.lab.example", Mode: "inspect", LastContact: now}, now)
	pages := []statusContent{
		v.contentWithCode(statusRequests, "", false, "", ""),
		v.contentWithCode(statusRequests, "https://console.lab.example", false, "", ""),
		v.contentWithCode(statusRequests, "https://console.lab.example", true, "", ""),
		v.contentWithCode(statusRequests, "https://console.lab.example", true, "ABCDE FGHJK", "Up to 1 minute"),
	}
	texts := []string{requestCodeDialog("win.lab.example", "ABCDE FGHJK", "Up to 9 minutes")}
	for _, page := range pages {
		texts = append(texts, page.summary)
		for _, row := range page.rows {
			texts = append(texts, row[0]+" "+row[1])
		}
	}
	for _, text := range texts {
		lower := strings.ToLower(text)
		for _, promise := range []string{"track", "will be issued", "will be approved", "will be installed", "try again", "get a fresh code", "we "} {
			if strings.Contains(lower, promise) {
				t.Errorf("%q promises %q", text, promise)
			}
		}
	}
	dialog := texts[0]
	for _, want := range []string{"Request code for win.lab.example: ABCDE FGHJK", "shows win.lab.example", "works once, for up to 9 minutes",
		"installs nothing", "already waiting or was declined, ask an administrator", requestCodeLag} {
		if !strings.Contains(dialog, want) {
			t.Errorf("fallback dialog is missing %q: %q", want, dialog)
		}
	}
}
