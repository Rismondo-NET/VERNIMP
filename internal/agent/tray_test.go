package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

// trayRow returns the value of a row, or "" if the page has no such row.
func trayRow(c statusContent, label string) string {
	for _, row := range c.rows {
		if row[0] == label {
			return row[1]
		}
	}
	return ""
}

func TestTrayPageGuidance(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	s := Status{Condition: "connected", Hostname: "win.lab.example", Server: "vernimp.lab.example:8444", Version: "0.1.19", Mode: "inspect", UpdatePolicy: "automatic", LastContact: now}
	v := describeTray(s, "0.1.19", now)
	c := v.statusPage()
	for label, want := range map[string]string{"Computer": s.Hostname, "Server": s.Server, "Access": "not change them", "Last contact": trayTime(now), "Version": "0.1.19, updates by itself"} {
		if !strings.Contains(trayRow(c, label), want) {
			t.Errorf("%s = %q, want %q", label, trayRow(c, label), want)
		}
	}
	if c.state != "Connected" || c.tone != toneSuccess || trayRow(c, "Tray version") != "" {
		t.Fatalf("status page: %+v", c)
	}
	// Without an address the page says who can set it, and where.
	if !strings.Contains(trayRow(c, "Console address"), "Settings, Console address") {
		t.Fatal("status should show how to enable console links")
	}
	s.ConsoleURL = "https://console.lab.example"
	if got := trayRow(describeTray(s, "0.1.19", now).statusPage(), "Console address"); got != s.ConsoleURL {
		t.Fatalf("a person can’t check the address before opening it: %q", got)
	}
	if got := trayRow(describeTray(s, "0.1.18", now).statusPage(), "Tray version"); !strings.Contains(got, "0.1.18") || !strings.Contains(got, "differs") {
		t.Fatalf("tray and service versions differ, but the page says %q", got)
	}
	for policy, want := range map[string]string{"off": "updates are off", "manual": "an administrator starts updates"} {
		s.UpdatePolicy = policy
		if got := trayRow(describeTray(s, "", now).statusPage(), "Version"); !strings.Contains(got, want) {
			t.Errorf("policy %s: %q", policy, got)
		}
	}
	stale := describeTray(s, "", now.Add(16*time.Minute))
	if got := stale.statusPage(); got.state != "Not connected" || !strings.Contains(got.summary, trayTime(now)) || !strings.Contains(got.summary, s.Server) {
		t.Fatalf("stale status should say since when and to where: %+v", got)
	}
	if got := stale.statusPage(); trayRow(got, "Last known access") == "" || trayRow(got, "Access") != "" {
		t.Fatal("stale status should label last known access")
	}
}

// A bad state says what happened, that certificates stay in use where that is
// in doubt, and the one next step. The agent's own recovery needs no button.
func TestTrayBadStatesSayWhatHelps(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	const still = "Certificates stay in use"
	for _, tt := range []struct {
		status Status
		state  string
		tone   trayTone
		way    trayWay
		want   []string
	}{
		{Status{Condition: conditionReading}, "Reading the status", toneWaiting, wayNone, nil},
		{Status{Condition: conditionStopped}, "Service stopped", toneRefused, wayServices, []string{still, "Start “VERNIMP Agent”"}},
		{Status{Condition: conditionSilent}, "No answer from the service", toneRefused, wayServices, []string{still, "restart “VERNIMP Agent”"}},
		{Status{Condition: conditionUnknown}, "No answer from the service", toneRefused, wayServices, []string{still, "can’t tell whether", "check “VERNIMP Agent”"}},
		{Status{Condition: "connecting"}, "Connecting", toneWaiting, wayNone, []string{still}},
		{Status{Condition: "connected"}, "Not connected", toneWaiting, wayNone, []string{"keeps trying"}},
		{Status{Condition: "connected", LastContact: now.Add(-16 * time.Minute)}, "Not connected", toneWaiting, wayNone, []string{still, "keeps trying"}},
		{Status{Condition: "clock_wrong", ClockOffset: 7200, LastContact: now.Add(-time.Hour)}, "Needs attention", toneRefused, wayNone, []string{still, "2 hours ahead", "Correct the time"}},
		{Status{Condition: "local_hold", LastContact: now}, "Needs attention", toneRefused, wayConsole, []string{still, "Check the delivery"}},
		{Status{Condition: "operation_refused", LastContact: now}, "Needs attention", toneRefused, wayConsole, []string{still, "Check the delivery"}},
		{Status{Condition: "identity_expiring", LastContact: now}, "Needs attention", toneRefused, wayConsole, []string{"still works", "under Agents"}},
		{Status{Condition: "identity_expired", LastContact: now}, "Needs attention", toneRefused, wayConsole, []string{still, "under Agents"}},
		{Status{Condition: "authentication_refused", LastContact: now}, "Needs attention", toneRefused, wayConsole, []string{still, "under Agents"}},
		{Status{Condition: "server_hold", LastContact: now}, "Needs attention", toneRefused, wayConsole, []string{still, "under Agents"}},
		{Status{Condition: "update_failed", LastContact: now}, "Needs attention", toneRefused, wayConsole, []string{"keeps working", "under Agents"}},
		{Status{Condition: "pending_enrolment"}, "Waiting for approval", toneWaiting, wayConsole, []string{"An administrator", "under Agents"}},
		{Status{Condition: "installing"}, "Installing", toneWaiting, wayNone, []string{"by itself"}},
		{Status{Condition: "updating_agent", LastContact: now}, "Updating", toneWaiting, wayNone, []string{still, "by itself"}},
		{Status{Condition: "a_state_of_a_later_service", LastContact: now}, "Not connected", toneWaiting, wayNone, []string{still}},
	} {
		v := describeTray(tt.status, "", now)
		if v.state != tt.state || v.tone != tt.tone || v.way != tt.way || v.summary == "" {
			t.Errorf("%s: %q, tone %d, way %d: %q", tt.status.Condition, v.state, v.tone, v.way, v.summary)
		}
		for _, want := range tt.want {
			if !strings.Contains(v.summary, want) {
				t.Errorf("%s: %q lacks %q", tt.status.Condition, v.summary, want)
			}
		}
	}
}

func TestTrayCertificatesPageExplainsThePrompt(t *testing.T) {
	t.Parallel()
	c := certificatesPage()
	if text := c.summary + " " + c.note; !strings.Contains(text, "Windows asks for an administrator, because") || !strings.Contains(text, "Nothing is changed or sent") {
		t.Fatalf("the reason has to stand before the prompt: %q", text)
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
		{Status{Condition: "connected", Mode: "deliver", LastContact: now}, trayDelivery, "VERNIMP can deliver certificates"},
		{Status{Condition: "connected", Mode: "inspect", LastContact: now}, trayInspect, "not change them"},
		{Status{Condition: "connected", LastContact: now}, trayInspect, "Access: Not known yet"},
		{Status{Condition: "connected", Mode: "deliver", LastContact: now.Add(-16 * time.Minute)}, trayOffline, "No contact since"},
		{Status{Condition: "clock_wrong", ClockOffset: -7200, LastContact: now.Add(-16 * time.Minute)}, trayAttention, "The clock of this computer is 2 hours behind the server’s."},
		{Status{Condition: "local_hold", LastContact: now}, trayAttention, "A delivery to this computer is on hold"},
		{Status{Condition: "operation_refused", LastContact: now}, trayAttention, "this computer did not allow it"},
		{Status{Condition: "identity_expiring", LastContact: now}, trayAttention, "The proof of identity of this agent expires soon"},
		{Status{Condition: "status_unavailable"}, trayAttention, "does not answer"},
	}
	for _, tt := range cases {
		got := describeTray(tt.status, "", now)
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
	view := describeTray(s, "", now)
	if len(utf16.Encode([]rune(view.tooltip))) >= 128 {
		t.Fatalf("tooltip exceeds NOTIFYICONDATA: %q", view.tooltip)
	}
	for _, field := range []string{"Connected", "Computer: ", "Server: ", "Contact: ", "Version: ", "can deliver"} {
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

func TestTrayBrowserPageWithCode(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	v := describeTray(Status{Condition: "connected", Hostname: "win.lab.example", Mode: "inspect", LastContact: now}, "", now)
	plain := v.browserPage("", "")
	if plain.rows[1][1] != "Your VERNIMP account" || !strings.Contains(plain.summary, "Sign in to VERNIMP") || !strings.Contains(plain.summary, "No request code") {
		t.Fatalf("request page without a code: %+v", plain)
	}
	got := v.browserPage("ABCDE FGHJK", "Up to 9 minutes")
	if got.rows[0] != v.rows[0] || got.rows[1] != [2]string{"Request code", "ABCDE FGHJK"} || got.rows[2] != [2]string{"Valid for", "Up to 9 minutes, one use"} ||
		got.rows[3] != [2]string{"Already sent?", "Ask an administrator"} ||
		!strings.Contains(got.summary, "shows this computer") || !strings.Contains(got.summary, "An administrator decides") {
		t.Fatalf("request page with code: %+v", got)
	}
	for _, page := range []statusContent{v.statusPage(), certificatesPage()} {
		if strings.Contains(fmt.Sprint(page), "ABCDE") {
			t.Fatalf("code leaked onto %s", page.title)
		}
	}
}

// The code by itself cannot look up a decision. The fallback must not
// promise issuance, approval or a retry.
func TestTrayRequestPageMakesNoPromisesItCannotKeep(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	v := describeTray(Status{Condition: "connected", Hostname: "win.lab.example", Mode: "inspect", LastContact: now}, "", now)
	pages := []statusContent{v.browserPage("", ""), v.browserPage("ABCDE FGHJK", "Up to 1 minute")}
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

// Without a service answer the tray makes no claims about contact or consent.
func TestTraySilentServiceClaimsNothing(t *testing.T) {
	now := time.Date(2026, 12, 15, 9, 42, 0, 0, time.UTC)
	for _, condition := range []string{conditionReading, conditionStopped, conditionSilent, conditionUnknown} {
		v := describeTray(Status{Hostname: "win-app-01.lab.example", Condition: condition}, "0.1.35", now)
		if v.rows[0] != [2]string{"Computer", "win-app-01.lab.example"} || v.rows[1] != [2]string{consentLabel, "Unknown"} || v.rows[2][0] != "" {
			t.Errorf("%s: %q", condition, v.rows)
		}
		if strings.Contains(v.tooltip+v.detail, "None yet") {
			t.Errorf("%s claims that there never was a contact: %q", condition, v.tooltip)
		}
	}
}

// The address that the tray opens is on the page before it is used, and no
// warning takes the place of another.
func TestTrayStatusShowsEveryWarningAtOnce(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 15, 9, 42, 0, 0, time.UTC)
	s := Status{Hostname: "win-app-01.lab.example", Server: "vernimp.lab.example:8444", Version: "0.1.36", Condition: "local_hold",
		Mode: modeDeliver, LastContact: now, LdapsSetup: "intent"}
	for address, want := range map[string]string{
		"":                                "Not set. ",
		"file:///c:/tools":                "Can’t be used. ",
		"https://console.lab.example":     "https://console.lab.example",
		"https://console.lab.example:444": "https://console.lab.example:444",
	} {
		s.ConsoleURL = address
		v := describeTray(s, "0.1.35", now)
		var names []string
		for _, row := range v.rows {
			names = append(names, row[0])
			if row[0] == "Console address" && !strings.HasPrefix(row[1], want) {
				t.Errorf("%q reads %q", address, row[1])
			}
		}
		if got := strings.Join(names, ", "); got != "Computer, Last known access, Server, Console address, Last contact, Version, Tray version, Updates wait, Certificate requests to AD CS" {
			t.Errorf("rows: %s", got)
		}
	}
}
