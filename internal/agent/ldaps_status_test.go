package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The payload's reply names an unfinished first LDAPS setup; the status keeps
// only the phases the payload records, and clears it when a reply says none.
func TestStatusCarriesAnUnfinishedLdapsSetup(t *testing.T) {
	t.Parallel()
	l, _ := testLoop(t,
		replyStep{"poll", Reply{Status: 204, Mode: "deliver", LdapsInitialize: "written"}, 0},
		replyStep{"poll", Reply{Status: 204, Mode: "deliver", LdapsInitialize: "elsewhere"}, 0},
		replyStep{"poll", Reply{Status: 204, Mode: "deliver", LdapsInitialize: "recovering"}, 0},
		replyStep{"poll", Reply{Status: 204, Mode: "deliver"}, 0},
	)
	for _, want := range []string{"written", "", "recovering", ""} {
		if _, err := l.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := l.Status().LdapsSetup; got != want {
			t.Fatalf("ldaps_setup = %q, want %q", got, want)
		}
	}
	if raw := string((Status{}).JSON()); strings.Contains(raw, "ldaps_setup") {
		t.Fatalf("an empty phase is not sent to the tray: %s", raw)
	}
}

// The tray says what waits and where to settle it, and
// why no agent update is fetched.
func TestTrayNamesAnUnfinishedLdapsSetup(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	v := describeTray(Status{Condition: "connected", Mode: "deliver", LastContact: now, LdapsSetup: "intent"}, "", now)
	if v.glyph != trayAttention || v.state != "Needs attention" || !strings.Contains(v.summary, "first LDAPS setup") || !strings.Contains(v.summary, "in VERNIMP") {
		t.Fatalf("tray %+v", v)
	}
	if !strings.Contains(v.summary, "Agent updates wait") {
		t.Fatalf("status page %q", v.summary)
	}
	// A more urgent condition keeps its own words.
	if v := describeTray(Status{Condition: "local_hold", LastContact: now, LdapsSetup: "intent"}, "", now); !strings.Contains(v.summary, "on hold") || !strings.Contains(trayRow(v.statusPage(), "Updates wait"), "LDAPS setup") {
		t.Fatalf("hold %+v", v)
	}
	if v := describeTray(Status{Condition: "connected", Mode: "deliver", LastContact: now}, "", now); v.glyph != trayDelivery {
		t.Fatalf("no setup %+v", v)
	}
}
