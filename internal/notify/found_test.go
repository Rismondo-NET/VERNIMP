package notify

import (
	"fmt"
	"strings"
	"testing"
)

func found(i int) (fingerprint string, evidence map[string]any) {
	return fmt.Sprintf("%064x", i+1), map[string]any{"certificateName": fmt.Sprintf("device-%02d.example.test", i), "expires_at": "2026-01-09T08:00:00Z", "checked_at": "2025-12-31T09:00:00Z",
		"ended": false, "places": "192.0.2.1:443, 192.0.2.2:443 and 7 more", "count": 9, "others": 0, "sighting": fmt.Sprintf("sight_%d", i)}
}

func TestFoundCertificateMessage(t *testing.T) {
	s, _, rec := routingFixture(t)
	s.publicURL = "https://console.example.test"
	ctx := t.Context()
	_, err := s.SaveRule(ctx, "admin", "", RuleInput{Name: "All", ChannelIDs: []string{"relay"}, Events: []string{Warning, Resolved}, InstallationWide: true, Delivery: Immediately})
	checkRouting(t, err)
	raise := func(i int) {
		t.Helper()
		fingerprint, evidence := found(i)
		checkRouting(t, s.aud.RaiseAlertEpisode(ctx, s.db.SQL(), "found_certificate", fingerprint, "found_expiring", "excluded", evidence))
	}
	raise(0)
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 1 {
		t.Fatalf("%d messages", len(rec.messages))
	}
	text := rec.messages[0].Subject + "\n" + rec.messages[0].plainText()
	for _, want := range []string{"Warning: device-00.example.test", "Found certificate expires soon", "ends on 9 January 2026, 08:00 UTC", "At the last checks, up to 31 December 2025, 09:00 UTC, it was served at 192.0.2.1:443, 192.0.2.2:443 and 7 more.",
		"VERNIMP does not manage it.", "choose Handled elsewhere", "https://console.example.test/#discovery/sightings/sight_0"} {
		if !strings.Contains(text, want) {
			t.Errorf("the message does not contain %q:\n%s", want, text)
		}
	}
	// The closing still names it, although nothing says what it was any more.
	rec.messages = nil
	fingerprint, _ := found(0)
	checkRouting(t, s.aud.CloseAlert(ctx, s.db.SQL(), "found_certificate", fingerprint, "found_expiring"))
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 1 || rec.messages[0].Subject != "Resolved: device-00.example.test" || !strings.HasSuffix(rec.messages[0].URL, "/sight_0") {
		t.Fatalf("closing: %+v", rec.messages)
	}
	// Many at once are one message.
	rec.messages = nil
	for i := range 40 {
		raise(i + 1)
	}
	for range 3 {
		checkRouting(t, s.Tick(ctx))
	}
	if len(rec.messages) != 1 || rec.messages[0].Subject != "Warning: 40 found certificates" || !strings.Contains(rec.messages[0].plainText(), "device-40.example.test") {
		t.Fatalf("%d messages: %+v", len(rec.messages), rec.messages)
	}
}
