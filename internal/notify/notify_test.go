package notify

import (
	"net/mail"
	"testing"
	"time"
)

func TestNotificationLinksToTheConnectionDetail(t *testing.T) {
	t.Parallel()
	s := &Service{publicURL: "https://console.example.test"}
	got := s.link(Object{Type: "connection_profile", ID: "con_123"})
	if want := "https://console.example.test/#consumers/connections/con_123"; got != want {
		t.Errorf("connection link = %q, want %q", got, want)
	}
}

func TestCellMessageHintStaysInFragment(t *testing.T) {
	s := &Service{publicURL: "https://console.example.test"}
	s.SetMessageHint("opaque")
	for kind, route := range map[string]string{"certificate": "certificates/item", "approval": "approvals", "discovery_ct_watch": "discovery/ct-watches/item", "unknown": "alerts"} {
		if got := s.link(Object{Type: kind, ID: "item", Name: "customer"}); got != s.publicURL+"/#"+route+"?linkHint=opaque" {
			t.Errorf("wrong fragment for %s", kind)
		}
	}
}

func TestNotificationRejectsUnsafeHeadersAndConsoleURL(t *testing.T) {
	t.Parallel()
	m := Message{ID: "nmsg_abc", Subject: "Subject\r\nBcc: outsider@example.test"}
	a := &mail.Address{Address: "sender@example.test"}
	if _, err := mailBytes(m, a, []*mail.Address{a}, time.Unix(0, 0)); err == nil {
		t.Fatal("mail accepted a newline in Subject")
	}
	for _, raw := range []string{"http://console.example.test", "https://user:pass@console.example.test", "https://console.example.test/?secret=value", "https://console.example.test/#token"} {
		if url, err := PublicURL(raw); err == nil || url != "" {
			t.Error("unsafe console URL accepted")
		}
	}
	if url, err := PublicURL("https://console.example.test:8443/"); err != nil || url != "https://console.example.test:8443" {
		t.Fatal("valid console URL refused")
	}
}

func TestNotificationCalendarHandlesMonthGapAndRepeat(t *testing.T) {
	t.Parallel()
	sunday, day := 0, 28
	tests := []struct {
		schedule    Schedule
		after, want time.Time
	}{
		{Schedule{Frequency: "weekly", Weekday: &sunday, Hour: 2, TimeZone: "America/New_York"}, time.Date(2028, 3, 12, 1, 0, 0, 0, time.UTC), time.Date(2028, 3, 12, 7, 0, 0, 0, time.UTC)},
		{Schedule{Frequency: "weekly", Weekday: &sunday, Hour: 1, TimeZone: "America/New_York"}, time.Date(2028, 11, 5, 4, 0, 0, 0, time.UTC), time.Date(2028, 11, 5, 5, 0, 0, 0, time.UTC)},
		{Schedule{Frequency: "weekly", Weekday: &sunday, Hour: 1, TimeZone: "America/New_York"}, time.Date(2028, 11, 5, 5, 0, 0, 0, time.UTC), time.Date(2028, 11, 12, 6, 0, 0, 0, time.UTC)},
		{Schedule{Frequency: "monthly", Day: &day, Hour: 18, TimeZone: "Europe/Berlin"}, time.Date(2028, 2, 28, 17, 0, 0, 0, time.UTC), time.Date(2028, 3, 28, 16, 0, 0, 0, time.UTC)},
	}
	for _, c := range tests {
		if got, err := c.schedule.next(c.after); err != nil || !got.Equal(c.want) {
			t.Errorf("after %v: got %v (%v), want %v", c.after, got, err, c.want)
		}
	}
	if err := (Schedule{Frequency: "monthly", Day: &day, Hour: 8, TimeZone: "Local"}).validate(); err == nil {
		t.Fatal("machine-local zone would change across installations")
	}
}
