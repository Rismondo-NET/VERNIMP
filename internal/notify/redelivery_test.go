package notify

import (
	"strings"
	"testing"
)

func TestAFailedDeliverySaysWhatHappensNext(t *testing.T) {
	s, _, _ := routingFixture(t)
	for _, tt := range []struct{ state, reason, severity, event string }{
		{"scheduled", "", "warning", ""},
		{"exhausted", "", "error", Failure},
		{"held", "approval", "error", Failure},
	} {
		m, err := s.alert(t.Context(), s.db.SQL(), "consumer", "target", "deploy_failed:b", map[string]any{"redelivery": tt.state, "redeliveryReason": tt.reason,
			"severity": tt.severity, "next_attempt_at": "2026-12-14T10:00:00Z", "served_until": "2026-12-20T10:00:00Z", "deployment": "dep_1"})
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"scheduled": "scheduled another attempt", "exhausted": "Deliver again", "held": "review delivery"}
		if !strings.Contains(m.NextAction, want[tt.state]) || m.Cause.Severity != tt.severity || tt.event != "" && m.Event != tt.event {
			t.Errorf("%s: %+v %+v", tt.state, m, m.Cause)
		}
		if m.Cause.Evidence["next_attempt_at"] != "2026-12-14T10:00:00Z" || m.Cause.Evidence["served_until"] != "2026-12-20T10:00:00Z" {
			t.Errorf("times: %v", m.Cause.Evidence)
		}
	}
	// A later event without this evidence keeps the general advice.
	m, err := s.alert(t.Context(), s.db.SQL(), "consumer", "target", "deploy_failed:b", map[string]any{})
	if err != nil || m.NextAction != nextDelivery {
		t.Errorf("%q %v", m.NextAction, err)
	}
}
