package httpapi

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestLocalExpiryWarningPresentation(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct{ condition, title string }{
		{"delivery_window_invalid", "Invalid maintenance window"},
		{"delivery_window_expiry:binding", "Maintenance window opens too late"},
		{"live_stale:binding", "Endpoint check out of date"},
		{"live_expiring:binding", "Served certificate near expiry"},
	} {
		a := store.Alert{ObjectType: "consumer", ObjectID: "consumer", Condition: tc.condition, Message: "Local observation"}
		view, severity, title := s.alertCause(t.Context(), nil, a)
		if view == nil || severity != "warning" || view.Severity != "warning" || title != tc.title || view.Summary != a.Message {
			t.Fatalf("%s: %+v %q %q", tc.condition, view, severity, title)
		}
		if tc.condition != "delivery_window_invalid" && view.Evidence["bindingId"] != "binding" {
			t.Fatal(view.Evidence)
		}
	}
}
