package httpapi

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The console gives a lost identity the same weight as its notification.
func TestHostIdentityAlertSeverity(t *testing.T) {
	s := &Server{}
	for code, want := range map[string]string{cause.HostIdentityExpiring: "warning", cause.HostIdentityExpired: "error"} {
		view, severity, _ := s.alertCause(t.Context(), nil, store.Alert{ObjectType: "worker_host", ObjectID: "h", Condition: code, Message: "Identity."})
		if severity != want || view.Severity != want {
			t.Errorf("%s: %s and %s, want %s", code, severity, view.Severity, want)
		}
	}
}
