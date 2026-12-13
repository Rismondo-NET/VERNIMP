package e2e_test

import (
	"strings"
	"testing"
	"time"
)

func TestApprovalAheadFollowsConsumerPauseAndResume(t *testing.T) {
	w := productionWorld(t, options{})
	w.ca.DisableARI()
	w.standingFor(w.admin(), 0, nil, "renew")
	issueForApprovalParking(w)
	at, _ := renewalAt(w)
	w.clk.Set(at.Add(-time.Hour))
	scheduleRenewal(w)
	first := renewalAlert(w, "approval_due")
	if first == nil || !strings.Contains(first["message"].(string), w.bindingID) {
		t.Fatal("expected advance notice for the uncovered delivery")
	}

	// Both changes happen inside the scheduler's normal recheck delay. Even
	// a paused consumer must still be watched so resuming it wakes the notice.
	c := w.admin()
	for _, paused := range []bool{true, false} {
		c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": paused})
		w.clk.Advance(time.Second)
		scheduleRenewal(w)
		_, cert := renewalAt(w)
		alert := renewalAlert(w, "approval_due")
		if paused {
			w.expect(cert, "approvalNeededBy", nil)
			if alert != nil {
				t.Fatal("delivery notice remained open for a paused consumer")
			}
		} else {
			w.expect(cert, "approvalNeededBy", at.Format(time.RFC3339Nano))
			w.expect(cert, "approvalGap", "deliver")
			w.expect(alert, "id", first["id"])
			w.expect(alert, "title", "Automatic delivery needs approval")
		}
	}
	if w.versionCount() != 1 || w.hasDeployment() {
		t.Fatal("rechecking the notice should not renew or admit an unapproved delivery")
	}
}
