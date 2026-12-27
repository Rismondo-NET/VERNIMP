package notify

import (
	"testing"
	"time"
)

func TestAlertRetryAfterClockCorrection(t *testing.T) {
	s, clk, rec := routingFixture(t)
	ctx := t.Context()
	rec.result = Result{}.failed(Retrying, "test", "test_retry", "Try later.")
	_, err := s.SaveRule(ctx, "admin", "", routingInput())
	checkRouting(t, err)
	checkRouting(t, s.aud.RaiseAlert(ctx, s.db.SQL(), "certificate", "a", "issuance_failed", "test"))
	checkRouting(t, s.Tick(ctx))
	rows, err := s.Outbox(ctx, 10)
	checkRouting(t, err)
	wait := rows[0].NextAt.Sub(clk.Now())
	clk.StepBack(8 * time.Hour)
	checkRouting(t, s.Tick(ctx))
	clk.Advance(wait - time.Second)
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 1 {
		t.Fatal("the correction spent the retry budget")
	}
	clk.Advance(2 * time.Second)
	checkRouting(t, s.Tick(ctx))
	if len(rec.messages) != 2 || rec.messages[0].ID != rec.messages[1].ID {
		t.Fatal("the pending notification did not resume on the corrected clock")
	}
}
