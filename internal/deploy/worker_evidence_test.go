package deploy

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A refusal names what the host said now. What it said to an earlier attempt,
// about this place or another one of the same delivery, stays out.
func TestRefusedEvidenceLeavesOutEarlierReports(t *testing.T) {
	t.Parallel()
	now := workerchan.BindOutcome{Failed: true, Current: true, FailureReason: workerchan.FailureReason{Reason: "binding_iis_other_changed"}}
	before := workerchan.BindOutcome{Failed: true, FailureReason: workerchan.FailureReason{Reason: "binding_iis_write_held", Also: []string{"binding_iis_other_unverified"}, Held: true}}

	ev := refusedEvidence(1, []workerchan.BindOutcome{now, before})
	if ev["hostReason"] != "binding_iis_other_changed" || ev["held"] != nil || ev["hostAlso"] != nil || ev["reports"] != 1 {
		t.Fatalf("evidence: %v", ev)
	}
	if ev = refusedEvidence(1, []workerchan.BindOutcome{before}); ev["hostReason"] != nil || ev["held"] != nil || ev["hostAlso"] != nil {
		t.Fatalf("an earlier report only: %v", ev)
	}
}
