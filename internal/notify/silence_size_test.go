package notify

import (
	"testing"
	"time"
)

// Everything about 2,000 computers fits into one message of its kind.
func TestTwoThousandSilentComputers(t *testing.T) {
	t.Parallel()
	f := newFleet(t, 2000)
	f.pass(5 * time.Second)
	f.stop(0, 2000)
	f.clk.Advance(5*time.Minute - 5*time.Second)
	f.sweep(5 * time.Second)
	f.clk.Advance(silenceHeld)
	f.pass(10 * time.Second)
	f.want("Failure: 2000 computers do not contact VERNIMP")
	f.clk.Advance(2 * time.Hour)
	f.pass(10 * time.Second)
	f.want("Failure: 2000 computers do not contact VERNIMP", "Still open: 2000 computers do not contact VERNIMP")
	f.start(0, 2000)
	f.sweep(5 * time.Second)
	f.clk.Advance(returnHeld)
	f.pass(10 * time.Second)
	f.want("Failure: 2000 computers do not contact VERNIMP", "Still open: 2000 computers do not contact VERNIMP", "Resolved: 2000 computers contact VERNIMP again")
}
