package lifecycle

import (
	"testing"
	"time"
)

// The spacing of renewal attempts is a minimum with jitter on top (AGENTS rule
// 2): never shorter than the policy, never more than a quarter longer, the same
// for the same attempt, and different between certificates.
func TestRenewalSpacingIsJitteredAndNeverShorter(t *testing.T) {
	t.Parallel()
	base := 120 * time.Minute
	distinct := map[time.Duration]bool{}
	for i := 0; i < 200; i++ {
		id := "crt_" + time.Duration(i).String()
		d := spaced(base, id, 1)
		if d < base || d >= base+time.Duration(renewalJitter*float64(base)) {
			t.Fatalf("%s waits %v for a spacing of %v", id, d, base)
		}
		if spaced(base, id, 1) != d {
			t.Fatal("the same attempt of the same certificate waits differently when asked again")
		}
		distinct[d] = true
	}
	if len(distinct) < 100 {
		t.Errorf("only %d distinct waits for 200 certificates", len(distinct))
	}
	if spaced(base, "crt_a", 1) == spaced(base, "crt_a", 2) && spaced(base, "crt_a", 2) == spaced(base, "crt_a", 3) {
		t.Error("the attempts of one certificate wait alike")
	}
}
