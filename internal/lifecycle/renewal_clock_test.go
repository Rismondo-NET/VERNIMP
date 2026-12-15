package lifecycle

import (
	"fmt"
	"testing"
	"time"
)

const testDay = 24 * time.Hour

var testNotBefore = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

// The renewal invariant, over offsets between the server's clock and the CA's
// and lifetimes from the bounds-cross case to a long one. Whatever the clock
// did, the order is never placed later than the time computed from NotBefore
// and NotAfter alone, never before the CA-dated plan, and, while a fast clock
// has not been seen to be corrected, not before a third of the lifetime has
// passed on the clock that ordered the version (or the latest time, if that
// is earlier).
func TestOrderAtStaysWithinTheBoundForEveryOffsetAndLifetime(t *testing.T) {
	t.Parallel()
	lifetimes := []time.Duration{4 * testDay, 6 * testDay, 9 * testDay, 10 * testDay, 17 * testDay, 18 * testDay, 30 * testDay, 90 * testDay, 200 * testDay}
	checked := 0
	for _, validity := range lifetimes {
		notAfter := testNotBefore.Add(validity)
		latest := notAfter.Add(-validity / 6) // independent of latestOrder
		ceiling := notAfter.Add(-max(validity/6, 3*testDay))
		floor := testNotBefore.Add(validity / 3)
		if ceiling.Before(floor) {
			ceiling = floor
		}
		for k := -96; k <= 192; k++ { // from a lifetime behind to two lifetimes ahead, in 48ths
			for _, extra := range []time.Duration{0, time.Second, -time.Second, 7 * time.Minute} {
				ordered := testNotBefore.Add(validity*time.Duration(k)/96 + extra)
				for _, setback := range []bool{false, true} {
					disagree := clockDisagrees(ordered, testNotBefore, notAfter)
					p, _, _ := fractionPlan(testNotBefore, notAfter, ordered, disagree, setback)
					p = p.paced()
					at := fmt.Sprintf("lifetime %v, order at NotBefore%+v, disagree %t, setback %t", validity, ordered.Sub(testNotBefore), disagree, setback)
					checked++
					if p.Starts.Before(floor) || p.Starts.After(ceiling) {
						t.Fatalf("%s: plan %v outside the CA-dated bounds [%v,%v]", at, p.Starts, floor, ceiling)
					}
					bound := latest
					if disagree && !setback && ordered.Add(validity/12).After(bound) {
						bound = ordered.Add(validity / 12) // a clock already past the latest time: spaced orders
					}
					got := p.OrderAt()
					if got.After(bound) {
						t.Fatalf("%s: order from %v, later than the bound %v (expiry %v)", at, got, bound, notAfter)
					}
					if got.Before(p.Starts) {
						t.Fatalf("%s: order from %v, before the plan %v", at, got, p.Starts)
					}
					if disagree && !setback {
						want := ordered.Add(validity / 3)
						if bound.Before(want) {
							want = bound
						}
						if got.Sub(ordered) < validity/12 {
							t.Fatalf("%s: order from %v, less than a twelfth of the lifetime after the order: orders could chain", at, got)
						}
						if later(p.Starts, want).After(got) {
							t.Fatalf("%s: order from %v, before the hold %v", at, got, want)
						}
					} else if !got.Equal(p.Starts) {
						t.Fatalf("%s: order from %v with nothing to hold it behind the plan %v", at, got, p.Starts)
					}
				}
			}
		}
	}
	if checked < 10000 {
		t.Fatalf("only %d cases swept", checked)
	}
}

// A hold never applies to an early replacement the CA asked for.
func TestEarlyReplacementIsNotHeld(t *testing.T) {
	t.Parallel()
	validity := 90 * testDay
	notAfter := testNotBefore.Add(validity)
	ordered := testNotBefore.Add(validity * 6 / 10)
	p, _, _ := fractionPlan(testNotBefore, notAfter, ordered, true, false)
	if h := p.paced(); h.OrderAt().Equal(h.Starts) {
		t.Fatal("a fast clock did not hold an ordinary renewal")
	}
	p.early = true
	if h := p.paced(); !h.OrderAt().Equal(h.Starts) {
		t.Fatalf("an early replacement was held until %v", h.OrderAt())
	}
}

// When the clocks agree the floor is a third of the lifetime after the order,
// but never later than the ceiling of the CA's dates. For lifetimes whose
// bounds cross, the floor of the CA's dates wins over the order-based one.
func TestOrderBasedFloorIsClampedToTheCeiling(t *testing.T) {
	t.Parallel()
	validity := 4 * testDay // ceiling (NotAfter-3d) lies before the CA-dated floor (NotBefore+32h)
	notAfter := testNotBefore.Add(validity)
	ordered := testNotBefore.Add(time.Hour) // ordinary backdating: the clocks agree
	if clockDisagrees(ordered, testNotBefore, notAfter) {
		t.Fatal("the clocks should agree")
	}
	p, _, short := fractionPlan(testNotBefore, notAfter, ordered, false, false)
	caFloor := testNotBefore.Add(validity / 3)
	if !short || !p.floor.Equal(caFloor) || !p.Starts.Equal(caFloor) {
		t.Fatalf("short %t, floor %v, plan %v; want both at the CA-dated floor %v, not an hour later", short, p.floor, p.Starts, caFloor)
	}
	// With room between the bounds the order-based floor applies.
	validity = 90 * testDay
	p, _, _ = fractionPlan(testNotBefore, testNotBefore.Add(validity), testNotBefore.Add(time.Hour), false, false)
	if want := testNotBefore.Add(time.Hour + validity/3); !p.floor.Equal(want) {
		t.Fatalf("floor %v, want %v", p.floor, want)
	}
}

func TestClockDisagreementBoundary(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		validity time.Duration
		off      time.Duration
		want     bool
	}{
		{90 * testDay, 4*testDay + 12*time.Hour, false}, {90 * testDay, 4*testDay + 12*time.Hour + time.Second, true},
		{90 * testDay, -(4*testDay + 13*time.Hour), true},
		{6 * testDay, 2 * time.Hour, false}, {6 * testDay, 7*time.Hour + 12*time.Minute + time.Second, true},
		{10 * time.Hour, 2 * time.Hour, false}, {10 * time.Hour, 2*time.Hour + time.Second, true},
	} {
		if got := clockDisagrees(testNotBefore.Add(tc.off), testNotBefore, testNotBefore.Add(tc.validity)); got != tc.want {
			t.Errorf("lifetime %v, order %v from NotBefore: disagree %t, want %t", tc.validity, tc.off, got, tc.want)
		}
	}
}
