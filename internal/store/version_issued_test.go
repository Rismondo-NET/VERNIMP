package store

import (
	"testing"
	"time"
)

func TestVersionIssuedAtIsNeverInTheFuture(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	ahead := func(d time.Duration) time.Time { return now.Add(d) }
	for _, tc := range []struct {
		name string
		v    Version
		want time.Time
	}{
		{"receipt", Version{Received: ago(time.Hour), NotBefore: ago(2 * time.Hour)}, ago(time.Hour)},
		// Received on a clock that has since been set back: not a date to show.
		{"receipt ahead of the clock", Version{Received: ahead(time.Hour), NotBefore: ago(2 * time.Hour), ClockSetback: ago(time.Minute)}, ago(2 * time.Hour)},
		{"no receipt", Version{NotBefore: ago(2 * time.Hour)}, ago(2 * time.Hour)},
		{"nothing usable", Version{Received: ahead(time.Hour), NotBefore: ahead(2 * time.Hour)}, time.Time{}},
		// The receipt came from a clock found to disagree with the CA: the CA's
		// date is the exact one, also once the corrected clock has passed the
		// receipt time and would no longer show it as a future date.
		{"disagreeing clock", Version{Received: ago(time.Hour), NotBefore: ago(40 * time.Hour), ClockDisagreement: ago(time.Hour)}, ago(40 * time.Hour)},
		{"disagreement, CA date not reached", Version{Received: ago(time.Hour), NotBefore: ahead(time.Hour), ClockDisagreement: ago(time.Hour)}, ago(time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.v.IssuedAt(now); !got.Equal(tc.want) {
				t.Fatalf("IssuedAt = %v, want %v", got, tc.want)
			}
		})
	}
}
