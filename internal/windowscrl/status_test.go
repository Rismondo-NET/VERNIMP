package windowscrl

import (
	"testing"
	"time"
)

// Which failures need somebody, and which keys have nothing left to check.
func TestStatusAlerts(t *testing.T) {
	now := instant
	worked := Status{Enabled: true, Live: true, BaseReview: "r", Read: now.Add(-2 * time.Hour), Published: now.Add(-3 * time.Hour), Expires: now.Add(24 * time.Hour),
		Failed: now.Add(-10 * time.Minute), Problem: "p"}
	delta := worked
	delta.Read, delta.Freshest = now, []string{inList}
	for _, tc := range []struct {
		name          string
		s             Status
		edit          func(*Status)
		alerts, ended bool
	}{
		{"a list that worked", worked, func(*Status) {}, true, false},
		{"its matched certificates expired", worked, func(s *Status) { s.Live = false }, true, false},
		{"the list expired too", worked, func(s *Status) { s.Live, s.Expires = false, now.Add(-time.Hour) }, true, false},
		{"nothing to check, no problem", worked, func(s *Status) { s.Live, s.Problem, s.Failed = false, "", time.Time{} }, false, true},
		{"nothing to check, no issuer or address left", worked, func(s *Status) { s.Live, s.BaseReview = false, "" }, false, true},
		{"nothing to check, switched off", worked, func(s *Status) { s.Live, s.Enabled = false, false }, false, true},
		{"never worked by itself", worked, func(s *Status) { s.Read, s.Published = time.Time{}, time.Time{} }, false, false},
		{"delta never worked", delta, func(*Status) {}, false, false},
		{"delta never worked for an hour", delta, func(s *Status) { s.Failed = now.Add(-deltaGrace) }, true, false},
		{"delta of chosen checks", delta, func(s *Status) { s.Chosen = true }, true, false},
		{"delta worked before", delta, func(s *Status) { s.Checkpoint.Delta.Number = "6" }, true, false},
		{"delta missing, full list expired", delta, func(s *Status) { s.Expires = now }, true, false},
		{"delta missing, then the full list failed", delta, func(s *Status) { s.Read = s.Failed.Add(-time.Minute) }, true, false},
	} {
		tc.edit(&tc.s)
		if got := tc.s.Alerts(now); got != tc.alerts {
			t.Errorf("%s: alerts %t", tc.name, got)
		}
		if got := tc.s.Ended(); got != tc.ended {
			t.Errorf("%s: ended %t", tc.name, got)
		}
	}
}
