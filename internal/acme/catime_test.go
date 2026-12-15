package acme

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestEstimateClock(t *testing.T) {
	t.Parallel()
	date := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	at := func(sent, received time.Duration) store.CATimeObservation {
		return store.CATimeObservation{Sent: date.Add(sent), Received: date.Add(received), Date: date}
	}
	says := func(year int) store.CATimeObservation {
		return store.CATimeObservation{Sent: date, Received: date, Date: time.Date(year, 12, 31, 23, 59, 59, 0, time.UTC)}
	}
	for _, tc := range []struct {
		name         string
		observations []store.CATimeObservation // newest first
		now          time.Duration
		low, high    time.Duration
		none         bool
	}{
		{name: "nothing", none: true},
		{name: "the header drops the fraction and the request takes time", observations: []store.CATimeObservation{at(0, 4*time.Second)},
			low: -time.Second, high: 4 * time.Second},
		{name: "ahead", observations: []store.CATimeObservation{at(time.Hour, time.Hour+time.Second)}, now: time.Hour + time.Second,
			low: time.Hour - time.Second, high: time.Hour + time.Second},
		{name: "behind", observations: []store.CATimeObservation{at(-time.Hour, -time.Hour)}, now: -time.Hour,
			low: -time.Hour - time.Second, high: -time.Hour},
		{name: "one stale header in an exchange is not believed", observations: []store.CATimeObservation{at(3*time.Hour, 3*time.Hour), at(0, 0)}, now: 3 * time.Hour,
			low: 3*time.Hour - time.Second, high: 3 * time.Hour},
		{name: "a stale header beside a true one", observations: []store.CATimeObservation{at(30*time.Second, 30*time.Second), at(0, 0)}, now: time.Minute,
			low: -time.Second, high: 0},
		{name: "stepped back since", observations: []store.CATimeObservation{at(time.Hour, time.Hour)}, now: 0, none: true},
		{name: "a step of seconds is not a step back", observations: []store.CATimeObservation{at(0, 0)}, now: -5 * time.Minute,
			low: -time.Second, high: 0},
		{name: "a request the clock was stepped in", observations: []store.CATimeObservation{at(time.Hour, 0)}, none: true},
		{name: "a year no clock means, ahead of this one", observations: []store.CATimeObservation{says(9999)},
			low: -clockLimit - time.Second, high: -clockLimit},
		{name: "a year no clock means, behind this one", observations: []store.CATimeObservation{says(1)},
			low: clockLimit - time.Second, high: clockLimit},
	} {
		e, ok := EstimateClock(tc.observations, date.Add(tc.now))
		if ok == tc.none || (ok && (e.Low != tc.low || e.High != tc.high)) {
			t.Errorf("%s: %v %v %v, want [%v,%v], none %t", tc.name, e.Low, e.High, ok, tc.low, tc.high, tc.none)
		}
		// The bounds stay in order and the middle between them, whatever was said.
		if ok && (e.Low > e.High || e.Offset() < e.Low || e.Offset() > e.High || e.Uncertainty() < 0 || e.Implausible() != (e.Offset().Abs() > ClockPlausibleOffset)) {
			t.Errorf("%s: [%v,%v] offset %v implausible %t", tc.name, e.Low, e.High, e.Offset(), e.Implausible())
		}
	}
}

func TestClockToleranceAndWording(t *testing.T) {
	t.Parallel()
	day := 24 * time.Hour
	if ClockTolerance(6*day) != 7*time.Hour+12*time.Minute || ClockTolerance(90*day) != 4*day+12*time.Hour || ClockTolerance(day) != 2*time.Hour {
		t.Error("tolerance")
	}
	for d, want := range map[time.Duration]string{
		-3 * day: "3 days", 47 * time.Hour: "47 hours", 2 * time.Hour: "2 hours", 90 * time.Minute: "90 minutes", time.Minute: "1 minute",
	} {
		if got := About(d); got != want {
			t.Errorf("About(%v) = %q, want %q", d, got, want)
		}
	}
}

// A response served again by a cache says nothing about the present, and only
// the newest observations of a CA are kept.
func TestObservationsAreBoundedAndCachedResponsesIgnored(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := store.CreateCAProfile(ctx, db.SQL(), store.CAProfile{ID: "ca", Name: "ca", DirectoryURL: "https://ca.invalid/dir", Environment: store.EnvLab, Status: store.StatusOK, Created: now}); err != nil {
		t.Fatal(err)
	}
	s := &Issuer{DB: db}
	date := now.Format(http.TimeFormat)
	s.observeDate(ctx, "ca", now, now, http.Header{"Date": {date}, "Age": {"30"}})
	s.observeDate(ctx, "ca", now, now, http.Header{})
	if got, err := store.CATimeObservations(ctx, db.SQL(), "ca"); err != nil || len(got) != 0 {
		t.Fatalf("recorded %v %v", got, err)
	}
	// A header that is no time, and the zero time, say nothing.
	for _, header := range []string{"tomorrow", "Mon, 01 Jan 0001 00:00:00 GMT"} {
		s.observeDate(ctx, "ca", now, now, http.Header{"Date": {header}})
	}
	if got, err := store.CATimeObservations(ctx, db.SQL(), "ca"); err != nil || len(got) != 0 {
		t.Fatalf("recorded %v %v", got, err)
	}
	for i := range 2 * clockHistory {
		at := now.Add(time.Duration(i) * time.Hour)
		s.observeDate(ctx, "ca", at, at, http.Header{"Date": {at.Format(http.TimeFormat)}, "Age": {"0"}})
	}
	got, err := store.CATimeObservations(ctx, db.SQL(), "ca")
	if err != nil || len(got) != clockHistory || !got[0].Date.Equal(now.Add((2*clockHistory-1)*time.Hour)) {
		t.Fatalf("%d observations, newest %v (%v)", len(got), got, err)
	}
}
