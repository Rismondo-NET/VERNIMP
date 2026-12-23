package app

import (
	"context"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
)

// The background work plans both cleanups two weeks ahead and leaves the plan
// alone after a restart.
func TestBackgroundPlansCleanup(t *testing.T) {
	site := newInitializedSite(t)
	planned := func() (days int) {
		t.Helper()
		a := site.open()
		defer func() { requireDestination(t, a.Close()) }()
		ctx, cancel := context.WithCancel(t.Context())
		s := processwork.NewScheduler(site.clk)
		stop := a.registerBackground(ctx, s, time.Minute)
		joined := make(chan struct{})
		go func() { defer close(joined); s.Run(ctx) }()
		defer func() { cancel(); <-joined; stop() }()
		eventually(t, "both cleanups to be planned", func() bool {
			var keys, history int64
			err := a.DB.SQL().QueryRow(`SELECT COALESCE(retention_next_ms,0),COALESCE(history_next_ms,0) FROM policy`).Scan(&keys, &history)
			now := site.clk.Now().UnixMilli()
			days = int((keys - now) / (24 * 3600 * 1000))
			return err == nil && keys > now && history > now
		})
		return days
	}
	if first := planned(); first < 13 || first > 14 {
		t.Fatalf("first cleanup in %d days", first)
	}
	site.clk.Advance(5 * 24 * time.Hour)
	if again := planned(); again < 8 || again > 9 {
		t.Fatalf("after a restart five days later: in %d days", again)
	}
}
