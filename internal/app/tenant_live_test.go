package app

import (
	"context"
	"os"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
)

// A genuine prior image of the cell must fail even when the current
// platform, anchor and independent claim have been retained.
func checkLiveCheckpoint(t *testing.T, l TenantLaunch, cfg Config, opt Options) TenantLaunch {
	t.Helper()
	ctx := t.Context()
	old, err := os.ReadFile(cfg.Database)
	splitCheck(t, err)
	c := &liveCheckpoint{}
	opt.live = c
	a, err := l.open(ctx, cfg, opt)
	splitCheck(t, err)
	released := false
	defer func() {
		if !released {
			_ = a.release()
		}
	}()
	capture := func() {
		t.Helper()
		if !c.capture(a, ctx) || !c.armed {
			t.Fatal("no idle evidence")
		}
		if _, err := c.receipt.Read(ctx); err != nil {
			t.Fatal("missing idle evidence")
		}
	}
	capture()
	guard := func() bool { return true }
	refuse := func(ctx context.Context, guard func() bool) {
		t.Helper()
		if got, err := l.RecoverCheckpoint(ctx, cfg, opt.Clock, guard); err == nil || got != [32]byte{} {
			t.Fatal("accepted invalid checkpoint")
		}
	}
	refuse(ctx, guard)
	for _, owner := range []*App{a, a.splitCells[0]} {
		splitCheck(t, owner.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.change", ObjectType: "fixture", ObjectID: "local", Outcome: "ok"}))
		if c.armed || c.failed || c.receipt.CheckEmpty(ctx) != nil {
			t.Fatal("commit left live evidence")
		}
		capture()
	}
	// No stop record or confirmation from the child.
	released = true
	splitCheck(t, a.release())
	refuse(ctx, func() bool { return false })
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(cancelled, guard)
	current, err := os.ReadFile(cfg.Database)
	splitCheck(t, err)
	splitCheck(t, os.WriteFile(cfg.Database, old, 0600))
	refuse(ctx, guard)
	splitCheck(t, os.WriteFile(cfg.Database, current, 0600))
	proof, err := l.RecoverCheckpoint(ctx, cfg, opt.Clock, guard)
	splitCheck(t, err)
	splitCheck(t, l.CheckStop(ctx, cfg, opt.Clock, proof))
	refuse(ctx, guard)
	l.First, l.Previous = "", proof
	splitCheck(t, l.CheckRestart(ctx, cfg, opt.Clock))
	return l
}
