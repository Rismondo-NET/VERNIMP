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
		if !c.capture(a, ctx) || !c.armed || c.observation() != "published" {
			t.Fatal("no idle evidence")
		}
		if _, err := c.receipt.Read(ctx); err != nil {
			t.Fatal("missing idle evidence")
		}
	}
	stop, err := c.monitor(ctx, a, opt.Clock)
	splitCheck(t, err)
	if c.observation() != "published" || !stop() || c.observation() != "pending" || c.receipt.CheckEmpty(ctx) != nil {
		t.Fatal("monitor did not publish and withdraw the idle checkpoint")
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
		if c.armed || c.failed || c.observation() != "pending" || c.receipt.CheckEmpty(ctx) != nil {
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

func TestBoundedLiveReceipt(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	release := make(chan struct{})
	done := make(chan struct{})
	ok := boundedReceipt(ctx, func(context.Context) bool {
		defer close(done)
		cancel()
		<-release
		return true
	})
	close(release)
	<-done
	if ok {
		t.Fatal("late success accepted")
	}
	c := &liveCheckpoint{}
	if c.persist(t.Context(), func(context.Context) bool { panic("unavailable") }) || c.observation() != "blocked" || c.beforeCommit() {
		t.Fatal("storage failure permitted a commit")
	}
	if c.persist(t.Context(), func(context.Context) bool { return true }) {
		t.Fatal("retried failed checkpoint")
	}
}
