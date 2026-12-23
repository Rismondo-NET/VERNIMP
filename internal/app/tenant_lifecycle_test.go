package app

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// These tests force one order of two changes to the same tenant. Nothing in
// them waits for time to pass.

// whileOpening runs change at the point where the tenants pass has built the
// new runtime and nobody can see it yet. If the pass lets others in at that
// point, change ends before the opening goes on. Otherwise it ends after it.
func (c *ctlSite) whileOpening(change func() error) error {
	c.t.Helper()
	open, done := c.a.tenants.open, make(chan error, 1)
	hooked := false
	c.a.tenants.open = func(ctx context.Context, row store.Tenant) (*App, error) {
		child, err := open(ctx, row)
		hooked = true
		go func() { done <- change() }()
		if lock := c.a.lifecycle(row.ID); lock.TryLock() {
			lock.Unlock()
			done <- <-done
		}
		return child, err
	}
	c.pass(1)
	c.a.tenants.open = open
	if !hooked {
		c.t.Fatal("fixture: the pass did not open the tenant")
	}
	return <-done
}

func (c *ctlSite) beginSuspension(ctx context.Context) error {
	return c.a.suspendTenant(ctx, ctlID, c.change(func(tx *sql.Tx) error {
		return store.BeginTenantTransition(ctx, tx, store.TenantTransition{TenantID: ctlID, Kind: store.TenantSuspending, Actor: "user_1", Started: c.a.now()})
	}))
}

// A reactivation right after the suspension, before the database is closed:
// the tenant must not come back with an engine that was stopped.
func TestReactivatedTenantRunsItsJobs(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	before := c.child()
	c.suspend()
	c.pass(1)
	if c.row().State != "suspended" || c.child() != before {
		t.Fatal("fixture: the suspension is over and the database is still open")
	}
	c.reactivate()
	c.pass(3)
	c.want("active", true)
	b := c.child()
	sent, asked := 0, 0
	job := remoteJob{started: make(chan struct{}), sent: &sent, asked: &asked}
	b.Engine.Register("remote", job)
	_, _, err := b.Engine.Submit(t.Context(), engine.JobSpec{Kind: "remote", IdempotencyKey: "one"})
	splitCheck(t, err)
	work, end := context.WithCancel(t.Context())
	defer end()
	n, err := b.Engine.Tick(work)
	splitCheck(t, err)
	if n != 1 {
		t.Fatal("the reactivated tenant takes jobs and never runs them")
	}
	<-job.started
	end()
	b.Engine.Wait()
	if b == before {
		t.Fatal("a stopped runtime serves again")
	}
}

// The answer to a suspension is a promise: nothing new starts from then on,
// also when the tenant was just being opened.
func TestSuspensionWhileOpening(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	c.suspend()
	c.pass(2)
	c.reactivate()
	splitCheck(t, c.whileOpening(func() error { return c.beginSuspension(t.Context()) }))
	if b := c.child(); b == nil || b.admission.open() || b.enterBackground(t.Context()) {
		t.Fatal("a suspended tenant takes new work")
	}
	c.want("active", false)
	c.pass(2)
	c.want("suspended", false)
}

// The first networks of a tenant that is just being opened are in force in it.
func TestNetworksWhileOpening(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	ctx, address := t.Context(), netip.MustParseAddr("10.77.0.7")
	c.suspend()
	c.pass(2)
	c.reactivate()
	next := store.TenantAssignment{Networks: []store.AssignedNetwork{{Environment: store.EnvLab, Prefix: netip.MustParsePrefix("10.77.0.0/24"), Connections: true}}}
	splitCheck(t, c.whileOpening(func() error {
		review, err := c.a.reviewTenantNetworks(ctx, ctlID, "", next)
		if err != nil {
			return err
		}
		_, err = c.a.changeTenantNetworks(ctx, ctlID, review.Revision, next, c.change(func(tx *sql.Tx) error {
			return store.SetTenantAssignment(ctx, tx, ctlID, next, c.a.now())
		}))
		return err
	}))
	saved, err := store.LoadTenantNetworks(ctx, c.a.Platform.DB.SQL(), ctlID)
	splitCheck(t, err)
	if saved.Empty() || !inForce(c.child(), address) {
		t.Fatal("the open tenant does not use its saved networks")
	}
}

func inForce(b *App, address netip.Addr) bool {
	return b.Service.Environments.AgentPolicy(store.EnvLab).Check(address.String(), address) == nil
}

// A pass acts on what is stored when it holds the tenant, not on what it read
// before: an undone suspension must not end new requests, and the next
// suspension gets its own full time.
func TestTenantsPassReadsTheTransitionAgain(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	ctx, b := t.Context(), c.child()
	c.suspend()
	row := c.row()
	change, err := store.GetTenantTransition(ctx, c.a.Platform.DB.SQL(), ctlID)
	splitCheck(t, err)
	c.s.clk.Advance(suspendLimit)
	splitCheck(t, c.undo())

	request, cancel := context.WithCancel(ctx)
	scope := &tenantRequest{cancel: cancel}
	defer scope.finish()
	if !scope.bind(&b.admission) {
		t.Fatal("fixture: the tenant refuses a request after the undo")
	}
	splitCheck(t, c.a.stepTenant(ctx, row, change))
	if request.Err() != nil || b.retired.Load() || !b.admission.open() {
		t.Fatal("an undone suspension ended a new request")
	}
	c.suspend()
	splitCheck(t, c.a.stepTenant(ctx, row, change))
	if request.Err() != nil || b.retired.Load() {
		t.Fatal("the second suspension got the time of the first one")
	}
	c.s.clk.Advance(suspendLimit)
	c.pass(1)
	if request.Err() == nil {
		t.Fatal("the running request was not ended")
	}
}

// The clock went back during a suspension: its limit counts as reached.
func TestSuspensionWithAClockThatWentBack(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	b := c.child()
	request, cancel := context.WithCancel(t.Context())
	scope := &tenantRequest{cancel: cancel}
	if !scope.bind(&b.admission) {
		t.Fatal("fixture")
	}
	c.suspend()
	c.s.clk.Advance(-24 * time.Hour)
	c.pass(1)
	if request.Err() == nil {
		t.Fatal("a corrected clock prolongs the suspension by a day")
	}
	scope.finish()
	c.pass(2)
	c.want("suspended", false)
}

// Whatever lies at the path of a tenant after its deletion is over belongs to
// somebody else.
func TestFinishedDeletionLeavesItsPathAlone(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	c.suspend()
	c.pass(2)
	c.delete(time.Hour)
	c.wait(time.Hour)
	if _, err := os.Stat(c.folder()); c.row().State != "deleted" || !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture: the deletion is not over")
	}
	kept := filepath.Join(c.folder(), "kept.txt")
	splitCheck(t, os.MkdirAll(c.folder(), 0700))
	splitCheck(t, os.WriteFile(kept, []byte("x"), 0600))
	c.pass(2)
	c.restart()
	c.pass(2)
	c.wait(2 * time.Hour)
	if _, err := os.Stat(kept); err != nil {
		t.Fatal("a finished deletion removed a new folder")
	}
}

// A deletion cannot be taken back, so a clock that jumps delays it.
func TestTenantDeletionDoubtsTheClock(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	c.suspend()
	c.pass(2)
	c.delete(30 * 24 * time.Hour)
	c.pass(1)
	c.s.clk.Advance(365 * 24 * time.Hour)
	c.pass(2)
	c.want("deleting", false)
	c.s.clk.Advance(-365 * 24 * time.Hour) // corrected
	c.wait(2 * time.Hour)
	c.want("deleting", false)
	if err := c.a.Auth.FinishTenantDeletion(t.Context(), ctlID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a deletion ended before its date: %v", err)
	}
	// The service was off when the date came: it waits first as well.
	c.s.clk.Advance(30 * 24 * time.Hour)
	c.restart()
	c.pass(1)
	c.want("deleting", false)
	c.wait(clockDoubt)
	if c.row().State != "deleted" {
		t.Fatal("the deletion never ends")
	}
}

// A change waits for another one of the same tenant and does not wait for ever.
func TestTenantChangeWaitsForAnother(t *testing.T) {
	t.Parallel()
	c := newCtlSite(t)
	lock := c.a.lifecycle(ctlID)
	if !lock.TryLock() {
		t.Fatal("fixture")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.a.lockTenants(ctx, "cell-000", ctlID); !errors.Is(err, authn.ErrTenantBusy) {
		t.Fatalf("a change passed a running one: %v", err)
	}
	if first := c.a.lifecycle("cell-000"); !first.TryLock() {
		t.Fatal("a refused change kept the other tenant")
	} else {
		first.Unlock()
	}
	c.pass(1) // skips the tenant instead of waiting
	c.want("active", true)
	asked := make(chan error, 1)
	go func() { asked <- c.beginSuspension(t.Context()) }()
	lock.Unlock()
	splitCheck(t, <-asked)
	c.want("active", false)
}
