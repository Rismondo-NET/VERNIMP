package app

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// suspendLimit is how long the running work of a tenant may go on after its
// suspension began. Then VERNIMP ends it.
const suspendLimit = 2 * time.Minute

// lifecycleWait bounds how long a change waits for another one of the same
// tenant: its opening, a checkpoint or a restore. The console waits 15 seconds
// for an answer.
const lifecycleWait = 10 * time.Second

// tenantLock admits one change to the life of a tenant at a time: opening and
// publishing it, suspending it or taking that back, reactivating it, changing
// its networks, restoring it, closing and removing its files. It belongs to the
// tenant's ID, so it exists before the tenant is open and after it was closed.
type tenantLock chan struct{}

func (l tenantLock) TryLock() bool {
	select {
	case l <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l tenantLock) Unlock() { <-l }

func (a *App) lifecycle(id string) tenantLock {
	l, _ := a.tenants.locks.LoadOrStore(id, make(tenantLock, 1))
	return l.(tenantLock)
}

// lockTenants waits for the lifecycle locks of these tenants.
func (a *App) lockTenants(ctx context.Context, ids ...string) (unlock func(), err error) {
	ctx, cancel := clock.WithTimeout(ctx, lifecycleWait)
	defer cancel()
	var held []tenantLock
	unlock = func() {
		for _, l := range held {
			l.Unlock()
		}
	}
	for _, id := range ids {
		l := a.lifecycle(id)
		select {
		case l <- struct{}{}:
			held = append(held, l)
		case <-ctx.Done():
			unlock()
			return nil, authn.ErrTenantBusy
		}
	}
	return unlock, nil
}

func (a *App) tenantPath(row store.Tenant) (string, error) {
	path, err := cellpath.CellPath(a.splitBase, row)
	if err != nil {
		return "", tenancy.ErrUnavailable
	}
	return path, nil
}

// suspendTenant fences a tenant and then commits that it is being suspended.
// It does not ask whether the tenant is idle: from this moment nothing new
// starts, and finishSuspension ends the rest. commit owns the only platform
// write transaction and checks the session in it.
func (a *App) suspendTenant(ctx context.Context, id string, commit func() error) error {
	return a.fenced(ctx, id, true, commit)
}

// resumeTenant takes a suspension back that has not finished yet.
func (a *App) resumeTenant(ctx context.Context, id string, commit func() error) error {
	return a.fenced(ctx, id, false, commit)
}

func (a *App) fenced(ctx context.Context, id string, suspend bool, commit func() error) error {
	if a.cells() == nil || a.chainAlert.Load() || commit == nil || ctx.Err() != nil {
		return tenancy.ErrUnavailable
	}
	unlock, err := a.lockTenants(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	child := a.child(withID(id))
	if child != nil {
		if child.Default {
			return store.ErrConflict
		}
		if suspend {
			child.admission.fence()
		}
	}
	err = commit()
	if child == nil {
		return err
	}
	// A failed response does not prove a rollback: read what is stored. The
	// next pass repeats this if it cannot be read.
	held, readErr := store.TenantSuspendingNow(context.WithoutCancel(ctx), a.Platform.DB.SQL(), id)
	row, rowErr := store.GetTenant(context.WithoutCancel(ctx), a.Platform.DB.SQL(), id)
	if readErr == nil && rowErr == nil && !held && row.State == "active" && !child.retired.Load() {
		if suspend {
			child.admission.reopen()
		} else {
			a.reopenAfterUndo(context.WithoutCancel(ctx), child)
		}
	}
	return err
}

// reopenAfterUndo lets a tenant serve again whose suspension was taken back.
// Accounts may have lost their access on the platform in between. If the tenant
// cannot follow, the next pass closes it and opens it like after a start.
func (a *App) reopenAfterUndo(ctx context.Context, child *App) {
	if err := a.Platform.Auth.ReconcileTenantUsers(audit.WithoutActingTeam(ctx), child.accountDatabase()); err != nil {
		child.cutWork()
		return
	}
	child.admission.reopen()
}

// finishSuspension moves one step towards the end of a suspension. The caller
// holds the lifecycle lock.
func (a *App) finishSuspension(ctx context.Context, row store.Tenant, change store.TenantTransition, child *App) error {
	// What stays for the reactivation. nil says that it could not be counted.
	var parked *store.TenantWork
	count := func(db *store.DB) error {
		w, err := store.CountTenantWork(ctx, db.SQL())
		if err == nil {
			parked = &w
		}
		return err
	}
	if child == nil {
		// The service ended after the suspension began, or the tenant could
		// not be opened. Nothing of it runs.
		_ = a.readClosedTenant(ctx, row, count)
	} else {
		child.admission.fence()
		if child.admission.count()+child.Engine.Running() > 0 {
			// A clock that went back must not prolong this.
			if d := a.now().Sub(change.Started); !child.retired.Load() && (d < 0 || d >= suspendLimit) {
				child.cutWork()
			}
			return nil
		}
		_ = count(child.DB)
	}
	_, err := a.changeTenantState(ctx, row.ID, "active", "suspended", func() error {
		return a.Auth.FinishTenantSuspension(ctx, row.ID, parked)
	})
	if err == tenancy.ErrUnavailable && ctx.Err() == nil {
		return nil // something started between the count and the change
	}
	return err
}

// readClosedTenant reads the files of a tenant that is not open. It writes
// nothing. The caller holds the lifecycle lock, so nobody opens or removes them.
func (a *App) readClosedTenant(ctx context.Context, row store.Tenant, read func(*store.DB) error) error {
	path, err := a.tenantPath(row)
	if err != nil || !noStoppedSidecars(path) {
		return tenancy.ErrUnavailable
	}
	db, err := store.OpenSnapshot(ctx, path)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer db.Close()
	return read(db)
}

// tenantTransition commits a reactivation. Only a refusal before invoking the
// writer is safe to report as a conflict. The callback itself or read-back may
// return the same error after a commit.
func (a *App) tenantTransition(ctx context.Context, id, from, to string, commit func() error) (bool, error) {
	if commit == nil {
		return false, store.ErrConflict
	}
	unlock, err := a.lockTenants(ctx, id)
	if err != nil {
		return false, err
	}
	defer unlock()
	attempted := false
	restart, err := a.changeTenantState(ctx, id, from, to, func() error {
		attempted = true
		return commit()
	})
	if !attempted && err == tenancy.ErrUnavailable {
		return false, store.ErrConflict
	}
	return restart, err
}

// changeTenantState is a split-root operation. commit owns the only platform
// write transaction: reauthorize, compare the requested transition, invalidate
// sessions and audit atomically. Never enter here holding that transaction.
//
// A suspension needs a tenant in which nothing runs. Work that waits, and an
// outcome that is not known yet, stay in its database as they are: the engine
// reads an unknown outcome back before it repeats anything, also after a
// reactivation. The tenants pass then closes the database. A reactivation only
// changes the registry; the same pass opens the tenant. restartRequired says
// that this service refuses the tenant's files until its next start. The caller
// holds the lifecycle lock.
func (a *App) changeTenantState(ctx context.Context, id, from, to string, commit func() error) (restartRequired bool, err error) {
	if a.cells() == nil || a.registry == nil || a.chainAlert.Load() || commit == nil || ctx.Err() != nil {
		return false, tenancy.ErrUnavailable
	}
	suspend := from == "active" && to == "suspended"
	if !suspend && !(from == "suspended" && to == "active") {
		return false, store.ErrConflict
	}
	child := a.child(withID(id))
	q := a.Platform.DB.SQL()
	before, err := store.GetTenant(ctx, q, id)
	if err != nil || !cellpath.ValidID(id) {
		return false, tenancy.ErrUnavailable
	}
	if before.Default || before.State != from {
		return false, store.ErrConflict
	}
	if held, err := backup.Quarantined(ctx, q); err != nil || held {
		return false, tenancy.ErrUnavailable
	}
	if !suspend {
		if held, err := tenantChainHeld(ctx, q, id); err != nil || held {
			return false, tenancy.ErrUnavailable
		}
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil || !suspend && before.SchemaVersion != latest || (child != nil && (child.Platform != a.Platform ||
		child.Generation != before.Generation || child.Default != before.Default)) {
		return false, tenancy.ErrUnavailable
	}
	fenced := false
	if suspend && child != nil {
		if child.admission.open() {
			if fenced = child.admission.closeIdle(); !fenced {
				return false, tenancy.ErrUnavailable
			}
		}
		if child.admission.count() != 0 || child.Engine.Running() != 0 || ctx.Err() != nil || a.chainAlert.Load() {
			if fenced {
				child.admission.reopen()
			}
			return false, tenancy.ErrUnavailable
		}
	} else if child != nil && child.admission.open() {
		// A direct database edit is not evidence of an earlier drain.
		return false, tenancy.ErrUnavailable
	}

	commitErr := commit()
	// A failed response does not prove rollback. Reopen only the unchanged
	// active generation. An unreadable or unexpected outcome stays closed.
	after, readErr := store.GetTenant(context.WithoutCancel(ctx), q, id)
	same := readErr == nil && after.Generation == before.Generation && after.Default == before.Default && after.SchemaVersion == before.SchemaVersion
	if suspend && child != nil {
		if same && after.State == from && after.StateSince.Equal(before.StateSince) {
			if fenced {
				child.admission.reopen()
			}
		} else {
			// No ticker can enter, and no pass was running. Stop gives back
			// this runtime's share, including any unclaimed FIFO turn. An engine
			// that was stopped runs nothing any more, so the runtime goes too.
			child.retired.Store(true)
			child.Engine.Stop()
		}
	}
	if commitErr != nil {
		return false, commitErr
	}
	if !same || after.State != to {
		return false, tenancy.ErrUnavailable
	}
	return !suspend && a.tenantRefusal(id) != "", nil
}
