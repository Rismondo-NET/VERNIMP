package app

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// A live supervisor can recognize a new cell before it has ever served
// requests. These observations die with the process. They must never be
// reconstructed from a directory listing or used as cold-start authority.
type reloadCell struct {
	role         store.DatabaseRole
	head         audit.Head
	created      audit.Head
	file, anchor os.FileInfo
	mainHash     [32]byte
	anchorHash   [32]byte
	ledger       erasure.State
	lock         *instancelock.Lock
	fresh        bool
	active       bool
}

func (pin *reloadCell) hasCreation(ctx context.Context, q store.Querier) bool {
	var ok bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log
		WHERE seq=? AND hash=? AND action='tenant.created' AND object_type='tenant' AND outcome='ok'
		AND object_id=? AND json_extract(detail,'$.correlationId')=object_id)`,
		pin.created.Seq, pin.created.Hash, pin.role.TenantID).Scan(&ok)
	return err == nil && ok
}

// This handoff supports generation one only. Later generations need their
// own initial state and history. A registry edit alone cannot reactivate one.
func (pin *reloadCell) matchesState(ctx context.Context, q store.Querier) bool {
	var state string
	err := q.QueryRowContext(ctx, `SELECT coalesce((SELECT CASE
		WHEN json_extract(detail,'$.generation') IS NOT 1 THEN 'invalid'
		WHEN action='tenant.suspended' THEN 'suspended' ELSE 'active' END
		FROM main.audit_log WHERE seq>? AND object_type='tenant' AND object_id=?
		AND action IN ('tenant.suspended','tenant.reactivated') AND outcome='ok'
		ORDER BY seq DESC LIMIT 1),'active')`, pin.created.Seq, pin.role.TenantID).Scan(&state)
	return err == nil && (pin.active && state == "active" || !pin.active && state == "suspended")
}

// Called after initialization or suspension closes the writer under its lock.
func (pin *reloadCell) capture(path string) error {
	file, err := os.Lstat(path)
	if err != nil || closedWriter(path) != nil {
		return tenancy.ErrUnavailable
	}
	anchor, err := os.Lstat(path + ".audit-anchor")
	if err != nil {
		return tenancy.ErrUnavailable
	}
	pin.file, pin.anchor = file, anchor
	// A used cell may exceed the bootstrap archive's size bound. Stream
	// at most the just-observed closed size and one byte to detect growth.
	pin.mainHash, err = boundedClosedHash(path, file, file.Size())
	if err != nil {
		return tenancy.ErrUnavailable
	}
	pin.anchorHash, err = boundedClosedHash(path+".audit-anchor", anchor, anchor.Size())
	if err != nil {
		return tenancy.ErrUnavailable
	}
	pin.ledger, err = closedLedger(path)
	if err != nil || closedWriter(path) != nil {
		return tenancy.ErrUnavailable
	}
	pin.fresh = true
	return nil
}

// closedLedger pins the exact ledger of deleted keys next to a database. Only
// the check against that database says whether it is the right one.
func closedLedger(path string) (erasure.State, error) {
	name := path + erasure.Suffix
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return erasure.State{}, nil
	}
	if err != nil {
		return erasure.State{}, tenancy.ErrUnavailable
	}
	hash, err := boundedClosedHash(name, info, min(info.Size(), erasure.MaxSize))
	if err != nil {
		return erasure.State{}, tenancy.ErrUnavailable
	}
	return erasure.State{Size: info.Size(), Hash: hash}, nil
}

func (pin *reloadCell) matches(path string) bool {
	for name, want := range map[string]os.FileInfo{path: pin.file, path + ".audit-anchor": pin.anchor} {
		got, err := os.Lstat(name)
		if err != nil || !got.Mode().IsRegular() || !os.SameFile(want, got) {
			return false
		}
	}
	if pin.fresh {
		main, err := boundedClosedHash(path, pin.file, pin.file.Size())
		if err != nil || main != pin.mainHash {
			return false
		}
		anchor, err := boundedClosedHash(path+".audit-anchor", pin.anchor, pin.anchor.Size())
		if err != nil || anchor != pin.anchorHash || closedWriter(path) != nil {
			return false
		}
		if ledger, err := closedLedger(path); err != nil || ledger != pin.ledger {
			return false
		}
	}
	return true
}

// ListTenants is ordered by ID. Acquire only the missing locks, in that
// order, while holding the platform lock and all earlier generations. An
// orphan left by a failed create has no registry entry and is never adopted.
func (a *App) pinReloadCells(ctx context.Context, pair *splitStartPair) (ok bool) {
	if held, err := pair.restored.blocks(ctx, a.Platform.DB.SQL(), platformHold); err != nil || held || a.chainAlert.Load() {
		return false
	}
	loaded := make(map[string]*App)
	for _, child := range a.cells() {
		path := child.DB.Path()
		if loaded[path] != nil || child.Generation != 1 || child.Platform != a.Platform {
			return false
		}
		loaded[path] = child
	}
	rows, err := store.ListTenants(ctx, a.Platform.DB.SQL())
	if err != nil {
		return false
	}
	// The initial pair contains exactly one tenant. Every subsequent
	// creation must still have its registry entry, including suspended ones.
	var count int
	if err := a.Platform.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM main.audit_log
		WHERE action='tenant.created' AND seq>(SELECT seq FROM main.audit_log WHERE hash=?)`,
		pair.activationHash).Scan(&count); err != nil || count != len(rows)-1 {
		return false
	}
	instance := a.InstanceID(ctx)
	latest, err := store.LatestSchemaVersion()
	if err != nil || instance == "" {
		return false
	}
	next := make(map[string]*reloadCell)
	defer func() {
		if !ok {
			for path, pin := range next {
				if pair.added[path] == nil {
					_ = pin.lock.Release()
				}
			}
		}
	}()
	hasDefault, known := false, 0
	for _, row := range liveTenants(rows) {
		path, err := cellpath.CellPath(a.splitBase, row)
		if err != nil || row.Generation != 1 || row.SchemaVersion != latest || (row.State != "active" && !closedState(row.State)) {
			return false
		}
		if held, err := tenantChainHeld(ctx, a.Platform.DB.SQL(), row.ID); err != nil || held {
			return false
		}
		child := loaded[path]
		delete(loaded, path)
		if child != nil && (child.Default != row.Default || string(child.ID) != row.ID) {
			return false
		}
		if row.Default {
			if hasDefault || row.ID != pair.tenant || child == nil || row.State != "active" {
				return false
			}
			hasDefault = true
			continue
		}
		pin := pair.added[path]
		if pin == nil {
			raw, found := pair.pending.Load(path)
			if !found || child != nil {
				return false
			}
			copyPin := *raw.(*reloadCell)
			pin = &copyPin
			pin.lock, err = instancelock.AcquireOffline(path+".lock", nil)
			if err != nil {
				return false
			}
		} else {
			known++
			if pin.lock == nil || pin.active != (child != nil) {
				return false
			}
			copyPin := *pin
			pin = &copyPin
		}
		next[path] = pin
		pin.active = row.State == "active"
		if !pin.lock.MatchesOffline(path+".lock") || pin.role != (store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: instance}) ||
			!pin.hasCreation(ctx, a.Platform.DB.SQL()) || !pin.matchesState(ctx, a.Platform.DB.SQL()) || !pin.matches(path) {
			return false
		}
	}
	if !hasDefault || known != len(pair.added) || len(loaded) != 0 || ctx.Err() != nil {
		return false
	}
	pair.added = next
	pair.pending.Clear()
	return true
}

// closedState is a tenant whose database nobody opens. One that waits for its
// deletion is suspended with a date.
func closedState(state string) bool { return state == "suspended" || state == "deleting" }

// liveTenants leaves out the deleted tenants. The registry keeps their IDs, and
// nothing else of them exists.
func liveTenants(rows []store.Tenant) []store.Tenant {
	return slices.DeleteFunc(slices.Clone(rows), func(t store.Tenant) bool { return t.State == "deleted" })
}

func (p *splitStartPair) closedCellsMatch() bool {
	for path, pin := range p.added {
		if pin.lock == nil || closedWriter(path) != nil || !pin.matches(path) {
			return false
		}
		// No new writer will check a suspended file. Keep its exact bytes
		// across further reloads until the registry allows it to reopen.
		if !pin.active && !pin.fresh && pin.capture(path) != nil {
			return false
		}
	}
	return true
}

func (p *splitStartPair) matchesRegistry(base string, rows []store.Tenant) bool {
	pins := p.pins()
	rows = liveTenants(rows)
	if len(rows) != len(pins)+1 {
		return false
	}
	for _, row := range rows {
		if row.Default {
			continue
		}
		path, err := cellpath.CellPath(base, row)
		pin := pins[path]
		if err != nil || pin == nil || pin.role.TenantID != row.ID || row.Generation != 1 ||
			(row.State != "active" && !closedState(row.State)) || pin.active != (row.State == "active") {
			return false
		}
	}
	return true
}
