package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// A clean stop of a fully accounted first generation. Only a separate, trusted
// supervisor can establish that this is the latest unspent stop. A digest
// stored alongside the files cannot establish that fact.
type splitStop struct {
	splitRuntimeStore
	First   splitStartExpectation
	Version string
	ID      string
	Files   []stoppedDatabase // platform, original, then tenants in ID order
	// Offline version changes since the plan, oldest first. Omitted when
	// empty so the canonical bytes of every earlier stop stay unchanged.
	Upgrades []splitUpgrade `json:",omitempty"`
}

type stoppedDatabase struct {
	Suspended    bool
	Role         store.DatabaseRole
	Instance     string
	Head         audit.Head
	Created      audit.Head
	Main, Anchor [32]byte
	// The ledger of permanently deleted keys. Omitted when there is none, so
	// the canonical bytes of every earlier stop stay unchanged.
	Ledger erasure.State `json:",omitzero"`
}

// holds compares the pinned closed files with the recorded bytes.
func (item stoppedDatabase) holds(pin *reloadCell) bool {
	return pin.mainHash == item.Main && pin.anchorHash == item.Anchor && pin.ledger == item.Ledger
}

// stoppedLedger verifies the ledger against its database. Only a tenant holds
// certificate keys, so the platform cannot have a ledger.
func (item stoppedDatabase) stoppedLedger(ctx context.Context, q store.Querier, path string, keys *keystore.Keystore) (erasure.State, bool) {
	state, err := erasure.Check(ctx, q, path, keys.Vault)
	return state, err == nil && (item.Role.Role == "tenant" || state == erasure.State{})
}

func (s splitStop) digest() [32]byte {
	if s.ID == "" {
		return [32]byte{}
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return [32]byte{}
	}
	return stopDigest(raw)
}

// Like reloadMigrated, callers must stop serving and scheduling first and
// exclude restore and file replacement. A refusal after drain consumes the
// runtime. A partial checkpoint never yields a usable stop record.
func (a *App) stopMigrated(ctx context.Context) (stop splitStop, err error) {
	pair := a.initialPair
	if ctx == nil || ctx.Err() != nil || pair == nil || pair.origin.Original != a.splitBase ||
		pair.origin.Installation == "" || pair.first.Plan != pair.expected.Plan {
		return stop, tenancy.ErrUnavailable
	}
	var suspended []stoppedDatabase
	unlock := drainForHandoff(ctx, a.cells(), true, func() bool {
		if !splitPlatformReady(ctx, a.Platform.DB.SQL(), pair.activationHash) {
			return false
		}
		rows, err := store.ListTenants(ctx, a.Platform.DB.SQL())
		if err != nil || !pair.matchesRegistry(a.splitBase, rows) {
			return false
		}
		rows = liveTenants(rows)
		for _, row := range rows {
			networks, err := store.LoadTenantNetworks(ctx, a.Platform.DB.SQL(), row.ID)
			if err != nil || networks.Unrestricted() != row.Default {
				return false
			}
		}
		for path, pin := range pair.added {
			if pin.active {
				continue
			}
			item, ok := a.stoppedSuspension(ctx, path, pin)
			if !ok {
				return false
			}
			suspended = append(suspended, item)
		}
		return len(rows) == len(a.cells())+len(suspended) && a.pinReloadCells(ctx, pair)
	})
	if unlock == nil {
		return stop, tenancy.ErrUnavailable
	}
	defer unlock()
	a.initialPair = nil
	closed := false
	defer func() {
		if !closed {
			_ = a.release()
		}
		if pair.release() != nil || err != nil || ctx.Err() != nil {
			stop, err = splitStop{}, tenancy.ErrUnavailable
		}
	}()
	heads, err := a.migratedHeads(ctx, pair, true)
	if err != nil {
		return stop, err
	}
	cells := append([]*App(nil), a.cells()...)
	sort.Slice(cells, func(i, j int) bool {
		if cells[i].Default != cells[j].Default {
			return cells[i].Default
		}
		return cells[i].ID < cells[j].ID
	})
	owners := append([]*App{a}, cells...)
	stop = splitStop{splitRuntimeStore: pair.storage, First: pair.first, Version: pair.version, ID: store.NewID("stop"), Upgrades: slices.Clone(pair.upgrades)}
	for _, owner := range owners {
		path := owner.DB.Path()
		if info, e := os.Lstat(path); e != nil || !pair.matches(path, info) {
			return stop, tenancy.ErrUnavailable
		}
		item := stoppedDatabase{Role: store.DatabaseRole{Role: "platform"}, Head: heads.Platform}
		if owner != a {
			if audit.CheckTenantStateReceipts(ctx, a.Platform.DB.SQL(), owner.DB.SQL(), string(owner.ID), owner.Generation) != nil {
				return stop, tenancy.ErrUnavailable
			}
			item.Role = store.DatabaseRole{Role: "tenant", TenantID: string(owner.ID), PlatformInstanceID: pair.origin.Installation}
			if owner.Default {
				item.Head = heads.Cell
			} else {
				pin := pair.added[path]
				if pin == nil || !pin.active || pin.fresh {
					return stop, tenancy.ErrUnavailable
				}
				item.Head, item.Created = pin.head, pin.created
			}
		}
		item.Instance, _, err = store.GetInstance(ctx, owner.DB.SQL())
		if err != nil || item.Instance == "" || owner.writeAnchor(ctx) != nil ||
			!stoppedAnchor(ctx, owner.DB.SQL(), path, item.Head) || !checkpointStopped(ctx, owner.DB) {
			return stop, tenancy.ErrUnavailable
		}
		ledger, ok := item.stoppedLedger(ctx, owner.DB.SQL(), path, owner.Keys)
		if !ok {
			return stop, tenancy.ErrUnavailable
		}
		item.Ledger = ledger
		stop.Files = append(stop.Files, item)
	}
	closed = true
	if a.release() != nil {
		return stop, tenancy.ErrUnavailable
	}
	for i, owner := range owners {
		path := owner.DB.Path()
		var pin reloadCell
		if !noStoppedSidecars(path) || pin.capture(path) != nil || !pair.matches(path, pin.file) || pin.ledger != stop.Files[i].Ledger {
			return stop, tenancy.ErrUnavailable
		}
		stop.Files[i].Main, stop.Files[i].Anchor = pin.mainHash, pin.anchorHash
	}
	for path, pin := range pair.added {
		if !pin.active && (!pin.lock.MatchesOffline(path+".lock") || !noStoppedSidecars(path) || !pin.matches(path)) {
			return stop, tenancy.ErrUnavailable
		}
	}
	stop.Files = append(stop.Files, suspended...)
	additional := stop.Files[2:]
	sort.Slice(additional, func(i, j int) bool { return additional[i].Role.TenantID < additional[j].Role.TenantID })
	return stop, nil
}

// Only an already closed, locked cell from a completed suspension reload
// qualifies. Never open a writer or derive authority from a registry row.
func (a *App) stoppedSuspension(ctx context.Context, path string, pin *reloadCell) (stoppedDatabase, bool) {
	var zero stoppedDatabase
	id := pin.role.TenantID
	platform := a.Platform.DB
	if pin.active || !pin.fresh || pin.lock == nil || !pin.lock.MatchesOffline(path+".lock") ||
		!noStoppedSidecars(path) || !pin.matches(path) || !pin.hasCreation(ctx, platform.SQL()) || !pin.matchesState(ctx, platform.SQL()) {
		return zero, false
	}
	if held, err := tenantChainHeld(ctx, platform.SQL(), id); err != nil || held {
		return zero, false
	}
	ring, err := a.Keys.LoadTenantVault(ctx, platform, id)
	if err != nil {
		return zero, false
	}
	defer ring.Zero()
	cell, err := store.OpenSnapshot(ctx, path)
	if err != nil {
		return zero, false
	}
	instance, _, err := store.GetInstance(ctx, cell.SQL())
	item := stoppedDatabase{Suspended: true, Role: pin.role, Instance: instance, Head: pin.head, Created: pin.created,
		Main: pin.mainHash, Anchor: pin.anchorHash, Ledger: pin.ledger}
	ok := err == nil && instance != "" && item.inspect(ctx, cell, &keystore.Keystore{Vault: ring, Clock: a.Keys.Clock}, a.initialPair.restored, audit.Head{}, nil) &&
		audit.CheckTenantHead(ctx, platform.SQL(), id, cell.SQL()) == nil &&
		audit.CheckTenantStateReceipts(ctx, platform.SQL(), cell.SQL(), id, 1) == nil
	return item, cell.Close() == nil && ok && ctx.Err() == nil
}

// Immutable readers ignore sidecars that a later SQLite writer could use.
// Reject even empty files and links before trusting a standalone main file.
// The ledger of deleted keys is not one, but must be a regular file: its exact
// bytes are recorded.
func noStoppedSidecars(path string) bool {
	if _, ok := splitLedgerFile(path); !ok {
		return false
	}
	for _, suffix := range []string{"-shm", "-wal", "-journal"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func checkpointStopped(ctx context.Context, db *store.DB) bool {
	var result [3]int
	return db.SQL().QueryRowContext(ctx, `PRAGMA main.wal_checkpoint(TRUNCATE)`).
		Scan(&result[0], &result[1], &result[2]) == nil && result == [3]int{} && ctx.Err() == nil
}

func (s splitStop) platformPath() string {
	return filepath.Join(filepath.Dir(s.Origin.Original), "platform.db")
}

// The caller has verified the entire chain once and excludes writers. Match
// each record to that snapshot without walking the chain again for each line.
func stoppedAnchor(ctx context.Context, q store.Querier, path string, head audit.Head) bool {
	name := path + ".audit-anchor"
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(name)
	if err != nil {
		return false
	}
	actual, err := f.Stat()
	ok := err == nil && os.SameFile(info, actual) && checkRuntimeAnchor(f, head, func(seq int64, hash string) bool {
		var got string
		return q.QueryRowContext(ctx, `SELECT hash FROM main.audit_log WHERE seq=?`, seq).Scan(&got) == nil && got == hash
	})
	return f.Close() == nil && ok && ctx.Err() == nil
}

// Runtime anchors grow for the life of the installation. Sequence numbers
// must advance. Clock adjustments can move wall timestamps backwards.
func checkRuntimeAnchor(r io.Reader, head audit.Head, matches func(int64, string) bool) bool {
	reader := bufio.NewReaderSize(r, 160)
	var previous int64
	var last string
	for {
		raw, err := reader.ReadSlice('\n')
		if err == io.EOF {
			return len(raw) == 0 && previous > 0 && previous == head.Seq && last == head.Hash
		}
		if err != nil {
			return false
		}
		var seq, stamp int64
		var hash string
		if _, err := fmt.Sscanf(string(raw), "%d %s %d", &seq, &hash, &stamp); err != nil ||
			seq <= previous || seq > head.Seq || string(raw) != fmt.Sprintf("%d %s %d\n", seq, hash, stamp) || !matches(seq, hash) {
			return false
		}
		previous, last = seq, hash
	}
}
