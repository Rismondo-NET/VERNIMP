package app

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type splitRestartPaths struct {
	Original, Attempt, State, KeyFile, Installation string
}

// inspectCompletedRestart is an offline observation, never startup authority.
// The caller supplies trusted installation paths and excludes publication and
// restore throughout. Local evidence alone cannot exclude coordinated rollback.
func inspectCompletedRestart(ctx context.Context, cfg splitRestartPaths, clk clock.Clock) (decision splitrecovery.Decision) {
	if ctx == nil || ctx.Err() != nil || clk == nil || cfg.Installation == "" {
		return splitrecovery.Blocked
	}
	locks, err := cfg.lockPair()
	if err != nil {
		return splitrecovery.Blocked
	}
	defer func() {
		if locks.Release() != nil || ctx.Err() != nil {
			decision = splitrecovery.Blocked
		}
	}()
	ring, err := vault.Load(cfg.KeyFile, 1)
	if err != nil {
		return splitrecovery.Blocked
	}
	defer ring.Zero()
	return cfg.inspectLocked(ctx, &keystore.Keystore{Vault: ring, Clock: clk}, nil)
}

func (cfg splitRestartPaths) lockPair() (*instancelock.LockSet, error) {
	for _, path := range []string{cfg.Original, cfg.Attempt, cfg.State, cfg.KeyFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, tenancy.ErrUnavailable
		}
	}
	base := filepath.Dir(cfg.Original)
	return instancelock.AcquireOfflineSet(filepath.Join(base, "platform.db.lock"),
		[]string{cfg.Original + ".lock", filepath.Join(base, splitStageDir, "platform.db.lock")}, nil)
}

func (cfg splitRestartPaths) inspectLocked(ctx context.Context, keys *keystore.Keystore, first *splitStartPair) splitrecovery.Decision {
	ring := keys.Vault
	stage := filepath.Join(filepath.Dir(cfg.Original), splitStageDir, "platform.db")
	ref, err := splitrecovery.ReadRestartRef(ctx, filepath.Join(cfg.State, "restart"), ring, cfg.Installation)
	if err != nil {
		return splitrecovery.Blocked
	}
	dir := filepath.Join(cfg.State, "reserved")
	w, err := splitrecovery.ReadFlipWitness(ctx, cfg.Attempt, ring, ref)
	if err != nil {
		return splitrecovery.Blocked
	}
	history, err := splitrecovery.ReadCompletionHistory(ctx, dir, ring, w)
	if err != nil {
		return splitrecovery.Blocked
	}
	keyPath := filepath.Join(cfg.Attempt, "cell.key")
	box, digest, err := splitrecovery.ReadRedundantKey(ctx, cfg.Attempt, keyPath, ring, ref.Prepared)
	clear(box.WrappedDEK)
	clear(box.Ciphertext)
	if err != nil || digest != ref.RedundantKeySHA256 || sha256.Sum256([]byte(keyPath)) != ref.RedundantKeyPathSHA256 || sha256.Sum256([]byte(stage)) != ref.StagedPathSHA256 {
		return splitrecovery.Blocked
	}
	if splitClosedSidecars(stage) != nil {
		return splitrecovery.Blocked
	}
	for path, want := range map[string][32]byte{stage: history.PlatformMain, stage + ".audit-anchor": history.PlatformAnchor} {
		info, err := os.Lstat(path)
		if err != nil {
			return splitrecovery.Blocked
		}
		got, err := splitClosedHash(path, info)
		if err != nil || got != want {
			return splitrecovery.Blocked
		}
	}
	a := splitBackupAttempt{path: cfg.Original, dir: cfg.Attempt, keys: keys, ref: ref.Prepared.Intent.IntentRef}
	if splitClosedSidecars(stage) != nil {
		return splitrecovery.Blocked
	}
	if first != nil && (first.expected.Plan != ref.Digest || first.version != ref.Plan.ServerVersion) {
		return splitrecovery.Blocked
	}
	return a.readPair(ctx, dir, ref, first)
}

// The supervisor supplies trusted paths and excludes replacement and restore
// while the offline writer is waiting for its acknowledgement. Check the
// activation first and the still committed predecessor last. A match does
// not prove completion or replace independent retention before acknowledging.
func (cfg splitRestartPaths) checkProposal(ctx context.Context, first splitStartExpectation) error {
	if ctx == nil || ctx.Err() != nil || cfg.Installation == "" {
		return tenancy.ErrUnavailable
	}
	for _, path := range []string{cfg.Original, cfg.Attempt, cfg.State, cfg.KeyFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return tenancy.ErrUnavailable
		}
	}
	key, err := vault.Load(cfg.KeyFile, 1)
	if err != nil {
		return tenancy.ErrUnavailable
	}
	defer key.Zero()
	platform := filepath.Join(filepath.Dir(cfg.Original), "platform.db")
	ref, err := splitrecovery.ReadRestartRef(ctx, filepath.Join(cfg.State, "restart"), key, cfg.Installation)
	if err != nil || ref.Digest != first.Plan || sha256.Sum256([]byte(cfg.Original)) != ref.OriginalPathSHA256 ||
		sha256.Sum256([]byte(platform)) != ref.PlatformPathSHA256 {
		return tenancy.ErrUnavailable
	}
	w, err := splitrecovery.ReadFlipWitness(ctx, cfg.Attempt, key, ref)
	if err != nil || splitrecovery.CheckProposedHeads(ctx, filepath.Join(cfg.State, "reserved"), key, w, first.Platform, first.Cell) != nil {
		return tenancy.ErrUnavailable
	}
	i := ref.Prepared.Intent
	for _, file := range []struct {
		path string
		role store.DatabaseRole
		head audit.Head
	}{
		{platform, store.DatabaseRole{Role: "platform"}, first.Platform},
		{cfg.Original, store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}, w.FlipHead},
	} {
		reader, err := store.OpenReadOnly(ctx, file.path)
		if err != nil {
			return tenancy.ErrUnavailable
		}
		err = reader.Tx(ctx, func(tx *sql.Tx) error {
			role, err := store.GetDatabaseRole(ctx, tx)
			if err != nil || role != file.role || !ownsPlatformTx(ctx, tx, file.path) {
				return tenancy.ErrUnavailable
			}
			head, err := splitSnapshotHead(ctx, tx)
			if err != nil || head != file.head {
				return tenancy.ErrUnavailable
			}
			return audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash)
		})
		if reader.Close() != nil || err != nil {
			return tenancy.ErrUnavailable
		}
	}
	return ctx.Err()
}

// The supervisor must retain these expectations independently before commit,
// exclude restore and ensure freshness. Local records alone cannot do that.
type splitStartExpectation = splitrecovery.FirstStart

type splitStartRequest struct {
	paths    splitRestartPaths
	storage  splitRuntimeStore
	slot     string
	expected splitStartExpectation
	used     atomic.Bool
}

// The root holds all locks through shutdown, including cell cleanup.
type splitStartPair struct {
	live           *liveCheckpoint
	storage        splitRuntimeStore
	runtimeParent  [32]byte
	locks          *instancelock.LockSet
	beforeWriters  func(*keystore.Keystore) error
	origin         splitRestartPaths
	first          splitStartExpectation
	expected       splitStartExpectation
	activationHash string
	version        string
	upgrades       []splitUpgrade // carried into every later stop
	restored       *restoredSet   // the holds that may start, nil without a restore
	tenant         string
	files          map[string]os.FileInfo
	pending        sync.Map // path -> *reloadCell, not proof of registry commit
	// added is replaced as a whole while the service runs, see pins. A pin in a
	// published map is never written.
	addedMu sync.RWMutex
	added   map[string]*reloadCell
}

// pins are the added tenants as they are now. Everything that can run beside
// an opening or closing tenant reads them here.
func (p *splitStartPair) pins() map[string]*reloadCell {
	p.addedMu.RLock()
	defer p.addedMu.RUnlock()
	return p.added
}

// setPin publishes the changed pin of one tenant, or drops it.
func (p *splitStartPair) setPin(path string, pin *reloadCell) {
	p.addedMu.Lock()
	defer p.addedMu.Unlock()
	next := maps.Clone(p.added)
	if next == nil {
		next = make(map[string]*reloadCell)
	}
	if next[path] = pin; pin == nil {
		delete(next, path)
	}
	p.added = next
}

func (p *splitStartPair) release() error {
	if p == nil {
		return nil
	}
	var err error
	for path, pin := range p.added {
		err = errors.Join(err, pin.lock.Release())
		delete(p.added, path)
	}
	return errors.Join(err, p.locks.Release())
}

func (r *splitStartRequest) acquire(ctx context.Context, cfg Config, keys *keystore.Keystore, version string) (*splitStartPair, error) {
	var w splitrecovery.FlipWitness
	pair, err := r.verifyFirst(ctx, cfg, keys, version, &w)
	if err != nil {
		return nil, err
	}
	// Burn the slot only after complete offline verification, before any
	// runtime writer opens. A later startup error cannot authorize replay.
	if !r.storage.writableFirst(ctx, r.slot) || ctx.Err() != nil ||
		splitrecovery.ConsumeFirstStart(ctx, r.slot, keys.Vault, w, pair.first, r.storage.binding()) != nil || ctx.Err() != nil {
		return nil, errors.Join(tenancy.ErrUnavailable, pair.release())
	}
	return pair, nil
}

func (r *splitStartRequest) verifyFirst(ctx context.Context, cfg Config, keys *keystore.Keystore, version string, witness *splitrecovery.FlipWitness) (*splitStartPair, error) {
	if r.used.Swap(true) || ctx.Err() != nil || keys.Clock == nil || cfg.Database != r.paths.Original || cfg.KEKFile != r.paths.KeyFile || cfg.KEKVersion != 1 {
		return nil, tenancy.ErrUnavailable
	}
	locks, err := r.paths.lockPair()
	if err != nil {
		return nil, tenancy.ErrUnavailable
	}
	w, err := r.paths.firstWitness(ctx, r.slot, keys.Vault)
	if err != nil {
		return nil, errors.Join(tenancy.ErrUnavailable, locks.Release())
	}
	binding := r.storage.binding()
	first, err := splitrecovery.ReadFirstStart(ctx, r.slot, keys.Vault, w, binding)
	if err != nil || first != r.expected {
		return nil, errors.Join(tenancy.ErrUnavailable, locks.Release())
	}
	pair := &splitStartPair{locks: locks, origin: r.paths, first: first, expected: first, activationHash: first.Platform.Hash, version: version}
	if r.paths.inspectLocked(ctx, keys, pair) != splitrecovery.Split || r.storage.Origin != r.paths ||
		!r.storage.readyForFirst(ctx, r.slot) || ctx.Err() != nil {
		return nil, errors.Join(tenancy.ErrUnavailable, locks.Release())
	}
	pair.storage = r.storage
	*witness = w
	return pair, nil
}

func (p *splitStartPair) matches(path string, info os.FileInfo) bool {
	if pin := p.pins()[path]; pin != nil {
		return pin.lock != nil && os.SameFile(pin.file, info)
	}
	file := p.files[path]
	return file != nil && os.SameFile(file, info)
}

// The supervisor stops listeners and scheduling first. A handler can still
// own a cell after cancellation, and a state transition can outlive a request.
// Refuse before consuming the root in either case. Preserve any pre-existing
// suspension or maintenance fence when unwinding a partial drain.
func drainForReload(ctx context.Context, cells []*App, ready func() bool) (unlock func()) {
	return drainForHandoff(ctx, cells, false, ready)
}

func drainForHandoff(ctx context.Context, cells []*App, checkpoint bool, ready func() bool) (unlock func()) {
	var locked, fenced []*App
	release := func() {
		for _, child := range locked {
			child.stateChange.Unlock()
		}
	}
	defer func() {
		if unlock == nil {
			for _, child := range fenced {
				child.admission.reopen()
			}
			release()
		}
	}()
	for _, child := range cells {
		if !child.stateChange.TryLock() {
			return nil
		}
		locked = append(locked, child)
		active := child.admission.open()
		if active {
			if !child.admission.closeIdle() {
				return nil
			}
			fenced = append(fenced, child)
		} else if child.Default {
			return nil
		}
		if !child.drainedForHandoff(ctx, checkpoint) {
			return nil
		}
	}
	if ctx.Err() != nil || !ready() {
		return nil
	}
	return release
}

// reloadMigrated transfers the original and additional locks to a fresh runtime.
// After a successful drain it consumes the root even on failure. Process
// exit loses the handoff and still requires independent offline recovery.
func (a *App) reloadMigrated(ctx context.Context, opt Options) (*App, error) {
	return a.handoffMigrated(ctx, opt, false)
}

// Only serve may perform this handoff after joining the scheduler and
// listener. The new ownership set goes directly into a supervised stop.
func (a *App) reloadForStop(ctx context.Context, opt Options) (*App, error) {
	return a.handoffMigrated(ctx, opt, true)
}

func (a *App) handoffMigrated(ctx context.Context, opt Options, checkpoint bool) (*App, error) {
	pair := a.initialPair
	if pair == nil || ctx == nil || ctx.Err() != nil || !opt.Split || opt.Version != pair.version {
		return nil, tenancy.ErrUnavailable
	}
	unlock := drainForHandoff(ctx, a.cells(), checkpoint, func() bool { return a.pinReloadCells(ctx, pair) })
	if unlock == nil {
		return nil, tenancy.ErrUnavailable
	}
	defer unlock()
	a.initialPair = nil
	// start may return before it takes ownership during config validation.
	transferred := false
	defer func() {
		if !transferred {
			_ = pair.release()
		}
	}()
	cfg := a.fileConfig
	pins, err := a.migratedHeads(ctx, pair, checkpoint)
	if err != nil || ctx.Err() != nil {
		// Close flushes and advances anchors. Never bless a rejected chain.
		_ = a.release()
		return nil, tenancy.ErrUnavailable
	}
	if a.Close() != nil || ctx.Err() != nil || !pair.closedCellsMatch() {
		return nil, tenancy.ErrUnavailable
	}
	pair.expected = pins
	opt.initial, opt.Offline = nil, checkpoint
	next := &App{Config: cfg, Log: opt.Log, initialPair: pair}
	if err := next.start(ctx, opt); err != nil {
		return nil, tenancy.ErrUnavailable
	}
	if ctx.Err() != nil {
		_ = next.release()
		return nil, tenancy.ErrUnavailable
	}
	transferred = true
	return next, nil
}

func (a *App) migratedHeads(ctx context.Context, pair *splitStartPair, checkpoint bool) (splitStartExpectation, error) {
	var zero splitStartExpectation
	if ctx.Err() != nil || a.chainAlert.Load() {
		return zero, tenancy.ErrUnavailable
	}
	var original *App
	for _, child := range a.cells() {
		// drainForHandoff rejects a pre-fenced original and pinReloadCells
		// requires it to remain active. Only added cells can be suspended.
		pin := pair.added[child.DB.Path()]
		held, err := tenantChainHeld(ctx, a.Platform.DB.SQL(), string(child.ID))
		if err != nil || held || child.admission.open() || !child.drainedForHandoff(ctx, checkpoint) {
			return zero, tenancy.ErrUnavailable
		}
		if child.Default {
			original = child
			continue
		}
		if pin == nil || child.Audit.Flush(ctx, true) != nil || child.Audit.CheckAnchor(ctx, pin.head.Seq, pin.head.Hash) != nil {
			return zero, tenancy.ErrUnavailable
		}
		head, err := child.Audit.Head(ctx)
		if err != nil {
			return zero, tenancy.ErrUnavailable
		}
		pin.head = head
	}
	if original == nil || string(original.ID) != pair.tenant || original.Generation != 1 {
		return zero, tenancy.ErrUnavailable
	}
	for _, owner := range []*App{original, a} {
		if err := owner.Audit.Flush(ctx, true); err != nil {
			return zero, tenancy.ErrUnavailable
		}
	}
	pins := pair.expected
	var err error
	pins.Platform, err = a.Audit.Head(ctx)
	if err != nil || a.Audit.CheckAnchor(ctx, pair.expected.Platform.Seq, pair.expected.Platform.Hash) != nil {
		return zero, tenancy.ErrUnavailable
	}
	pins.Cell, err = original.Audit.Head(ctx)
	if err != nil || original.Audit.CheckAnchor(ctx, pair.expected.Cell.Seq, pair.expected.Cell.Hash) != nil {
		return zero, tenancy.ErrUnavailable
	}
	return pins, nil
}

// Neither a closed-file hash nor an empty WAL proves a checkpoint.
// Callers must observe both checkpoints and independently verify the logical data.
var errSplitClosed = errors.New("closed migration file set not confirmed")

func splitClosedSidecars(path string) error {
	if _, ok := splitLedgerFile(path); !ok {
		return errSplitClosed
	}
	return closedWriter(path)
}

// A tenant can have a ledger of deleted keys. Its pins record that file.
func closedWriter(path string) error {
	for _, suffix := range []string{"-wal", "-journal", "-shm"} {
		info, err := os.Lstat(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || suffix != "-shm" && info.Size() != 0 {
			return errSplitClosed
		}
	}
	return nil
}

// splitClosedHash streams a file of any size. Only a copy needs space, and the
// code that writes one checks the target volume first.
func splitClosedHash(path string, expected os.FileInfo) ([32]byte, error) {
	return boundedClosedHash(path, expected, math.MaxInt64-1)
}

func boundedClosedHash(path string, expected os.FileInfo, limit int64) ([32]byte, error) {
	var digest [32]byte
	info, err := os.Lstat(path)
	if err != nil || expected == nil || !info.Mode().IsRegular() || !os.SameFile(expected, info) || info.Size() <= 0 || info.Size() > limit {
		return digest, errSplitClosed
	}
	f, err := os.Open(path)
	if err != nil {
		return digest, errSplitClosed
	}
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || actual.Size() != info.Size() || !instancelock.OfflineFileMatches(path, f) {
		f.Close()
		return digest, errSplitClosed
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, info.Size()+1))
	if f.Close() != nil || err != nil || n != info.Size() {
		return digest, errSplitClosed
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, after) || after.Size() != n || !after.ModTime().Equal(info.ModTime()) {
		return digest, errSplitClosed
	}
	copy(digest[:], h.Sum(nil))
	return digest, nil
}
