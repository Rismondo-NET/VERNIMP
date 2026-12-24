package app

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Reasons an administrator sees for a tenant that stays closed. They name what
// was found, never a path, a head or a key.
type tenantFault string

func (f tenantFault) Error() string { return string(f) }

const (
	faultFiles   tenantFault = "The tenant is closed: its database or audit head file is missing or is not a regular file. Put the files back, then restart the service."
	faultOlder   tenantFault = "The tenant is closed: its database or audit head is older than the last recorded state, or was replaced. Put the current files back, then restart the service."
	faultDamaged tenantFault = "The tenant is closed: its database failed the integrity check. Put an intact copy of the current files back, then restart the service."
	faultForeign tenantFault = "The tenant is closed: the database file belongs to another tenant or installation. Put the right files back, then restart the service."
	faultKey     tenantFault = "The tenant is closed: its database cannot be opened with the key of this installation. Put the matching files back, then restart the service."
	faultChain   tenantFault = "The tenant is closed: its audit log does not match the audit head stored outside the database. Put the matching files back, then restart the service."
	faultLedger  tenantFault = "The tenant is closed: the record of its permanently deleted keys is missing, older than its database, damaged or belongs to another tenant. Put the current record back, then restart the service."
	faultHeld    tenantFault = "The tenant is closed: an earlier check held it back. Restore a verified copy offline, release the hold and restart the service."
	faultNetwork tenantFault = "The tenant is closed: its saved networks are damaged. Assign its networks again in Settings, Tenants, then restart the service."
	faultState   tenantFault = "The tenant is closed: its registration does not match its recorded history. Put the matching files back, then restart the service."
)

// installationFault explains why nothing starts. The text goes to the journal.
func installationFault(text string) error {
	return fmt.Errorf("%w: %s", tenancy.ErrUnavailable, text)
}

// recoveredStop replaces the stop that a crashed run could not write. It names
// the exact files after their verification. Unlike a clean stop, a database
// may hold unfinished work, which its engine reconciles at the start.
// Recovered also keeps every reader of clean stops from accepting it: they
// compare the canonical form of a splitStop.
type recoveredStop struct {
	splitStop
	Recovered bool
	// Closed tenants failed verification. Their entry in Files is what the
	// right files have to match, not what was found.
	Closed []recoveredClosed `json:",omitempty"`
}

type recoveredClosed struct{ ID, Reason string }

func (r recoveredStop) digest() [32]byte {
	if !r.Recovered {
		return r.splitStop.digest()
	}
	raw, err := json.Marshal(r)
	if err != nil || r.ID == "" {
		return [32]byte{}
	}
	return stopDigest(raw)
}

// readStop accepts a clean or a recovered stop. The digest authenticates the
// exact bytes; it comes from the supervisor or its history, never from here.
func (s splitRuntimeStore) readStop(dir *os.Root, digest [32]byte) (recoveredStop, error) {
	if stop, err := s.read(dir, digest); err == nil {
		return recoveredStop{splitStop: stop}, nil
	}
	var zero, r recoveredStop
	name := stopRecordName(digest)
	info, err := dir.Lstat(name)
	if err != nil || !stopFileMode(info.Mode(), runtime.GOOS == "windows") || info.Size() <= 0 || info.Size() > maxStopRecord {
		return zero, tenancy.ErrUnavailable
	}
	f, err := dir.Open(name)
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	opened, statErr := f.Stat()
	raw, readErr := io.ReadAll(io.LimitReader(f, maxStopRecord+1))
	if errors.Join(statErr, readErr, f.Close()) != nil || !os.SameFile(info, opened) || int64(len(raw)) != info.Size() ||
		stopDigest(raw) != digest || json.Unmarshal(raw, &r) != nil || r.splitRuntimeStore != s || !r.Recovered {
		return zero, tenancy.ErrUnavailable
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, tenancy.ErrUnavailable
	}
	return r, nil
}

func (s splitRuntimeStore) writeRecovered(dir *os.Root, r recoveredStop) ([32]byte, error) {
	var zero [32]byte
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > maxStopRecord || !r.Recovered || r.ID == "" {
		return zero, tenancy.ErrUnavailable
	}
	digest := stopDigest(raw)
	f, err := dir.OpenFile(stopRecordName(digest), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return zero, tenancy.ErrUnavailable
	}
	_, err = f.Write(raw)
	if errors.Join(err, f.Sync(), f.Close()) != nil || !syncStopDirectory(dir) {
		return zero, tenancy.ErrUnavailable
	}
	if got, err := s.readStop(dir, digest); err != nil || got.digest() != digest {
		return zero, tenancy.ErrUnavailable
	}
	return digest, nil
}

// tenantCheck verifies a stopped installation database by database. A fault in
// the platform or the conversion records stops everything. A fault in one
// tenant closes that tenant only.
//
// settled files are closed and must match their recorded bytes. Otherwise the
// files are as a crash left them: they must contain every recorded head and
// can hold later commits. Checking them changes no database, WAL or anchor.
type tenantCheck struct {
	stop    splitStop
	settled bool
	keys    *keystore.Keystore
	pair    *splitStartPair
	witness splitrecovery.FlipWitness
	closed  map[string]closedTenant
	// The committed image of each accepted database before it is settled.
	images map[string][32]byte
	// The default tenant's ledger when the run ended before the tenant took
	// it over from the converted installation. settle completes that.
	takeover *erasure.Adoption
}

func newTenantCheck(stop splitStop, settled bool) *tenantCheck {
	stop.Files = slices.Clone(stop.Files)
	return &tenantCheck{stop: stop, settled: settled, closed: make(map[string]closedTenant), images: make(map[string][32]byte)}
}

func (c *tenantCheck) refuse(i int, fault error) {
	item := c.stop.Files[i]
	reason := string(faultFiles)
	var known tenantFault
	if errors.As(fault, &known) {
		reason = string(known)
	}
	c.closed[item.Role.TenantID] = closedTenant{reason: reason, last: item}
}

func (c *tenantCheck) isClosed(i int) bool {
	_, ok := c.closed[c.stop.Files[i].Role.TenantID]
	return i > 0 && ok
}

// lock takes the conversion's locks and then those of the added tenants. A
// lock held by another process means that a run is still alive.
func (c *tenantCheck) lock() error {
	s := c.stop
	if len(s.Files) < 2 || s.Files[0].Role != (store.DatabaseRole{Role: "platform"}) {
		return installationFault("the recorded stop is incomplete")
	}
	locks, err := s.Origin.lockPair()
	if err != nil {
		if errors.Is(err, instancelock.ErrHeld) {
			return installationFault("another process still uses the databases")
		}
		return installationFault("the database directory cannot be locked")
	}
	c.pair = &splitStartPair{locks: locks, first: s.First, origin: s.Origin, storage: s.splitRuntimeStore, activationHash: s.First.Platform.Hash,
		version: s.Version, upgrades: slices.Clone(s.Upgrades), tenant: s.Files[1].Role.TenantID,
		files: make(map[string]os.FileInfo), added: make(map[string]*reloadCell)}
	for i := 1; i < len(s.Files); i++ {
		if err := c.pin(i); err != nil {
			return err
		}
	}
	return nil
}

func (c *tenantCheck) pin(i int) error {
	item := c.stop.Files[i]
	id := item.Role.TenantID
	if id == "" || item.Role != (store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: c.stop.Origin.Installation}) ||
		i == 1 && item.Suspended || i >= 2 && (id == c.pair.tenant || i > 2 && id <= c.stop.Files[i-1].Role.TenantID) {
		return installationFault("the recorded tenants are inconsistent")
	}
	if i == 1 {
		return nil // locked with the platform
	}
	path, err := c.stop.path(i)
	if err != nil {
		return installationFault("a recorded tenant has no valid location")
	}
	pin := &reloadCell{role: item.Role, head: item.Head, created: item.Created, active: !item.Suspended}
	c.pair.added[path] = pin
	pin.lock, err = instancelock.AcquireOffline(path+".lock", nil)
	if errors.Is(err, instancelock.ErrHeld) {
		return installationFault("another process still uses a tenant database")
	}
	if err != nil || !pin.lock.MatchesOffline(path+".lock") {
		c.refuse(i, faultFiles)
	}
	return nil
}

func (c *tenantCheck) release() error {
	if c.pair == nil {
		return nil
	}
	return c.pair.release()
}

// capture pins the closed files and compares them with their recorded bytes.
func (c *tenantCheck) capture(i int) error {
	path, err := c.stop.path(i)
	if err != nil {
		return err
	}
	item := c.stop.Files[i]
	pin := &reloadCell{}
	if i >= 2 {
		pin = c.pair.added[path]
	}
	if pin.capture(path) != nil || !noStoppedSidecars(path) {
		if !safeCrashFile(path+erasure.Suffix, true) {
			return faultLedger
		}
		return faultFiles
	}
	if pin.mainHash != item.Main || pin.anchorHash != item.Anchor {
		return faultOlder
	}
	if pin.ledger != item.Ledger {
		return faultLedger
	}
	if i < 2 {
		c.pair.files[path] = pin.file
	}
	return nil
}

func (c *tenantCheck) unchanged() bool {
	for i, item := range c.stop.Files {
		if c.isClosed(i) {
			continue
		}
		path, err := c.stop.path(i)
		var pin reloadCell
		if err != nil || i >= 2 && !c.pair.added[path].lock.MatchesOffline(path+".lock") || !noStoppedSidecars(path) ||
			pin.capture(path) != nil || !c.pair.matches(path, pin.file) || !item.holds(&pin) {
			return false
		}
	}
	return true
}

// open reads committed WAL pages where a crash left some. Neither mode writes
// to the database or its WAL.
func (c *tenantCheck) open(ctx context.Context, path string) (*store.DB, error) {
	if !c.settled {
		if info, err := os.Lstat(path + "-wal"); err == nil && info.Size() > 0 {
			return store.OpenReadOnly(ctx, path)
		}
	}
	return store.OpenSnapshot(ctx, path)
}

// origin checks the records of the conversion, which outlive every stop.
func (c *tenantCheck) origin(ctx context.Context) error {
	s := c.stop
	fault := installationFault("the conversion records do not verify")
	ref, err := splitrecovery.ReadRestartRef(ctx, filepath.Join(s.Origin.State, "restart"), c.keys.Vault, s.Origin.Installation)
	if err != nil || ref.Digest != s.First.Plan || !s.lineage(ref.Plan.ServerVersion) {
		return fault
	}
	w, err := splitrecovery.ReadFlipWitness(ctx, s.Origin.Attempt, c.keys.Vault, ref)
	if err != nil || w.Ref.Prepared.Intent.TenantID != c.pair.tenant ||
		splitrecovery.CheckProposedHeads(ctx, filepath.Join(s.Origin.State, "reserved"), c.keys.Vault, w, s.First.Platform, s.First.Cell) != nil {
		return fault
	}
	c.witness = w
	if c.pair.restored, err = s.restored(c.keys.Vault); err != nil {
		return installationFault("the record of the restore does not verify")
	}
	return nil
}

// platform returns the open platform database. The caller closes it.
func (c *tenantCheck) platform(ctx context.Context) (_ *store.DB, err error) {
	if err := c.origin(ctx); err != nil {
		return nil, err
	}
	path := c.stop.platformPath()
	if !erasure.Missing(path) {
		return nil, installationFault("the platform database has a record of deleted keys, which only a tenant can have")
	}
	if c.settled {
		if c.capture(0) != nil {
			return nil, installationFault("the platform database or its audit head does not match the last stop")
		}
	} else if !safeCrashFiles(path) {
		return nil, installationFault("the platform database is missing or cannot be read safely")
	}
	db, err := c.open(ctx, path)
	if err != nil {
		return nil, installationFault("the platform database cannot be opened")
	}
	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()
	if err := c.database(ctx, db, 0, c.keys, c.stop.First.Platform, nil); err != nil {
		return nil, installationFault("platform: " + err.Error())
	}
	if !splitPlatformReady(ctx, db.SQL(), c.pair.activationHash) {
		return nil, installationFault("the platform has an unfinished directory change or activation")
	}
	if verifySplitPlatformPairs(ctx, db, c.keys) != nil {
		return nil, installationFault("the installation CA or console certificate cannot be loaded")
	}
	return db, nil
}

// verify checks a settled stop. It fills closed and fails only for the
// installation as a whole.
func (c *tenantCheck) verify(ctx context.Context) (err error) {
	platform, err := c.platform(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if platform.Close() != nil && err == nil {
			err = tenancy.ErrUnavailable
		}
	}()
	rows, err := store.ListTenants(ctx, platform.SQL())
	if err != nil || !c.pair.matchesRegistry(c.stop.Origin.Original, rows) {
		return installationFault("the registered tenants do not match the last stop")
	}
	if err := c.tenants(ctx, platform); err != nil {
		return err
	}
	c.pair.expected = splitStartExpectation{Plan: c.stop.First.Plan, Platform: c.stop.Files[0].Head, Cell: c.stop.Files[1].Head}
	if !c.unchanged() {
		return installationFault("a database changed during its verification")
	}
	return ctx.Err()
}

func (c *tenantCheck) tenants(ctx context.Context, platform *store.DB) error {
	for i := 1; i < len(c.stop.Files); i++ {
		if c.isClosed(i) {
			continue
		}
		err := c.tenant(ctx, platform, i)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			c.refuse(i, err)
		}
	}
	return nil
}

func (c *tenantCheck) tenant(ctx context.Context, platform *store.DB, i int) (err error) {
	item := c.stop.Files[i]
	id := item.Role.TenantID
	path, err := c.stop.path(i)
	if err != nil {
		return faultFiles
	}
	row, err := store.GetTenant(ctx, platform.SQL(), id)
	if err != nil || row.Generation != 1 || row.Default != (i == 1) || closedState(row.State) != item.Suspended ||
		!closedState(row.State) && row.State != "active" {
		return faultState
	}
	if err := c.pair.restored.missing(id); err != nil {
		return err
	}
	if held, err := tenantChainHeld(ctx, platform.SQL(), id); err != nil || held {
		return faultHeld
	}
	if networks, err := store.LoadTenantNetworks(ctx, platform.SQL(), id); errors.Is(err, store.ErrDamagedNetworks) {
		return faultNetwork
	} else if err != nil || networks.Unrestricted() != row.Default {
		return faultState
	}
	var terminal func(*sql.Tx, string, audit.Head) bool
	var previous audit.Head
	if row.Default {
		previous = c.stop.First.Cell
		terminal = func(tx *sql.Tx, instance string, head audit.Head) bool {
			probe := item
			probe.Instance, probe.Head = instance, head
			return probe.terminal(ctx, tx, c.keys, c.witness)
		}
	} else if pin := c.pair.added[path]; pin == nil || !pin.hasCreation(ctx, platform.SQL()) || !pin.matchesState(ctx, platform.SQL()) {
		return faultState
	}
	if c.settled {
		if err := c.capture(i); err != nil {
			return err
		}
	} else if !safeCrashFiles(path) {
		return faultFiles
	}
	ring, err := c.keys.LoadTenantVault(ctx, platform, id)
	if err != nil {
		return faultKey
	}
	defer ring.Zero()
	cell, err := c.open(ctx, path)
	if err != nil {
		return faultDamaged
	}
	defer func() {
		if cell.Close() != nil && err == nil {
			err = faultDamaged
		}
	}()
	if err := c.database(ctx, cell, i, &keystore.Keystore{Vault: ring, Clock: c.keys.Clock}, previous, terminal); err != nil {
		return err
	}
	if audit.CheckTenantHead(ctx, platform.SQL(), id, cell.SQL()) != nil {
		return faultOlder
	}
	if audit.CheckTenantStateReceipts(ctx, platform.SQL(), cell.SQL(), id, row.Generation) != nil {
		return faultState
	}
	return nil
}

func containsHead(ctx context.Context, tx *sql.Tx, head audit.Head) bool {
	var hash string
	return tx.QueryRowContext(ctx, `SELECT hash FROM main.audit_log WHERE seq=?`, head.Seq).Scan(&hash) == nil && hash == head.Hash
}

// database applies the checks of a clean stop to one file, except that work
// can be unfinished. For files of a crash it records the current head.
func (c *tenantCheck) database(ctx context.Context, db *store.DB, i int, keys *keystore.Keystore, previous audit.Head, terminal func(*sql.Tx, string, audit.Head) bool) error {
	item := &c.stop.Files[i]
	var sound bool
	if db.SQL().QueryRowContext(ctx, `SELECT (SELECT count(*)=1 AND min(integrity_check)='ok' FROM pragma_integrity_check)
		AND NOT EXISTS(SELECT 1 FROM pragma_foreign_key_check)`).Scan(&sound) != nil || !sound {
		return faultDamaged
	}
	if !c.settled {
		image, err := db.CommittedDigest(ctx)
		if err != nil {
			return faultDamaged
		}
		if item.Main != [32]byte{} && image != item.Main {
			return faultOlder
		}
		c.images[db.Path()] = image
	}
	if held, err := (&App{Cell: &tenancy.Cell{DB: db}}).chainAlertOpen(ctx); err != nil || held {
		return faultHeld
	}
	if terminal == nil && requireNoSplitAttempt(ctx, db, false) != nil {
		return faultForeign
	}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		role, err := store.GetDatabaseRole(ctx, tx)
		if err != nil || role != item.Role {
			return faultForeign
		}
		instance, _, err := store.GetInstance(ctx, tx)
		if err != nil || instance == "" || item.Instance != "" && item.Instance != instance || i == 0 && instance != c.stop.Origin.Installation {
			return faultForeign
		}
		if proved, err := keys.ProveKEK(ctx, tx); err != nil || !proved {
			return faultKey
		}
		// CheckSnapshot recomputes the whole chain. The lookups after it
		// can then compare single rows.
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil || audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) != nil {
			return faultChain
		}
		if c.settled && head != item.Head || item.Head != (audit.Head{}) && !containsHead(ctx, tx, item.Head) ||
			previous != (audit.Head{}) && !containsHead(ctx, tx, previous) {
			return faultOlder
		}
		if c.settled {
			if !stoppedAnchor(ctx, tx, db.Path(), head) {
				return faultChain
			}
		} else if err := c.crashAnchor(ctx, tx, db.Path(), *item, head); err != nil {
			return err
		}
		ledger, err := c.ledger(ctx, tx, db.Path(), *item, head, keys)
		if err != nil {
			return err
		}
		view := inspectSplitDatabase(ctx, tx, db.Path(), keys)
		if !view.Verified || view.Role != item.Role || view.InstanceID != instance {
			return faultChain
		}
		if held, err := c.pair.restored.blocks(ctx, tx, item.hold()); err != nil || held {
			return faultHeld
		}
		if terminal != nil && !terminal(tx, instance, head) {
			return faultState
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		item.Instance, item.Ledger = instance, ledger
		if !c.settled {
			item.Head = head
		}
		return nil
	})
}

// ledger verifies the record of permanently deleted keys. After a crash it can
// hold an intent whose deletion never committed; the start completes that one.
func (c *tenantCheck) ledger(ctx context.Context, tx *sql.Tx, path string, item stoppedDatabase, head audit.Head, keys *keystore.Keystore) (erasure.State, error) {
	if c.settled {
		if state, ok := item.stoppedLedger(ctx, tx, path, keys); ok && state == item.Ledger {
			return state, nil
		}
		return erasure.State{}, faultLedger
	}
	if !safeCrashFile(path+erasure.Suffix, true) {
		return erasure.State{}, faultLedger
	}
	state, err := erasure.CheckInterrupted(ctx, tx, path, keys.Vault, item.Ledger)
	if err == nil {
		return state, nil
	}
	// The conversion leaves the ledger to the first start of its default
	// tenant, bound to the converted installation. That start takes it over
	// before it writes anything else, so the identity from before counts only
	// while the database still ends where the conversion ended and no ledger
	// of the tenant was ever recorded.
	if item.Role.TenantID == c.pair.tenant && item.Ledger == (erasure.State{}) &&
		head.Seq == c.stop.First.Cell.Seq && head.Hash == c.stop.First.Cell.Hash {
		previous := erasure.Owner{Instance: c.stop.Origin.Installation, Vault: c.keys.Vault}
		if v, err := erasure.CheckAdoption(ctx, tx, path, previous, keys.Vault); err == nil {
			c.takeover = v
			return v.State(), nil
		}
	}
	return erasure.State{}, faultLedger
}

func (c *tenantCheck) crashAnchor(ctx context.Context, tx *sql.Tx, path string, item stoppedDatabase, head audit.Head) error {
	name := path + ".audit-anchor"
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return faultFiles
	}
	if item.Anchor != [32]byte{} {
		if sum, err := boundedClosedHash(name, info, info.Size()); err != nil || sum != item.Anchor {
			return faultOlder
		}
	}
	f, err := os.Open(name)
	if err != nil {
		return faultFiles
	}
	defer f.Close()
	last, _, ok := readCrashAnchor(f, head, func(seq int64, hash string) bool {
		return containsHead(ctx, tx, audit.Head{Seq: seq, Hash: hash})
	})
	if !ok {
		return faultChain
	}
	if last == 0 {
		return faultChain
	}
	return nil
}

// readCrashAnchor accepts what a crash can leave: an anchor behind the head
// and one unfinished last line. A line ahead of the database means that the
// database was rolled back. It returns the length of the complete lines.
func readCrashAnchor(r io.Reader, head audit.Head, matches func(int64, string) bool) (last, complete int64, ok bool) {
	reader := bufio.NewReaderSize(r, 160)
	for {
		raw, err := reader.ReadSlice('\n')
		if err == io.EOF {
			return last, complete, true
		}
		if err != nil {
			return 0, 0, false
		}
		var seq, stamp int64
		var hash string
		if _, err := fmt.Sscanf(string(raw), "%d %s %d", &seq, &hash, &stamp); err != nil ||
			seq <= last || seq > head.Seq || string(raw) != fmt.Sprintf("%d %s %d\n", seq, hash, stamp) || !matches(seq, hash) {
			return 0, 0, false
		}
		last = seq
		complete += int64(len(raw))
	}
}

// settle replays the WAL into the verified database, closes it and brings its
// audit head up to date. Only then can its exact bytes be recorded.
func (c *tenantCheck) settle(ctx context.Context, i int) error {
	path, err := c.stop.path(i)
	if err != nil {
		return err
	}
	item := &c.stop.Files[i]
	fault := installationFault("a verified database could not be closed; check the disk and its free space")
	db, err := store.OpenExisting(ctx, path)
	if err != nil {
		return fault
	}
	done := checkpointStopped(ctx, db)
	if db.Close() != nil || !done || !noStoppedSidecars(path) || settleAnchor(path+".audit-anchor", item.Head, c.keys.Clock) != nil ||
		i == 1 && c.takeover != nil && c.takeover.Finish(path) != nil || erasure.Settle(path, item.Ledger) != nil {
		return fault
	}
	pin := &reloadCell{}
	if i >= 2 {
		pin = c.pair.added[path]
		pin.head = item.Head
	}
	// The checkpoint copies pages; it must not have changed the image.
	if pin.capture(path) != nil || pin.mainHash != c.images[path] || pin.ledger != item.Ledger {
		return fault
	}
	if i < 2 {
		c.pair.files[path] = pin.file
	}
	item.Main, item.Anchor = pin.mainHash, pin.anchorHash
	return nil
}

func settleAnchor(name string, head audit.Head, clk clock.Clock) error {
	f, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	last, complete, ok := readCrashAnchor(f, head, func(int64, string) bool { return true })
	if !ok {
		return errors.Join(tenancy.ErrUnavailable, f.Close())
	}
	info, err := f.Stat()
	if err == nil && info.Size() != complete {
		err = f.Truncate(complete)
	}
	if err == nil && last < head.Seq {
		_, err = f.WriteAt(fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, clk.Now().Unix()), complete)
	}
	return errors.Join(err, f.Sync(), f.Close())
}

// CrashRecovery is the outcome for the supervisor. Unspent means that the
// crashed attempt never consumed its launch, which stays valid as it is.
type CrashRecovery struct {
	Unspent bool
	Stop    [32]byte
	Closed  map[string]string // tenant ID to reason
}

func (c *tenantCheck) reasons() map[string]string {
	out := make(map[string]string, len(c.closed))
	for id, v := range c.closed {
		out[id] = v.reason
	}
	return out
}

// RecoverCrash finds the state that an interrupted run left and, when every
// check passes, publishes the stop that run could not write. The supervisor
// holds its exclusive lock and the claim of the run; guard rechecks both.
//
// It replaces the exact image of an idle checkpoint with the last recorded
// audit heads: a database and its anchor must contain them, and their whole
// chain must verify. A published checkpoint still requires the exact image.
func (l TenantLaunch) RecoverCrash(ctx context.Context, cfg Config, clk clock.Clock, guard func() bool) (r CrashRecovery, err error) {
	if ctx == nil || ctx.Err() != nil || clk == nil || guard == nil || !l.validFor(cfg, l.Version) || !guard() {
		return r, tenancy.ErrUnavailable
	}
	s := l.storage(cfg)
	if err := l.clearInterrupted(cfg); err != nil {
		return r, err
	}
	if l.First != "" {
		if _, err := s.readFirstStart(ctx, l.First); err == nil {
			return CrashRecovery{Unspent: true}, nil
		}
	}
	slot, dir, err := s.open(ctx)
	if err != nil {
		return r, installationFault("the start history or the stop records cannot be read")
	}
	defer slot.Key.Zero()
	defer func() {
		if dir.Close() != nil && err == nil {
			r, err = CrashRecovery{}, tenancy.ErrUnavailable
		}
	}()
	if pending, e := slot.Pending(ctx); e == nil {
		if pending == l.Previous {
			return CrashRecovery{Unspent: true}, nil
		}
		// The run stopped and published, but its supervisor did not record
		// it. The history and the exact files identify that stop.
		closed, e := l.checkIsolated(ctx, cfg, clk, pending)
		if e != nil {
			return r, e
		}
		return CrashRecovery{Stop: pending, Closed: closed}, nil
	}
	if slot.CheckPrevious(ctx, l.Previous) != nil {
		return r, installationFault("the start history does not belong to the interrupted run")
	}
	known, receipt, err := l.lastKnown(ctx, s, slot, dir)
	if err != nil {
		return r, err
	}
	c := newTenantCheck(known, false)
	c.keys = &keystore.Keystore{Vault: slot.Key, Clock: clk}
	defer func() {
		if c.release() != nil && err == nil {
			r, err = CrashRecovery{}, tenancy.ErrUnavailable
		}
	}()
	if err := c.recover(ctx); err != nil {
		return r, err
	}
	if !guard() || ctx.Err() != nil {
		return r, tenancy.ErrUnavailable
	}
	if err := c.room(); err != nil {
		return r, err
	}
	for i := range c.stop.Files {
		if !c.isClosed(i) {
			if err := c.settle(ctx, i); err != nil {
				return r, err
			}
		}
	}
	record := recoveredStop{splitStop: c.stop, Recovered: true}
	record.ID = store.NewID("stop")
	for i := range record.Files {
		if v, ok := c.closed[record.Files[i].Role.TenantID]; ok && i > 0 {
			record.Files[i] = v.last
			record.Closed = append(record.Closed, recoveredClosed{ID: v.last.Role.TenantID, Reason: v.reason})
		}
	}
	unwritable := installationFault("the start history or the stop records cannot be written")
	original, err := stopDirectoryInfo(dir)
	if err != nil || slot.CheckWritable(ctx, l.Previous) != nil || !writableStopDirectory(dir) {
		return r, unwritable
	}
	next, err := s.serviceRecord().writeRecovered(dir, record)
	if err != nil {
		return r, unwritable
	}
	now, err := stopDirectoryInfo(dir)
	if err != nil || !os.SameFile(original, now) || !c.unchanged() || !guard() || ctx.Err() != nil ||
		slot.Publish(ctx, l.Previous, next) != nil || slot.CheckPendingAfter(ctx, l.Previous, next) != nil || !guard() {
		return r, unwritable
	}
	if receipt != nil && !receipt.Invalidate() {
		return r, unwritable
	}
	return CrashRecovery{Stop: next, Closed: c.reasons()}, nil
}

// clearInterrupted removes the stages that a process left when it ended in the
// middle of a write. None of them is evidence: a stage counts only once it
// has its final name, and the history authenticates every final entry. The
// caller's exclusive lock and the database locks exclude another writer.
func (l TenantLaunch) clearInterrupted(cfg Config) (err error) {
	s := l.storage(cfg)
	locks, err := s.Origin.lockPair()
	if err != nil {
		if errors.Is(err, instancelock.ErrHeld) {
			return installationFault("another process still uses the databases")
		}
		return installationFault("the database directory cannot be locked")
	}
	defer func() { err = errors.Join(err, locks.Release()) }()
	stages := map[string][]string{
		s.External: {".migration.decision.pending", ".runtime.pending"},
		s.Records:  {stopWriteProbe, progressStage, restoredStage, ".live-" + hex.EncodeToString(l.Previous[:]) + ".receipt.pending"},
	}
	if l.First != "" {
		stages[l.First] = []string{".migration.first-start.spent.pending"}
	}
	for path, names := range stages {
		if err := clearStages(path, names); err != nil {
			return installationFault("an interrupted record could not be cleared")
		}
	}
	return nil
}

func clearStages(path string, names []string) error {
	var pin splitFlipPath
	if !pin.pinDir(path) {
		return tenancy.ErrUnavailable
	}
	dir, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	if info, err := stopDirectoryInfo(dir); err != nil || !os.SameFile(info, pin.file) {
		return tenancy.ErrUnavailable
	}
	changed := false
	for _, name := range names {
		info, err := dir.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return tenancy.ErrUnavailable
		}
		if err := dir.Remove(name); err != nil {
			return err
		}
		changed = true
	}
	if changed && !syncStopDirectory(dir) {
		return tenancy.ErrUnavailable
	}
	return nil
}

// lastKnown is what the databases have to match or contain, strongest first:
// the exact idle image, the recorded heads, or the consumed stop itself when
// no writer was opened after it.
func (l TenantLaunch) lastKnown(ctx context.Context, s splitRuntimeStore, slot splitrecovery.RuntimeSlot, dir *os.Root) (known splitStop, receipt *splitrecovery.LiveReceipt, err error) {
	fault := installationFault("the record of the interrupted run does not verify")
	file, err := openProgress(s.Records, slot.Key)
	if err != nil {
		return known, nil, fault
	}
	progress, found, err := file.read(s.binding(), l.Previous)
	if err != nil {
		return known, nil, fault
	}
	records := s.serviceRecord()
	switch {
	case found:
		known = splitStop{splitRuntimeStore: records, First: progress.First, Version: progress.Version, Upgrades: progress.Upgrades, Files: progress.Files}
	case l.Previous != [32]byte{}:
		stop, err := records.readStop(dir, l.Previous)
		if err != nil {
			return known, nil, fault
		}
		known = stop.splitStop
	default:
		return known, nil, installationFault("the first run left no record")
	}
	receipt, err = splitrecovery.NewLiveReceipt(s.Records, slot.Key, s.binding(), l.Previous)
	if err != nil {
		return known, nil, fault
	}
	if raw, e := receipt.Read(ctx); e == nil {
		var idle splitStop
		if json.Unmarshal(raw, &idle) != nil || idle.splitRuntimeStore != records || idle.digest() != stopDigest(raw) ||
			idle.Version != known.Version || idle.First != known.First || !slices.Equal(idle.Upgrades, known.Upgrades) {
			return known, nil, fault
		}
		files, ok := mergeIdle(idle.Files, known.Files)
		if !ok {
			return known, nil, fault
		}
		known.Files = files
	} else if _, e := dir.Lstat("live-" + hex.EncodeToString(l.Previous[:]) + ".receipt"); errors.Is(e, os.ErrNotExist) {
		receipt = nil
	} else {
		return known, nil, fault
	}
	if known.Version != l.Version || known.First.Plan == "" || len(known.Files) < 2 {
		return known, nil, fault
	}
	return known, receipt, nil
}

// mergeIdle takes the exact idle image of every database and checks it against
// the recorded heads. The heads can still name a tenant that was deleted just
// before the image: it stays in the list, and only the verified registry can
// say that it is gone.
func mergeIdle(idle, known []stoppedDatabase) ([]stoppedDatabase, bool) {
	if len(idle) < 2 || len(idle) > len(known) {
		return nil, false
	}
	out := slices.Clone(known)
	next := 0
	for i := range out {
		if next == len(idle) || idle[next].Role != out[i].Role {
			if i < 2 {
				return nil, false
			}
			continue
		}
		if idle[next].Head.Seq < out[i].Head.Seq {
			return nil, false
		}
		out[i] = idle[next]
		next++
	}
	return out, next == len(idle)
}

// recover verifies the files of the interrupted run. The platform's verified
// registry decides which tenants exist; the records only add what each one
// must contain.
func (c *tenantCheck) recover(ctx context.Context) (err error) {
	known := c.stop.Files[2:]
	c.stop.Files = c.stop.Files[:2:2]
	if err := c.lock(); err != nil {
		return err
	}
	platform, err := c.platform(ctx)
	if err != nil {
		return err
	}
	defer func() {
		if platform.Close() != nil && err == nil {
			err = tenancy.ErrUnavailable
		}
	}()
	q := platform.SQL()
	rows, err := store.ListTenants(ctx, q)
	if err != nil {
		return installationFault("the registered tenants cannot be read")
	}
	var created int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM main.audit_log WHERE action='tenant.created'
		AND seq>(SELECT seq FROM main.audit_log WHERE hash=?)`, c.pair.activationHash).Scan(&created); err != nil || created != len(rows)-1 {
		return installationFault("the registered tenants do not match the audit log")
	}
	last := make(map[string]stoppedDatabase, len(known))
	for _, item := range known {
		last[item.Role.TenantID] = item
	}
	hasDefault := false
	for _, row := range rows {
		if row.Default {
			hasDefault = row.ID == c.pair.tenant && !hasDefault
			continue
		}
		if row.State == "deleted" {
			// The run ended before it recorded that the tenant is gone. What
			// is left of its files, the next start removes.
			delete(last, row.ID)
			continue
		}
		item, ok := last[row.ID]
		delete(last, row.ID)
		if !ok {
			// Created after the last record. The creation event in the
			// verified platform log is its only predecessor.
			item = stoppedDatabase{Role: store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: c.stop.Origin.Installation}}
			if err := q.QueryRowContext(ctx, `SELECT seq,hash,seq FROM main.audit_log WHERE action='tenant.created' AND object_type='tenant'
				AND outcome='ok' AND object_id=? ORDER BY seq LIMIT 1`, row.ID).Scan(&item.Created.Seq, &item.Created.Hash, &item.Created.Rows); err != nil {
				return installationFault("a registered tenant has no creation record")
			}
		}
		item.Suspended = closedState(row.State)
		if _, err := cellpath.CellPath(c.stop.Origin.Original, row); err != nil {
			return installationFault("a registered tenant has no valid location")
		}
		c.stop.Files = append(c.stop.Files, item)
	}
	if !hasDefault || len(last) != 0 {
		return installationFault("the registered tenants do not match the last record")
	}
	sortTenants(c.stop.Files)
	for i := 2; i < len(c.stop.Files); i++ {
		if err := c.pin(i); err != nil {
			return err
		}
	}
	return c.tenants(ctx, platform)
}

// room requires space for the WAL pages that move into the databases.
func (c *tenantCheck) room() error {
	var need int64
	for i := range c.stop.Files {
		if path, err := c.stop.path(i); err == nil && !c.isClosed(i) {
			if info, err := os.Lstat(path + "-wal"); err == nil {
				need += info.Size()
			}
		}
	}
	if need == 0 {
		return nil
	}
	free, err := freeSpace(filepath.Dir(c.stop.Origin.Original))
	if err != nil || free < need {
		return installationFault(fmt.Sprintf("not enough free disk space for the databases: %d MiB needed", need>>20+1))
	}
	return nil
}

// checkIsolated verifies the unspent stop named by digest. Tenants that fail
// are returned, not reported as an error.
func (l TenantLaunch) checkIsolated(ctx context.Context, cfg Config, clk clock.Clock, digest [32]byte) (closed map[string]string, err error) {
	if ctx == nil || ctx.Err() != nil || clk == nil || digest == [32]byte{} || l.Version == "" || cfg.KEKVersion > 1 ||
		(l.First != "") == (l.Previous != [32]byte{}) {
		return nil, tenancy.ErrUnavailable
	}
	s := l.storage(cfg)
	slot, dir, err := s.open(ctx)
	if err != nil {
		return nil, installationFault("the start history or the stop records cannot be read")
	}
	defer slot.Key.Zero()
	record, readErr := s.serviceRecord().readStop(dir, digest)
	if dir.Close() != nil || readErr != nil || !l.names(record) {
		return nil, installationFault("the record of the last stop does not verify")
	}
	pending := func() bool {
		if digest != l.Previous {
			return slot.CheckPendingAfter(ctx, l.Previous, digest) == nil
		}
		got, e := slot.Pending(ctx)
		return e == nil && got == digest
	}
	if !pending() {
		return nil, installationFault("the last stop was already used or is not the latest")
	}
	c := newTenantCheck(record.splitStop, true)
	c.keys = &keystore.Keystore{Vault: slot.Key, Clock: clk}
	defer func() {
		if c.release() != nil && err == nil {
			closed, err = nil, tenancy.ErrUnavailable
		}
	}()
	if err := c.lock(); err != nil {
		return nil, err
	}
	c.keepClosed(record)
	if err := c.verify(ctx); err != nil {
		return nil, err
	}
	if !pending() {
		return nil, tenancy.ErrUnavailable
	}
	return c.reasons(), nil
}

// CheckSuccessor confirms the launch that a supervisor published for the stop
// after l when it was interrupted before retiring the old claim.
func (l TenantLaunch) CheckSuccessor(ctx context.Context, cfg Config, clk clock.Clock, next TenantLaunch) error {
	want := l
	want.First, want.Previous = "", next.Previous
	if next != want || next.Previous == l.Previous {
		return tenancy.ErrUnavailable
	}
	_, err := l.checkIsolated(ctx, cfg, clk, next.Previous)
	return err
}

func (l TenantLaunch) names(r recoveredStop) bool {
	return len(r.Files) >= 2 && r.Version == l.Version && r.First.Plan != "" && r.ID != ""
}

// keepClosed carries a refusal over when the record holds no exact bytes to
// compare. With exact bytes the files are checked again, so the right copy
// opens the tenant at the next start.
func (c *tenantCheck) keepClosed(r recoveredStop) {
	for _, v := range r.Closed {
		for i := range c.stop.Files {
			if i > 0 && c.stop.Files[i].Role.TenantID == v.ID && (c.stop.Files[i].Main == [32]byte{} || c.stop.Files[i].Anchor == [32]byte{}) {
				c.refuse(i, tenantFault(v.Reason))
			}
		}
	}
}

// startIsolated is the supervised start. It repeats the full verification
// under the locks that the service keeps, consumes the stop once and opens
// the platform with every tenant that passed.
func (l TenantLaunch) startIsolated(ctx context.Context, cfg Config, opt Options) (*App, error) {
	s := l.storage(cfg)
	if opt.live == nil || l.Previous == [32]byte{} {
		return nil, tenancy.ErrUnavailable
	}
	slot, dir, err := s.open(ctx)
	if err != nil {
		return nil, installationFault("the start history or the stop records cannot be read")
	}
	defer slot.Key.Zero()
	defer dir.Close()
	record, err := s.readStop(dir, l.Previous)
	if pending, e := slot.Pending(ctx); err != nil || e != nil || pending != l.Previous || !l.names(record) {
		return nil, installationFault("the record of the last stop does not verify or was already used")
	}
	c := newTenantCheck(record.splitStop, true)
	started := false
	defer func() {
		if !started {
			_ = c.release()
		}
	}()
	if err := c.lock(); err != nil {
		return nil, err
	}
	c.keepClosed(record)
	var refusal error
	c.pair.beforeWriters = func(keys *keystore.Keystore) error {
		c.keys = keys
		if refusal = c.verify(ctx); refusal != nil {
			return refusal
		}
		original, err := stopDirectoryInfo(dir)
		if err != nil || !writableStopDirectory(dir) {
			refusal = installationFault("the stop records cannot be written")
			return refusal
		}
		now, err := stopDirectoryInfo(dir)
		if err != nil || !os.SameFile(original, now) || ctx.Err() != nil || slot.Consume(ctx, l.Previous) != nil || ctx.Err() != nil || !c.unchanged() {
			refusal = installationFault("the last stop could not be used")
			return refusal
		}
		c.pair.runtimeParent = l.Previous
		opt.live.closed = c.closed
		return nil
	}
	next := &App{Config: cfg, Log: opt.Log, initialPair: c.pair}
	if next.start(ctx, opt) != nil {
		if refusal != nil {
			return nil, refusal
		}
		return nil, tenancy.ErrUnavailable
	}
	if ctx.Err() != nil {
		_ = next.release()
		return nil, tenancy.ErrUnavailable
	}
	if record.Recovered {
		if err := next.Audit.Append(ctx, audit.Event{Actor: "system", Action: "service.recovered", ObjectType: "system", ObjectID: "service", Outcome: audit.OutcomeOK,
			Detail: map[string]any{"closedTenants": len(c.closed)}}); err != nil {
			_ = next.release()
			return nil, tenancy.ErrUnavailable
		}
	}
	started = true
	return next, nil
}
