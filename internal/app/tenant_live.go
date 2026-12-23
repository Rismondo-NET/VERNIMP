package app

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A live receipt is a proof of an exact idle image, never a successful
// process exit. Its directory has to share the authority's rollback protection.
// All live SQLite writers in the generation use the same invalidation fence.
type liveCheckpoint struct {
	mu            sync.Mutex
	receipt       *splitrecovery.LiveReceipt
	dirty         chan struct{}
	changes       uint64
	armed, failed bool
	status        atomic.Uint32
	// file and moved keep the last known heads for a start after a crash.
	file  *progressFile
	moved chan struct{}
	// writing covers reading the heads and storing them, so that an older
	// reading never replaces a newer one.
	writing sync.Mutex
	// stopImage ends the image that is being read. A tenant that closes must
	// not wait for a scan of every database.
	stopImage context.CancelFunc
	// closed is fixed before the first request. Only a verified supervised
	// start sets it, and only then can a tenant stay closed on its own.
	closed map[string]closedTenant
	// launch is what the supervisor started. A backup keeps it.
	launch TenantLaunch
}

const (
	livePending uint32 = iota
	livePublished
	liveBlocked
)

// This observation must not wait on a stalled filesystem or open a
// database. Only the offline command can verify recovery eligibility.
func (c *liveCheckpoint) observation() string {
	switch c.status.Load() {
	case livePublished:
		return "published"
	case liveBlocked:
		return "blocked"
	default:
		return "pending"
	}
}

// directory is where the start records live. It is fixed before the first request.
func (c *liveCheckpoint) directory() string {
	if c.file == nil {
		return ""
	}
	return c.file.dir
}

// A filesystem call can outlive its context. Bound the writer's wait,
// never the durability requirement. On failure abandon the receipt and
// veto all future commits. The service must exit without releasing keys
// or locks in-process in that case, just as for undrained requests.
func (c *liveCheckpoint) persist(ctx context.Context, write func(context.Context) bool) bool {
	if c.failed {
		return false
	}
	c.status.Store(livePending)
	scope, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	ok := boundedReceipt(scope, write)
	if !ok {
		c.failed = true
		c.status.Store(liveBlocked)
	}
	return ok
}

func boundedReceipt(ctx context.Context, write func(context.Context) bool) bool {
	result := make(chan bool, 1)
	go func() {
		ok := false
		defer func() {
			_ = recover()
			result <- ok
		}()
		ok = ctx.Err() == nil && write(ctx)
	}()
	select {
	case ok := <-result:
		return ok && ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

// SQLite calls this before making a change durable. Never call back into
// SQLite here or while holding mu. An aborted transaction can leave us
// without a recovery receipt. It cannot leave an obsolete receipt usable.
func (c *liveCheckpoint) beforeCommit() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return false
	}
	c.changes++
	if c.armed {
		if !c.persist(context.Background(), func(context.Context) bool { return c.receipt.Invalidate() }) {
			return false
		}
		c.armed = false
	}
	select {
	case c.dirty <- struct{}{}:
	default:
	}
	c.signal()
	return true
}

func (c *liveCheckpoint) initialize(ctx context.Context, pair *splitStartPair, v *vault.Vault) bool {
	if pair == nil || pair.live != nil || c.receipt != nil || pair.storage.Origin != pair.origin {
		return false
	}
	s := pair.storage
	receipt, err := splitrecovery.NewLiveReceipt(s.Records, v, s.binding(), pair.runtimeParent)
	if err != nil || receipt.CheckEmpty(ctx) != nil {
		return false
	}
	// Durable before the first writer opens. Without this file the databases
	// have to match the consumed stop exactly.
	file, err := openProgress(s.Records, v)
	if err != nil {
		return false
	}
	pair.live = c
	start := pair.baseline()
	pair.live = nil
	if !file.write(ctx, start) || !file.removeOthers(pair.runtimeParent) {
		return false
	}
	c.file, c.moved = file, make(chan struct{}, 1)
	c.receipt = receipt
	c.dirty = make(chan struct{}, 1)
	return true
}

func (c *liveCheckpoint) monitor(ctx context.Context, a *App, clk clock.Clock) (func() bool, error) {
	pair := a.initialPair
	if pair == nil || pair.live != c || c.receipt == nil || clk == nil || ctx.Err() != nil {
		return nil, tenancy.ErrUnavailable
	}
	// Capture before the first request. If work cannot be certified, the
	// ordinary service can still drain and produce its own clean stop.
	if !c.capture(a, ctx) {
		return nil, tenancy.ErrUnavailable
	}
	run, cancel := context.WithCancel(ctx)
	followed := make(chan struct{})
	go func() {
		defer close(followed)
		a.keep(run, "checkpoint", func(ctx context.Context) { c.follow(ctx, a, clk) })
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.keep(run, "checkpoint", func(run context.Context) { c.publish(run, a, clk) })
	}()
	return func() bool {
		cancel()
		<-done
		<-followed
		return c.beforeCommit()
	}, nil
}

func (c *liveCheckpoint) publish(run context.Context, a *App, clk clock.Clock) {
	var rest time.Duration
	for {
		// Reading a large installation takes long. Spend at most a
		// small part of the time on it.
		if rest > 0 && clk.Sleep(run, rest) != nil {
			return
		}
		// A fixed two-second scan can repeatedly collide with the
		// scheduler's default tick. Coalesce each burst of commits.
		select {
		case <-run.Done():
			return
		case <-c.dirty:
			if clk.Sleep(run, 150*time.Millisecond) != nil {
				return
			}
		case <-clk.After(5 * time.Second):
		}
		begin := clk.Now()
		if !c.capture(a, run) {
			return
		}
		rest = 0
		if took := clk.Now().Sub(begin); took > time.Second {
			rest = min(20*took, 30*time.Minute)
		}
	}
}

func (c *liveCheckpoint) capture(a *App, ctx context.Context) bool {
	c.mu.Lock()
	epoch, armed, failed := c.changes, c.armed, c.failed
	c.mu.Unlock()
	if failed || armed || ctx.Err() != nil {
		return !failed
	}
	scope, cancel := clock.WithTimeout(ctx, 10*time.Second+readTime(a.liveBytes()))
	defer cancel()
	c.mu.Lock()
	c.stopImage = cancel
	c.mu.Unlock()
	record, ok := a.liveImage(scope)
	if !ok || scope.Err() != nil {
		return true
	}
	data, e := json.Marshal(record)
	if e != nil || len(data) > maxStopRecord {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return false
	}
	if epoch != c.changes || ctx.Err() != nil {
		return true
	}
	// Finish an exclusive publication even if a stop signal arrives.
	if !c.persist(ctx, func(write context.Context) bool { return c.receipt.Publish(write, data) == nil }) {
		return false
	}
	c.armed = true
	c.status.Store(livePublished)
	return true
}

func (c *liveCheckpoint) interrupt() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopImage != nil {
		c.stopImage()
	}
}

// touch asks for a new image and new heads although nothing was committed: the
// set of open databases changed.
func (c *liveCheckpoint) touch() {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case c.dirty <- struct{}{}:
	default:
	}
	c.signal()
}

// readTime allows for a slow disk, 20 MB/s, when every byte has to be read.
func readTime(size int64) time.Duration {
	return time.Duration(size/(20<<20)) * time.Second
}

func (a *App) liveBytes() (total int64) {
	for _, owner := range append([]*App{a}, a.cells()...) {
		for _, suffix := range []string{"", "-wal"} {
			if info, err := os.Lstat(owner.DB.Path() + suffix); err == nil {
				total += info.Size()
			}
		}
	}
	return total
}

// Read each database from one snapshot and confirm it under a writer
// reservation. A concurrent commit in any cell invalidates this entire pass. Ordinary access never waits for a
// full scan of all cells under a single cross-database lock.
func (a *App) liveImage(ctx context.Context) (splitStop, bool) {
	var zero splitStop
	pair := a.initialPair
	if pair == nil || pair.live == nil || a.chainAlert.Load() || !splitPlatformReady(ctx, a.Platform.DB.SQL(), pair.activationHash) {
		return zero, false
	}
	rows, e := store.ListTenants(ctx, a.Platform.DB.SQL())
	if e != nil || !pair.matchesRegistry(a.splitBase, rows) {
		return zero, false
	}
	cells := append([]*App(nil), a.cells()...)
	sort.Slice(cells, func(i, j int) bool {
		if cells[i].Default != cells[j].Default {
			return cells[i].Default
		}
		return cells[i].ID < cells[j].ID
	})
	if len(cells) == 0 || !cells[0].Default {
		return zero, false
	}
	stop := splitStop{splitRuntimeStore: pair.storage, First: pair.first, Version: pair.version, ID: store.NewID("stop"), Upgrades: slices.Clone(pair.upgrades)}
	for _, owner := range append([]*App{a}, cells...) {
		item, ok := a.liveDatabase(ctx, owner)
		if !ok {
			return zero, false
		}
		stop.Files = append(stop.Files, item)
	}
	for path, pin := range pair.pins() {
		if pin.active {
			continue
		}
		item, ok := a.stoppedSuspension(ctx, path, pin)
		if !ok {
			return zero, false
		}
		stop.Files = append(stop.Files, item)
	}
	additional := stop.Files[2:]
	sort.Slice(additional, func(i, j int) bool { return additional[i].Role.TenantID < additional[j].Role.TenantID })
	return stop, len(liveTenants(rows)) == len(stop.Files)-1 && ctx.Err() == nil
}

// liveDatabase describes one open database. It keeps the tenant from closing
// its files meanwhile.
func (a *App) liveDatabase(ctx context.Context, owner *App) (stoppedDatabase, bool) {
	var zero stoppedDatabase
	pair := a.initialPair
	done, ok := owner.useDB()
	if !ok {
		return zero, false
	}
	defer done()
	path := owner.DB.Path()
	info, err := os.Lstat(path)
	if err != nil || !pair.matches(path, info) || owner.chainAlert.Load() || !noCrashConflict(path) {
		return zero, false
	}
	item := stoppedDatabase{Role: store.DatabaseRole{Role: "platform"}}
	if owner != a {
		if !owner.admission.open() || !owner.drainedForHandoff(ctx, true) {
			return zero, false
		}
		item.Role = store.DatabaseRole{Role: "tenant", TenantID: string(owner.ID), PlatformInstanceID: pair.origin.Installation}
		if !owner.Default {
			pin := pair.pins()[path]
			if pin == nil || !pin.active || pin.fresh {
				return zero, false
			}
			item.Created = pin.created
		}
	}
	if owner.writeAnchor(ctx) != nil {
		return zero, false
	}
	item.Instance, _, err = store.GetInstance(ctx, owner.DB.SQL())
	if err != nil || item.Instance == "" {
		return zero, false
	}
	item.Head, err = owner.Audit.Head(ctx)
	if err != nil || !stoppedAnchor(ctx, owner.DB.SQL(), path, item.Head) {
		return zero, false
	}
	anchor, e := os.Lstat(path + ".audit-anchor")
	if e != nil {
		return zero, false
	}
	item.Anchor, e = boundedClosedHash(path+".audit-anchor", anchor, anchor.Size())
	if e != nil {
		return zero, false
	}
	ledger, ok := item.stoppedLedger(ctx, owner.DB.SQL(), path, owner.Keys)
	if !ok {
		return zero, false
	}
	item.Ledger = ledger
	// A deletion writes its intent under the same writer reservation.
	err = owner.DB.WithFrozenImage(ctx, func(sum [32]byte) error {
		if now, err := closedLedger(path); err != nil || now != ledger {
			return store.ErrConflict
		}
		item.Main = sum
		return nil
	})
	if err != nil || item.Main == [32]byte{} {
		return zero, false
	}
	return item, true
}
