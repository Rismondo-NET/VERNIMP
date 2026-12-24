package app

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// The registry says which tenants are in service. One pass compares it with
// the tenants that are open and moves one towards the other: it opens a new or
// reactivated tenant, ends a suspension, closes a suspended tenant's database
// and deletes a tenant when its wait is over. Every step reads its state from
// the registry, so a service that stopped anywhere in between just goes on.
const (
	tenantsEvery = time.Second
	// tenantRetryEvery is how long a failed step waits before the next try.
	tenantRetryEvery = time.Minute
)

const tenantOpenFailed = "The tenant could not be opened. VERNIMP tries again every minute. The log of the service has the cause."

// tenantRuntime belongs to the platform owner of a split installation.
type tenantRuntime struct {
	mu   sync.RWMutex // guards App.splitCells
	open func(context.Context, store.Tenant) (*App, error)

	serving sync.Mutex // guards start and stops
	start   func(*App) func()
	stops   map[*App]func()

	locks sync.Map // tenant ID to tenantLock, see lifecycle

	// Of the tenants pass only.
	retry  map[string]time.Time
	passed time.Time // the last pass
	steady time.Time // no deletion ends before this, see watchClock
}

// cells are the tenants that are open now. It is nil on an installation that is
// not split. The slice is replaced as a whole and never written.
func (a *App) cells() []*App {
	a.tenants.mu.RLock()
	defer a.tenants.mu.RUnlock()
	return a.splitCells
}

// publishTenants makes exactly these tenants reachable, for requests, agents,
// protocols and the platform's own journal entries.
func (a *App) publishTenants(open []*App) error {
	open = append(make([]*App, 0, len(open)), open...)
	cells := make([]*tenancy.Cell, 0, len(open))
	journals := make(map[string]audit.TenantJournal, len(open))
	for _, child := range open {
		child.DB.Serve(false)
		cells = append(cells, child.Cell)
		journals[string(child.ID)] = audit.TenantJournal{Writer: child.Audit, Generation: child.Generation, Default: child.Default,
			Ready: func() bool { return !a.chainAlert.Load() && !child.chainAlert.Load() && child.admission.open() },
			Enter: func() (func(), bool) { return child.admission.leave, child.admission.enter() }}
	}
	if err := a.registry.Replace(cells...); err != nil {
		return err
	}
	a.Platform.Audit.BindTenantJournals(journals)
	a.tenants.mu.Lock()
	defer a.tenants.mu.Unlock()
	a.splitCells = open
	return nil
}

// serve starts the background work of every open tenant and remembers how to
// start that of a tenant that opens later.
func (t *tenantRuntime) serve(start func(*App) func(), open []*App) {
	t.serving.Lock()
	defer t.serving.Unlock()
	t.start, t.stops = start, make(map[*App]func())
	for _, b := range open {
		t.stops[b] = start(b)
	}
}

func (t *tenantRuntime) serveOne(b *App) {
	t.serving.Lock()
	defer t.serving.Unlock()
	if t.start != nil && t.stops[b] == nil {
		t.stops[b] = t.start(b)
	}
}

func (t *tenantRuntime) stopOne(b *App) {
	t.serving.Lock()
	stop := t.stops[b]
	delete(t.stops, b)
	t.serving.Unlock()
	if stop != nil {
		stop()
	}
}

func (t *tenantRuntime) stopServing() {
	t.serving.Lock()
	stops := t.stops
	t.start, t.stops = nil, nil
	t.serving.Unlock()
	for _, stop := range stops {
		stop()
	}
}

// runBackground is registerBackground with a way to end the work of one tenant
// without waiting for it.
func (a *App) runBackground(ctx context.Context, s *processwork.Scheduler, interval time.Duration) func() {
	ctx, cancel := context.WithCancel(ctx)
	a.endWork.Store(&cancel)
	stop := a.registerBackground(ctx, s, interval)
	return func() {
		cancel()
		stop()
	}
}

// cutWork ends what the tenant still does: its requests and its jobs. A job
// leaves the intent of its open step behind, which the next run reads back
// before it repeats anything.
func (a *App) cutWork() {
	a.retired.Store(true)
	if cancel := a.endWork.Load(); cancel != nil {
		(*cancel)()
	}
	a.admission.cancelRequests()
}

// useDB keeps the database of a tenant open while something reads it that has
// no admission. A closed tenant is refused.
func (a *App) useDB() (done func(), ok bool) {
	a.dbUse.RLock()
	if a.dbClosed {
		a.dbUse.RUnlock()
		return nil, false
	}
	return a.dbUse.RUnlock, true
}

// TenantsPass does the next step of every tenant that needs one.
func (a *App) TenantsPass(ctx context.Context) {
	if a.chainAlert.Load() || a.registry == nil || a.tenants.open == nil {
		return
	}
	ctx = a.Platform.DB.MaintenanceContext(ctx)
	q := a.Platform.DB.SQL()
	// A restored platform database may ask for something that was taken back
	// since. A person looks at it first.
	if held, err := backup.Quarantined(ctx, q); err != nil || held {
		return
	}
	a.watchClock()
	rows, err := store.ListTenants(ctx, q)
	if err != nil {
		return
	}
	changes, err := store.ListTenantTransitions(ctx, q)
	if err != nil {
		return
	}
	pending := make(map[string]store.TenantTransition, len(changes))
	for _, c := range changes {
		pending[c.TenantID] = c
	}
	for _, row := range rows {
		if ctx.Err() != nil {
			return
		}
		if row.Default || a.waits(row.ID) {
			continue
		}
		if err := a.stepTenant(ctx, row, pending[row.ID]); err != nil && ctx.Err() == nil {
			if a.tenants.retry == nil {
				a.tenants.retry = make(map[string]time.Time)
			}
			a.tenants.retry[row.ID] = a.now().Add(tenantRetryEvery)
			a.Log.Error("a step of a tenant failed; VERNIMP tries it again", "tenant", row.ID, "error", err.Error())
		}
	}
}

func (a *App) now() time.Time { return a.Platform.Auth.Clock.Now() }

func (a *App) waits(id string) bool {
	next, ok := a.tenants.retry[id]
	if ok && !a.now().Before(next) {
		delete(a.tenants.retry, id)
		ok = false
	}
	return ok
}

// clockDoubt is how long the clock must have run evenly before a deletion ends.
const clockDoubt = time.Hour

// watchClock notices a start and a jump of the clock. A deletion cannot be
// taken back, so it waits until the clock has run evenly for a while: a wrong
// time that is corrected soon erases nobody early.
func (a *App) watchClock() {
	// Without the monotonic reading, which does not show a jump.
	now, last := a.now().Round(0), a.tenants.passed
	if last.IsZero() || now.Before(last) || now.Sub(last) > clockDoubt {
		a.tenants.steady = now.Add(clockDoubt)
	}
	a.tenants.passed = now
}

// stepTenant does the next thing for one tenant, or nothing. row and change
// only say whether to look closer: a request may have changed both since they
// were read. What happens is decided under the lifecycle lock.
func (a *App) stepTenant(ctx context.Context, row store.Tenant, change store.TenantTransition) error {
	if a.nextStep(row, change) == nil {
		return nil
	}
	lock := a.lifecycle(row.ID)
	if !lock.TryLock() {
		return nil // somebody changes this tenant; the next pass looks again
	}
	defer lock.Unlock()
	q := a.Platform.DB.SQL()
	row, err := store.GetTenant(ctx, q, row.ID)
	if err != nil {
		return err
	}
	if change, err = store.GetTenantTransition(ctx, q, row.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if step := a.nextStep(row, change); step != nil {
		return step(ctx)
	}
	return nil
}

// nextStep is what a tenant in this state needs, or nil.
func (a *App) nextStep(row store.Tenant, change store.TenantTransition) func(context.Context) error {
	child := a.child(withID(row.ID))
	switch {
	case row.State == "deleted":
		if change.Kind == store.TenantErasing {
			return func(ctx context.Context) error { return a.removeDeletedTenant(ctx, row.ID) }
		}
	case row.State == "active" && change.Kind == store.TenantSuspending:
		return func(ctx context.Context) error { return a.finishSuspension(ctx, row, change, child) }
	case child != nil && (closedState(row.State) || child.retired.Load()):
		// Suspended, or its suspension was taken back after its work was cut.
		// The next pass opens the second one again.
		return func(ctx context.Context) error { return a.closeTenantDatabase(ctx, child) }
	case row.State == "active" && child != nil:
		// Its suspension did not take place, and the request that tried it
		// could not read that. A failed restore keeps its tenant closed.
		if !child.admission.open() && !child.chainAlert.Load() {
			return func(ctx context.Context) error { a.reopenAfterUndo(ctx, child); return nil }
		}
	case row.State == "active" && a.tenantRefusal(row.ID) == "":
		return func(ctx context.Context) error { return a.openTenant(ctx, row) }
	case row.State == "deleting" && a.deletionDue(change):
		return func(ctx context.Context) error { return a.finishDeletion(ctx, row.ID) }
	case closedState(row.State) && a.needsPin(row):
		return func(ctx context.Context) error { return a.pinClosedTenant(ctx, row) }
	}
	return nil
}

// adoptPin returns a copy of the pin of an added tenant. The files of one that
// was created since the start become part of the running installation here,
// under their own lock, whatever becomes of the opening. Without a supervised
// start there are no pins.
func (a *App) adoptPin(ctx context.Context, row store.Tenant) (path string, pin *reloadCell, err error) {
	path, err = a.tenantPath(row)
	pair := a.initialPair
	if err != nil || pair == nil {
		return path, nil, err
	}
	if pin = pair.pins()[path]; pin != nil {
		copied := *pin
		return path, &copied, nil
	}
	raw, found := pair.pending.Load(path)
	if !found {
		return path, nil, tenancy.ErrUnavailable
	}
	copied := *raw.(*reloadCell)
	copied.lock, err = instancelock.AcquireOffline(path+".lock", nil)
	if err != nil {
		return path, nil, tenancy.ErrUnavailable
	}
	if !copied.lock.MatchesOffline(path+".lock") || !copied.hasCreation(ctx, a.Platform.DB.SQL()) || !copied.matches(path) {
		return path, nil, errors.Join(tenancy.ErrUnavailable, copied.lock.Release())
	}
	adopted := copied
	pair.setPin(path, &adopted)
	pair.pending.Delete(path)
	return path, &copied, nil
}

// openTenant takes a tenant into service without a restart. The record of what
// was committed is written first: from the first byte on, the exact files that
// it named no longer exist.
func (a *App) openTenant(ctx context.Context, row store.Tenant) error {
	path, pin, err := a.adoptPin(ctx, row)
	if err != nil {
		return a.openFailed(ctx, row, err)
	}
	if pair := a.initialPair; pair != nil {
		if pin.fresh && !pin.matches(path) {
			return a.openFailed(ctx, row, errors.New("the files of the tenant changed while it was closed"))
		}
		if !pin.fresh && !a.followPin(ctx, path, pin) {
			return a.openFailed(ctx, row, errors.New("the database does not continue the last recorded state"))
		}
		pin.active, pin.fresh = true, false
		pair.setPin(path, pin)
		if !pin.matchesState(ctx, a.Platform.DB.SQL()) || pair.live != nil && !pair.live.recordNow(ctx, a) {
			return a.openFailed(ctx, row, errors.New("the start records could not be updated"))
		}
	}
	child, err := a.tenants.open(ctx, row)
	if err != nil {
		return a.openFailed(ctx, row, err)
	}
	if err := a.publishTenants(append(slices.Clone(a.cells()), child)); err != nil {
		_ = child.releaseChild(true)
		return a.openFailed(ctx, row, err)
	}
	a.tenants.serveOne(child)
	child.Log.Info("the tenant is in service")
	return a.Platform.Audit.CloseAlert(ctx, a.Platform.DB.SQL(), "tenant", row.ID, cellUnavailable)
}

func (a *App) openFailed(ctx context.Context, row store.Tenant, cause error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	reason := tenantOpenFailed
	if errors.Is(cause, faultNetwork) {
		reason = string(faultNetwork)
	}
	return errors.Join(cause, a.Platform.Audit.RaiseAlert(ctx, a.Platform.DB.SQL(), "tenant", row.ID, cellUnavailable, reason))
}

// followPin moves the recorded head of a tenant whose last opening failed
// after its first write. The database must still contain that head.
func (a *App) followPin(ctx context.Context, path string, pin *reloadCell) bool {
	if !noStoppedSidecars(path) {
		return false
	}
	db, err := store.OpenSnapshot(ctx, path)
	if err != nil {
		return false
	}
	defer db.Close()
	return db.Tx(ctx, func(tx *sql.Tx) error {
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil || !containsHead(ctx, tx, pin.head) || audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) != nil {
			return tenancy.ErrUnavailable
		}
		pin.head = head
		return nil
	}) == nil
}

// closeTenantDatabase ends the service of a tenant that takes no more work and
// closes its files. Until the registry lets it open again nobody writes them.
func (a *App) closeTenantDatabase(ctx context.Context, child *App) error {
	child.admission.fence()
	child.cutWork()
	if child.admission.count() != 0 {
		return nil
	}
	open := slices.DeleteFunc(slices.Clone(a.cells()), func(b *App) bool { return b == child })
	if err := a.publishTenants(open); err != nil {
		return err
	}
	a.tenants.stopOne(child)
	pair := a.initialPair
	if pair != nil && pair.live != nil {
		pair.live.interrupt()
	}
	path := child.DB.Path()
	child.dbUse.Lock()
	defer child.dbUse.Unlock()
	child.dbClosed = true
	// The requests have ended, so nothing follows this flush.
	ctx = context.WithoutCancel(ctx)
	flushed := child.Audit.Flush(ctx, true)
	head, headErr := child.Audit.Head(ctx)
	checkpointStopped(ctx, child.DB)
	err := errors.Join(flushed, headErr, child.releaseChild(true))
	if pair != nil {
		if pin := pair.pins()[path]; pin != nil {
			next := *pin
			next.active, next.fresh = false, false
			if headErr == nil {
				next.head = head
			}
			if e := next.capture(path); e != nil {
				next.fresh = false
				err = errors.Join(err, errors.New("the closed files of the tenant could not be read"))
			}
			pair.setPin(path, &next)
			if pair.live != nil {
				pair.live.touch()
			}
		}
	}
	return err
}

// needsPin says that nobody has recorded the exact files of a closed tenant: it
// was suspended before its first start, or its files could not be read when it
// was closed. A clean stop needs them.
func (a *App) needsPin(row store.Tenant) bool {
	pair := a.initialPair
	if pair == nil || a.tenantRefusal(row.ID) != "" {
		return false
	}
	path, err := a.tenantPath(row)
	if err != nil {
		return true // pinClosedTenant reports it
	}
	pin := pair.pins()[path]
	return pin == nil || pin.active || !pin.fresh
}

func (a *App) pinClosedTenant(ctx context.Context, row store.Tenant) error {
	path, pin, err := a.adoptPin(ctx, row)
	if err != nil {
		return err
	}
	pin.active = false
	if err := pin.capture(path); err != nil {
		return err
	}
	pair := a.initialPair
	pair.setPin(path, pin)
	if pair.live != nil {
		pair.live.touch()
	}
	return nil
}
