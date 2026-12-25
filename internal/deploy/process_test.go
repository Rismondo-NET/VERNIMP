package deploy

import (
	"context"
	"database/sql"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type writeProbe struct {
	Retirement
	step engine.Step
}

func (writeProbe) Gate(context.Context, engine.Job, string) error                { return nil }
func (writeProbe) Starts(context.Context, *sql.Tx, engine.Job) (wait, err error) { return nil, nil }
func (w writeProbe) Steps(engine.Job) []engine.Step                              { return []engine.Step{w.step} }

type observedAdapter struct {
	synthAdapter
	seen chan struct{}
}

func (a observedAdapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	a.seen <- struct{}{}
	return a.synthAdapter.Identity(ctx, t)
}

type silentAdapter struct{ synthAdapter }

func (silentAdapter) Identity(context.Context, adapters.Target) (string, error) { return "", nil }

func TestMissingDeviceIdentity(t *testing.T) {
	w := newInitWorld(t)
	w.d.Adapters = adapters.NewRegistry(silentAdapter{synthAdapter{w.place}})
	p := store.ConnectionProfile{ID: "silent", Name: "silent", Adapter: synthType, Host: "silent.example.test", Port: 443, Environment: store.EnvLab, Created: w.clk.Now()}
	w.must(store.CreateConnectionProfile(t.Context(), w.db.SQL(), p))
	if _, err := w.d.target(t.Context(), p.ID); err == nil {
		t.Fatal("target escaped without an identity")
	}
	got, err := store.GetConnectionProfile(t.Context(), w.db.SQL(), p.ID)
	w.must(err)
	if got.DeviceIdentity != "" {
		t.Fatal("recorded a fabricated identity")
	}
}

// The synthetic Identity is local and never consults Done. Observe the wait
// select in LockDevice without sleeping or adding hooks to the lock itself.
type deviceWaitProbe struct {
	context.Context
	waiting chan struct{}
}

func (p deviceWaitProbe) Done() <-chan struct{} {
	select {
	case p.waiting <- struct{}{}:
	default:
	}
	return p.Context.Done()
}

func TestDuplicateDeviceFirstContact(t *testing.T) {
	w := newInitWorld(t)
	ctx, cancel := context.WithCancel(t.Context())
	w.eng.Concurrency = 2
	first, release := make(chan struct{}), make(chan struct{})
	waiting := make(chan struct{}, 1)
	defer func() { cancel(); w.eng.Stop() }()
	w.eng.Register("contact", writeProbe{step: engine.Step{Name: "identify", Do: func(ctx context.Context, j engine.Job) error {
		if j.IdempotencyKey == "second" {
			p, err := store.GetConnectionProfile(ctx, w.db.SQL(), j.SubjectID)
			if err != nil {
				return err
			}
			err = w.d.checkIdentity(deviceWaitProbe{ctx, waiting}, p, adapters.Target{})
			if processwork.LockDevice(ctx, "other") == nil {
				t.Error("second pass reached its result without holding the device")
			}
			return err
		}
		if _, err := w.d.target(ctx, j.SubjectID); err != nil {
			return err
		}
		if j.IdempotencyKey == "first" {
			close(first)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}}})
	start := func(id, key string) {
		t.Helper()
		p, err := store.GetConnectionProfile(ctx, w.db.SQL(), id)
		w.must(err)
		_, _, err = w.eng.Submit(ctx, engine.JobSpec{Kind: "contact", SubjectID: id, LockKey: LockKey(p), IdempotencyKey: key})
		w.must(err)
		if n, err := w.eng.Tick(ctx); n != 1 || err != nil {
			t.Fatalf("%s started %d: %v", key, n, err)
		}
	}
	await := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-clock.Real().After(5 * time.Second):
			t.Fatal(what)
		}
	}
	drain := func() {
		done := make(chan struct{})
		go func() { w.eng.Wait(); close(done) }()
		await(done, "device lock not released")
	}
	for _, id := range []string{"one", "two"} {
		w.must(store.CreateConnectionProfile(ctx, w.db.SQL(), store.ConnectionProfile{ID: id, Name: id, Adapter: synthType, Host: id + ".example.test", Port: 443, Environment: store.EnvLab, Created: w.clk.Now()}))
	}
	start("one", "first")
	await(first, "first target unavailable")
	start("two", "second")
	await(waiting, "second contact did not wait for the device")
	close(release)
	drain()
	second, err := w.eng.JobByKey(ctx, "second")
	w.must(err)
	if second.State != engine.JobFailed || second.CauseCode != cause.DeviceSharedByProfiles {
		t.Fatalf("duplicate: state=%s cause=%s", second.State, second.CauseCode)
	}
	p, err := store.GetConnectionProfile(ctx, w.db.SQL(), "two")
	w.must(err)
	if p.DeviceIdentity != "" {
		t.Fatal("duplicate profile claimed the identity")
	}
	start("one", "again")
	drain()
	for _, key := range []string{"first", "again"} {
		j, err := w.eng.JobByKey(ctx, key)
		w.must(err)
		if j.State != engine.JobSucceeded {
			t.Fatalf("%s: %s", key, j.State)
		}
	}
}

func TestTwoEnginesOneDevice(t *testing.T) {
	var budget processwork.Budget
	var writing atomic.Int32
	release := make(chan struct{})
	entered := make(chan string, 2)
	seen := make(chan struct{}, 2)
	var engines []*engine.Engine
	for _, id := range []string{"first", "second"} {
		w := newInitWorld(t)
		p := store.ConnectionProfile{ID: id, Name: id, Adapter: synthType, Host: id + ".example.test", Port: 443, Environment: store.EnvLab, Created: w.clk.Now()}
		w.must(store.CreateConnectionProfile(t.Context(), w.db.SQL(), p))
		w.d.Adapters = adapters.NewRegistry(observedAdapter{synthAdapter{w.place}, seen})
		e := engine.NewWithBudget(w.db, w.clk, w.d.Audit, w.d.Log, &budget)
		engines = append(engines, e)
		e.Register("write", writeProbe{step: engine.Step{Name: "write", Do: func(ctx context.Context, _ engine.Job) error {
			if _, err := w.d.target(ctx, id); err != nil {
				return err
			}
			if writing.Add(1) != 1 {
				t.Error("overlapping device writes")
			}
			defer writing.Add(-1)
			entered <- id
			<-release
			return nil
		}}})
		_, _, err := e.Submit(t.Context(), engine.JobSpec{Kind: "write", LockKey: LockKey(p), IdempotencyKey: "same"})
		w.must(err)
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
		for _, e := range engines {
			e.Stop()
		}
	}()
	for i, e := range engines {
		if n, err := e.Tick(t.Context()); n != 1 || err != nil {
			t.Fatal(n, err)
		}
		select {
		case <-seen:
		case <-clock.Real().After(5 * time.Second):
			t.Fatal("no authenticated lookup")
		}
		if i == 0 {
			select {
			case <-entered:
			case <-clock.Real().After(5 * time.Second):
				t.Fatal("first target unavailable")
			}
		}
	}
	select {
	case <-entered:
		t.Fatal("second profile bypassed identity lock")
	case <-clock.Real().After(50 * time.Millisecond):
	}
	close(release)
	for _, e := range engines {
		e.Stop()
		j, err := e.JobByKey(t.Context(), "same")
		if err != nil || j.State != engine.JobSucceeded {
			t.Fatal(j.State, err)
		}
	}
	if len(entered) != 1 || <-entered != "second" {
		t.Fatal("second write lost")
	}
}
