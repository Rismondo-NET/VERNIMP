package app

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Drive ordinary shutdown from Accept without using a network socket.
type pendingListener struct {
	cancel context.CancelFunc
	closed chan struct{}
	once   sync.Once
}

func (l *pendingListener) Accept() (net.Conn, error) {
	l.cancel()
	<-l.closed
	return nil, net.ErrClosed
}

func (l *pendingListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (l *pendingListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

type pendingJob struct {
	tenantStateJob
	calls atomic.Int32
}

func (p *pendingJob) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "check", Do: func(_ context.Context, job engine.Job) error {
		if p.calls.Add(1) > 2 {
			return nil
		}
		if job.SubjectID == "poll" {
			return &engine.Wait{After: time.Hour, Reason: "scheduled"}
		}
		return &remote.Error{Kind: remote.Retryable, RetryAfter: time.Hour, Msg: "deferred"}
	}}}
}

func TestSplitPendingRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, password := usedLocalSite(t)
	db, err := store.OpenReadOnly(ctx, source.cfg.Database)
	splitCheck(t, err)
	id, _, err := store.GetInstance(ctx, db.SQL())
	splitCheck(t, err)
	admin, err := store.GetUserByName(ctx, db.SQL(), "admin")
	splitCheck(t, err)
	splitCheck(t, db.Close())
	slot := filepath.Join(t.TempDir(), "first")
	splitCheck(t, os.Mkdir(slot, 0700))
	input := usedLocalInput{source.dir, password, id, admin.ID, source.clk.Now().UnixMilli()}
	var storage splitRuntimeStore
	cfg := runSplitChild(t, "TestSplitUsedInstallation", "existing", input, 87, func(cfg restartConfig) bool {
		if cfg.Installation != id || !cfg.beforeCommit(t) {
			return false
		}
		storage = newRuntimeStore(t, cfg.paths())
		return storage.retainFirstStart(ctx, slot, cfg.First) == nil
	})
	s := newSite(t)
	config := s.cfg
	config.Database, config.KEKFile = cfg.Original, cfg.KeyFile
	opt := constructionOptions(s)
	clk := clock.NewFake(time.UnixMilli(cfg.NowMS).Add(24 * time.Hour))
	opt.Clock, opt.Version, opt.Split = clk, "0.1.37", true
	launch := tenantLaunchForTest(storage, opt.Version)
	launch.First = slot
	a, err := launch.open(ctx, config, opt)
	splitCheck(t, err)
	defer func() {
		if a != nil {
			splitCheck(t, a.Close())
		}
	}()
	original := a.splitCells[0]
	if !original.admission.closeIdle() {
		t.Fatal("cannot fence original")
	}
	if stop, err := storage.stop(ctx, a); !errors.Is(err, tenancy.ErrUnavailable) ||
		stop.digest() != [32]byte{} || original.admission.open() || a.initialPair == nil {
		t.Fatal("pre-fenced original accepted for stop")
	}
	original.admission.reopen()
	parked := runCheckpointJob(t, original, "park")
	replaced := runCheckpointJob(t, original, "retry")
	splitCheck(t, original.Engine.Cancel(ctx, replaced.ID, "system", "replaced"))
	worker := &pendingJob{}
	original.Engine.Register("fixture", worker)
	var jobs []engine.Job
	for _, name := range []string{"poll", "retry"} {
		job, _, err := original.Engine.Submit(ctx, engine.JobSpec{
			Kind: "fixture", SubjectType: "check", SubjectID: name, IdempotencyKey: name,
		})
		splitCheck(t, err)
		splitCheck(t, original.Engine.RunDue(ctx))
		original.Engine.Wait()
		job, err = original.Engine.Job(ctx, job.ID)
		splitCheck(t, err)
		if job.State != engine.JobQueued || !job.NextRun.After(clk.Now()) {
			t.Fatal("engine did not leave a delayed job")
		}
		jobs = append(jobs, job)
	}
	if next, err := a.reloadMigrated(ctx, opt); !errors.Is(err, tenancy.ErrUnavailable) ||
		next != nil || a.initialPair == nil || !original.admission.open() {
		t.Fatal("normal reload must still refuse queued work")
	}
	added := checkMigratedAdmin(t, a, password, string(original.ID))
	// First stop must adopt the new cell under lock. Second stop sees an
	// unchanged registry. Neither stop may resubmit work to either cell.
	for cycle := range 2 {
		process, cancel := context.WithCancel(ctx)
		l := &pendingListener{cancel: cancel, closed: make(chan struct{})}
		digest, reload, err := storage.serve(process, a, opt, l)
		cancel()
		splitCheck(t, err)
		a = nil
		if reload || digest == [32]byte{} {
			t.Fatal("missing service stop")
		}
		splitCheck(t, launch.CheckStop(ctx, config, clk, digest))
		launch.First, launch.Previous = "", digest
		splitCheck(t, launch.CheckRestart(ctx, config, clk))
		opt.initial = nil
		if cycle == 1 {
			checkPendingPins(t, storage, config, opt, digest)
		}
		a, err = launch.open(ctx, config, opt)
		splitCheck(t, err)
		if len(a.splitCells) != 2 || worker.calls.Load() != 2 {
			t.Fatal("changed ownership or ran pending work during restart")
		}
		for _, cell := range a.splitCells {
			if cell.Default {
				original = cell
				cell.Engine.Register("fixture", worker)
			}
		}
		for _, cell := range a.splitCells {
			if !cell.Default && cycle == 0 {
				pendingOpenOrder(t, cell)
				_, err := cell.DB.SQL().ExecContext(ctx, `UPDATE steps SET state='unknown' WHERE job_id='issuing' AND name='validate'`)
				splitCheck(t, err)
				if stop, err := storage.stop(ctx, a); !errors.Is(err, tenancy.ErrUnavailable) || stop.digest() != [32]byte{} {
					t.Fatal("unknown sibling outcome was checkpointed")
				}
				if a.initialPair == nil || !cell.admission.open() || !original.admission.open() {
					t.Fatal("negative stop lost runtime ownership or admission")
				}
				_, err = cell.DB.SQL().ExecContext(ctx, `UPDATE steps SET state='waiting' WHERE job_id='issuing' AND name='validate' AND state='unknown'`)
				splitCheck(t, err)
			} else if !cell.Default {
				var matches bool
				splitCheck(t, cell.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(
					SELECT 1 FROM jobs j JOIN steps s ON j.id=s.job_id JOIN acme_orders o ON o.job_id=j.id JOIN dns_records d ON d.order_id=o.id
					WHERE j.id='issuing' AND j.state='queued' AND s.state='waiting' AND s.next_run_ms=j.next_run_ms
						AND o.state='open' AND o.order_url='https://ca.example.test/order' AND d.state='created')`).Scan(&matches))
				if !matches {
					t.Fatal("open order was not preserved on its owner")
				}
			}
			for _, job := range jobs {
				got, err := cell.Engine.Job(ctx, job.ID)
				if string(cell.ID) == added {
					if !errors.Is(err, store.ErrNotFound) {
						t.Fatal("sibling can see a pending job")
					}
					continue
				}
				splitCheck(t, err)
				if got.State != engine.JobQueued || got.Attempt != job.Attempt || !got.NextRun.Equal(job.NextRun) {
					t.Fatal("changed job across restart")
				}
			}
		}
	}
	clk.Advance(2 * time.Hour)
	for range len(jobs) {
		splitCheck(t, original.Engine.RunDue(ctx))
		original.Engine.Wait()
	}
	for _, job := range jobs {
		got, err := original.Engine.Job(ctx, job.ID)
		splitCheck(t, err)
		if got.State != engine.JobSucceeded || worker.calls.Load() != 4 {
			t.Fatal("delayed work did not finish exactly once on its owner")
		}
	}
	for id, state := range map[string]string{parked.ID: engine.JobNeedsAttention, replaced.ID: engine.JobCancelled} {
		got, err := original.Engine.Job(ctx, id)
		splitCheck(t, err)
		if got.State != state {
			t.Fatal("inactive job resumed after restart")
		}
	}
	// Advance the sibling to the scheduled ACME poll. Its missing account
	// stops the real validation handler before any connection can be opened.
	clk.Advance(24 * time.Hour)
	for _, cell := range a.splitCells {
		if !cell.Default {
			checkPendingValidation(t, cell)
		}
	}
}

func checkPendingPins(t *testing.T, storage splitRuntimeStore, config Config, opt Options, digest [32]byte) {
	t.Helper()
	ctx := t.Context()
	dir, err := os.OpenRoot(storage.Records)
	splitCheck(t, err)
	record, err := storage.read(dir, digest)
	splitCheck(t, err)
	splitCheck(t, dir.Close())
	if len(record.Files) != 3 || record.digest() != digest {
		t.Fatal("incomplete checkpoint")
	}
	for i := 1; i < len(record.Files); i++ {
		saved := record.Files[i]
		for _, change := range []func(*stoppedDatabase){
			func(d *stoppedDatabase) { d.Main[0] ^= 1 },
			func(d *stoppedDatabase) { d.Anchor[0] ^= 1 },
			func(d *stoppedDatabase) { d.Head.Rows++ },
		} {
			change(&record.Files[i])
			// Even a matching external digest cannot replace the independent
			// database, anchor and complete audit-head verification.
			next, err := record.resume(ctx, config, opt, record.digest(), func([32]byte) error {
				t.Fatal("drift reached consumption")
				return tenancy.ErrUnavailable
			})
			if next != nil || !errors.Is(err, tenancy.ErrUnavailable) {
				t.Fatal("accepted inconsistent work snapshot")
			}
			record.Files[i] = saved
		}
	}
	checkPendingSnapshot(t, record, config, opt)
}

// Persist only the order state needed for the checkpoint. There are no
// credentials or usable providers, and the poll is scheduled in the future.
func pendingOpenOrder(t *testing.T, cell *App) {
	t.Helper()
	ctx := t.Context()
	due := store.Ms(cell.Service.Clock.Now().Add(24 * time.Hour))
	for _, stmt := range []string{
		`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca-check','Check','https://ca.example.test','lab',1)`,
		`INSERT INTO dns_profiles(id,name,provider,credential_secret_id,environment,created_ms) VALUES('dns-check','Check','fixture','','lab',1)`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,paused)
			VALUES('leaf','Check','["leaf.example.test"]','ca-check','{}','lab',1,1)`,
		`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms,params)
			VALUES('issuing','issue','issuing','certificate','leaf','queued',1,1,1,'{"certificate_id":"leaf"}')`,
		`INSERT INTO steps(job_id,seq,name,state,idempotency_key,outcome,next_run_ms)
			VALUES('issuing',0,'account','succeeded','issuing/account','succeeded',0),
			('issuing',1,'order','succeeded','issuing/order','succeeded',0),
			('issuing',2,'authorize','succeeded','issuing/authorize','succeeded',0),
			('issuing',3,'validate','waiting','issuing/validate','waiting',1)`,
		`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,order_url,finalize_url,key_secret_id,created_ms,updated_ms)
			VALUES('ord','leaf','issuing','ca-check','open','https://ca.example.test/order','https://ca.example.test/final','fixture',1,1)`,
		`INSERT INTO dns_records(id,order_id,dns_profile_id,name,value,state,created_ms,updated_ms)
			VALUES('record','ord','dns-check','_acme-challenge.leaf.example.test','synthetic','created',1,1)`,
	} {
		_, err := cell.DB.SQL().ExecContext(ctx, stmt)
		splitCheck(t, err)
	}
	_, err := cell.DB.SQL().ExecContext(ctx, `UPDATE jobs SET next_run_ms=? WHERE id='issuing'`, due)
	splitCheck(t, err)
	_, err = cell.DB.SQL().ExecContext(ctx, `UPDATE steps SET next_run_ms=? WHERE job_id='issuing' AND name='validate'`, due)
	splitCheck(t, err)
}

func TestSplitPendingBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 2)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	cell := a.splitCells[1]
	worker := tenantStateJob{started: make(chan struct{}), done: make(chan struct{})}
	cell.Engine.Register("local", worker)
	_, _, err = cell.Engine.Submit(ctx, engine.JobSpec{Kind: "local", IdempotencyKey: "local"})
	splitCheck(t, err)
	if !handoffWorkSafe(ctx, cell.DB.SQL(), true) || handoffWorkSafe(ctx, cell.DB.SQL(), false) {
		t.Fatal("ordinary queued job was misclassified")
	}
	func() {
		defer cell.Engine.Wait()
		defer close(worker.done)
		count, err := cell.Engine.Tick(ctx)
		splitCheck(t, err)
		if count != 1 {
			t.Fatal("local job not admitted")
		}
		eventually(t, "active job", func() bool {
			select {
			case <-worker.started:
				return true
			default:
				return false
			}
		})
		if unlock := drainForHandoff(ctx, a.splitCells, true, func() bool { return true }); unlock != nil {
			unlock()
			t.Fatal("confirmed stop while a job owned the cell")
		}
	}()
	pendingOpenOrder(t, cell)
	if !handoffWorkSafe(ctx, cell.DB.SQL(), true) || handoffWorkSafe(ctx, cell.DB.SQL(), false) {
		t.Fatal("checkpoint and suspension must differ on a known order")
	}
	if !cell.admission.closeIdle() {
		t.Fatal("cannot fence test cell")
	}
	// A tenant that is being suspended is fenced already. Its waiting work does
	// not hold up a stop.
	unlock := drainForHandoff(ctx, a.splitCells, true, func() bool { return true })
	if unlock == nil {
		t.Fatal("waiting work in a fenced cell held up the stop")
	}
	unlock()
	if cell.admission.open() || a.splitCells[0].admission.open() {
		t.Fatal("a confirmed stop left a cell open")
	}
	cell.admission.reopen()
	a.splitCells[0].admission.reopen()
	for _, tc := range []struct{ name, change string }{
		{"running", `UPDATE jobs SET state='running' WHERE id='issuing'`},
		{"wrong-certificate", `UPDATE jobs SET subject_id='other' WHERE id='issuing'`},
		{"step-intended", `UPDATE steps SET state='intended' WHERE job_id='issuing' AND name='validate'`},
		{"step-unknown", `UPDATE steps SET state='unknown' WHERE job_id='issuing' AND name='validate'`},
		{"unknown-outcome", `UPDATE steps SET outcome='unknown' WHERE job_id='issuing' AND name='validate'`},
		{"creating", `UPDATE acme_orders SET state='creating'`},
		{"finalizing", `UPDATE acme_orders SET state='finalizing'`},
		{"finalize-sent", `UPDATE acme_orders SET finalize_sent_ms=1`},
		{"missing-link", `UPDATE acme_orders SET order_url=''`},
		{"planned-dns", `UPDATE dns_records SET state='planned'`},
		{"orphan-dns", `UPDATE acme_orders SET state='abandoned'`},
		// Nothing picks these up again. A paused host moves only the timer.
		{"carried/cancelled-open-order", `UPDATE jobs SET state='cancelled' WHERE id='issuing'`},
		{"carried/failed-open-order", `UPDATE jobs SET state='failed' WHERE id='issuing'`},
		{"carried/ended-unknown", `UPDATE jobs SET state='needs_attention' WHERE id='issuing' AND 1=(SELECT count(*) FROM steps WHERE job_id='issuing' AND name='validate')`},
		{"carried/moved-timer", `UPDATE steps SET next_run_ms=1 WHERE job_id='issuing' AND name='validate'`},
		{"carried/order-without-job", `UPDATE acme_orders SET job_id='missing'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			carried := strings.HasPrefix(tc.name, "carried/")
			rollback := errors.New("rollback")
			err := cell.DB.Tx(ctx, func(tx *sql.Tx) error {
				result, err := tx.ExecContext(ctx, tc.change)
				if err != nil {
					return err
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 || handoffWorkSafe(ctx, tx, true) != carried || handoffWorkSafe(ctx, tx, false) {
					return errors.New("unsafe or missing test mutation")
				}
				return rollback
			})
			if !errors.Is(err, rollback) || !handoffWorkSafe(ctx, cell.DB.SQL(), true) {
				t.Fatalf("mutation or restored control: %v", err)
			}
		})
	}
}
