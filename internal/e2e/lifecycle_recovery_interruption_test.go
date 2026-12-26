package e2e_test

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// A clock correction while a finalized renewal is waiting for download
// must not spend another order or strand the one the CA holds.
func TestLifecycleRecoveryClock(t *testing.T) {
	for _, offset := range []time.Duration{-8 * time.Hour, 8 * time.Hour} {
		t.Run(offset.String(), func(t *testing.T) {
			s := newClockSim(t, 6*renewalDay)
			s.setRenewalPolicy(3, 60)
			s.issueFirst()
			first := renewalVersion(s.world)
			due, _ := renewalAt(s.world)
			s.clk.Set(due.Add(10 * time.Hour))
			s.setAhead(offset)
			s.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondRejected})
			s.pass()
			job := s.jobsOfKind("issue")[0]
			if s.versionCount() != 1 || s.ca.Requests(pebbletest.PathFinalize) != 2 || job["issueRecovery"] != "collect" {
				t.Fatalf("no outstanding collection on the shifted clock\n%s", s.jobs())
			}
			s.setAhead(0)
			s.pass()
			s.clk.Advance(10 * time.Hour)
			s.pass()
			s.pass()
			checkRenewalCalls(s.world, 2)
			s.expect(s.get("/api/v1/jobs/"+id(s.world, job)), "state", "succeeded")
			if !s.clk.Now().Before(first.NotAfter) || !renewalVersion(s.world).NotAfter.After(first.NotAfter) || len(s.parked()) != 0 {
				t.Fatalf("collection failed to extend validity in time\n%s", s.jobs())
			}
		})
	}
}

// Make SQLite itself reject the outcome transaction. The page limit and
// temporary trigger affect only this test connection, never the host disk.
func TestLifecycleRecoveryDiskFull(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	dueOnDevice(w)
	backupOK(t, w.driveUntil(func() bool { return w.versionCount() == 2 }))
	scheduleRenewal(w)
	db := w.app.DB.SQL()
	db.SetMaxOpenConns(1)
	w.exec("CREATE TABLE recovery_space (payload BLOB)")
	w.exec(`CREATE TEMP TRIGGER fill_on_bind BEFORE INSERT ON journal
		WHEN NEW.step='bind_control' AND NEW.event='outcome'
		BEGIN INSERT INTO recovery_space VALUES(zeroblob(2097152)); END`)
	var pages int
	backupOK(t, db.QueryRowContext(w.ctx, "PRAGMA page_count").Scan(&pages))
	w.exec(fmt.Sprintf("PRAGMA max_page_count=%d", pages+32))
	var err error
	for range 10 {
		_, err = w.app.Engine.Tick(w.ctx)
		if err != nil {
			break
		}
		w.clk.Advance(time.Second)
	}
	var fault interface{ Code() int }
	if !errors.As(err, &fault) || fault.Code() != 13 {
		t.Fatalf("expected SQLITE_FULL recording bind, got %v\n%s", err, w.jobs())
	}
	if w.dev.Calls(fortiosdouble.CallBind) != 2 || w.probe(w.dev.Port).ServedLeafFingerprint != w.fingerprint() || w.renewalsCompleted() != 0 {
		t.Fatal("wanted a live replacement with its outcome still unrecorded")
	}
	job := w.deployment()["jobId"].(string)
	w.expect(recoveryStep(w, job, "bind_control"), "state", "intended")
	w.exec("DROP TRIGGER fill_on_bind")
	w.exec("DROP TABLE recovery_space")
	w.restart()
	w.drive()
	checkRenewalCalls(w, 2)
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.job(job), "state", "succeeded")
	if w.dev.Calls(fortiosdouble.CallBind) != 2 || w.dev.Calls(fortiosdouble.CallImport) != 2 || w.renewalsCompleted() != 1 {
		t.Fatal("recovery repeated a device write or failed to complete the renewal once")
	}
}
