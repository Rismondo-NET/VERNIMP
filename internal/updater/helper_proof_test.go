package updater

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// resultWriter returns a unit start hook that plays the offline helper: it reads
// the transaction root wrote and leaves a result file, as the service account.
func resultWriter(t *testing.T, h managedHost, inst *fakeInstaller, edit func(*helperResult)) func(string) {
	t.Helper()
	return func(string) {
		var tx transaction
		must(t, json.Unmarshal(inst.transaction, &tx))
		r := helperResult{ID: tx.ID, Action: tx.Action, Nonce: tx.Nonce, OK: true, FinishedAt: h.clk.Now().UTC()}
		if tx.Action == actionBackup {
			r.Archive = "before.vbackup"
		}
		if edit != nil {
			edit(&r)
		}
		raw, err := json.Marshal(r)
		must(t, err)
		must(t, os.WriteFile(filepath.Join(h.paths.runtime, updates.HelperResultFile), raw, 0o600))
	}
}

func backupTx() transaction {
	return transaction{ID: "update_example", Instance: "inst_test", Version: "1.0.0", Action: actionBackup}
}

func TestHelperSuccessNeedsTheUnitsEndStateAndAFreshResult(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	sys.unit(installer.UpdateBackup).script = runOf("run-1", 3, okEnd())
	sys.onStart = resultWriter(t, h, inst, nil)
	res, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup)
	if err != nil || res.Archive != "before.vbackup" {
		t.Fatalf("%+v: %v", res, err)
	}
	if len(sys.starts) != 1 || sys.starts[0] != installer.UpdateBackup {
		t.Fatalf("starts: %v", sys.starts)
	}
	// The transaction carries a nonce root chose, and the used result is consumed.
	var tx transaction
	must(t, json.Unmarshal(inst.transaction, &tx))
	if !nonceRE.MatchString(tx.Nonce) {
		t.Fatalf("transaction nonce %q", tx.Nonce)
	}
	if _, err := os.Lstat(filepath.Join(h.paths.runtime, updates.HelperResultFile)); !os.IsNotExist(err) {
		t.Fatal("the used result file was left behind")
	}
}

// Right after the start, systemd may still report the end state of the earlier
// invocation. That is not the new run: it must not be taken for its result.
func TestAStaleEndStateOfAnEarlierRunIsNotTheNewRun(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	sys.onStart = resultWriter(t, h, inst, nil)
	old := UnitStatus{Load: "loaded", Active: "failed", Result: "exit-code", ExecStatus: 1, Invocation: "=earlier", Condition: "yes"}
	base := old
	base.Invocation, base.Fragment = "earlier", h.paths.units+"/"+installer.UpdateBackup
	sys.unit(installer.UpdateBackup).base = base
	sys.unit(installer.UpdateBackup).script = append([]UnitStatus{old, old}, runOf("new", 1, okEnd())...)
	res, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup)
	if err != nil || res.Archive != "before.vbackup" {
		t.Fatalf("the earlier run's failure was taken for this run: %+v %v", res, err)
	}
}

func TestSlowButHealthyHelperIsWaitedFor(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	// Far longer than the old 60 s systemctl limit would have allowed, in poll
	// counts: the helper is "activating" for 150 polls, then ends cleanly.
	sys.unit(installer.UpdateRestore).script = runOf("run-1", 150, okEnd())
	sys.onStart = resultWriter(t, h, inst, nil)
	tx := backupTx()
	tx.Action = actionRestore
	if _, err := h.runHelper(t.Context(), installer.UpdateRestore, tx, h.timing.Restore); err != nil {
		t.Fatalf("a slow but healthy restore failed: %v", err)
	}
}

func TestHelperStillRunningAtTheLimitIsNotAFailureOfTheHelper(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	var never []UnitStatus
	for range 100000 {
		never = append(never, UnitStatus{Load: "loaded", Active: "activating", Result: "success", Invocation: "run-1", Condition: "yes"})
	}
	sys.unit(installer.UpdateBackup).script = never
	sys.onStart = resultWriter(t, h, inst, nil)
	_, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), 30*time.Millisecond)
	if !isErr(err, errHelperRunning) {
		t.Fatalf("expected the helper to be reported as still running, got %v", err)
	}
}

func TestHelperFailureIsDistinctFromRunningAndSkipped(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	sys.onStart = resultWriter(t, h, inst, nil)
	sys.unit(installer.UpdateBackup).script = runOf("run-1", 2, UnitStatus{Active: "failed", Result: "exit-code", ExecStatus: 1, Condition: "yes"})
	if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); !isErr(err, errHelperFailed) {
		t.Fatalf("exit code: %v", err)
	}
	sys.unit(installer.UpdateBackup).base = UnitStatus{Load: "loaded", Active: "inactive", Result: "success", Fragment: h.paths.units + "/" + installer.UpdateBackup, Condition: "yes"}
	sys.unit(installer.UpdateBackup).script = runOf("run-2", 0, UnitStatus{Active: "inactive", Result: "success", ExecStatus: 3, Condition: "yes"})
	if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); !isErr(err, errHelperFailed) {
		t.Fatalf("a non-zero exit status with Result=success was accepted: %v", err)
	}
}

// A unit whose condition does not hold starts nothing and exits cleanly. It must
// be a failure, however the unit looks afterwards.
func TestConditionSkippedHelperIsAFailure(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	t.Run("the invocation never changed", func(t *testing.T) {
		h, _, sys := testHost(t) // a skipped helper writes no result
		sys.unit(installer.UpdateRestore).script = []UnitStatus{{Load: "loaded", Active: "inactive", Result: "success", Condition: "no"}}
		tx := backupTx()
		tx.Action = actionRestore
		if _, err := h.runHelper(t.Context(), installer.UpdateRestore, tx, h.timing.Restore); !isErr(err, errHelperSkipped) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("a run began but the condition result is no", func(t *testing.T) {
		h, _, sys := testHost(t)
		sys.unit(installer.UpdateRestore).script = runOf("run-1", 1, UnitStatus{Active: "inactive", Result: "success", Condition: "no"})
		tx := backupTx()
		tx.Action = actionRestore
		if _, err := h.runHelper(t.Context(), installer.UpdateRestore, tx, h.timing.Restore); !isErr(err, errHelperSkipped) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestHelperResultIsCheckedForContentAndFreshness(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	for name, edit := range map[string]func(*helperResult){
		"another transaction":         func(r *helperResult) { r.ID = "update_other" },
		"another action":              func(r *helperResult) { r.Action = actionRestore },
		"a nonce from an older start": func(r *helperResult) { r.Nonce = "00000000000000000000000000000000" },
		"not ok":                      func(r *helperResult) { r.OK = false },
		"finished long before":        func(r *helperResult) { r.FinishedAt = r.FinishedAt.Add(-time.Hour) },
		"finished in the future":      func(r *helperResult) { r.FinishedAt = r.FinishedAt.Add(time.Hour) },
		"no archive named":            func(r *helperResult) { r.Archive = "" },
		"another archive name":        func(r *helperResult) { r.Archive = "other.vbackup" },
	} {
		t.Run(name, func(t *testing.T) {
			h, inst, sys := testHost(t)
			sys.unit(installer.UpdateBackup).script = runOf("run-1", 1, okEnd())
			sys.onStart = resultWriter(t, h, inst, edit)
			if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); !isErr(err, errHelperResult) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	t.Run("no result file", func(t *testing.T) {
		h, _, sys := testHost(t)
		sys.keepLoaded = true // the unit still says what it did: success, yet no result
		sys.unit(installer.UpdateBackup).script = runOf("run-1", 1, okEnd())
		if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); !isErr(err, errHelperResult) {
			t.Fatalf("accepted: %v", err)
		}
	})
	t.Run("no result file and the unit reads as never run", func(t *testing.T) {
		h, _, sys := testHost(t)
		sys.unit(installer.UpdateBackup).script = runOf("run-1", 1, okEnd())
		if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); !isErr(err, errHelperSkipped) {
			t.Fatalf("accepted: %v", err)
		}
	})
	t.Run("a result left by an earlier run", func(t *testing.T) {
		h, inst, sys := testHost(t)
		sys.unit(installer.UpdateBackup).script = runOf("run-1", 1, okEnd())
		// First run succeeds and consumes its result. A stale copy from a run
		// whose nonce is gone must not satisfy the next one.
		stale := resultWriter(t, h, inst, nil)
		sys.onStart = stale
		if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(helperResult{ID: "update_example", Action: actionBackup, Nonce: "00000000000000000000000000000001", OK: true, FinishedAt: h.clk.Now().UTC(), Archive: "before.vbackup"})
		sys.unit(installer.UpdateBackup).script = runOf("run-2", 1, okEnd())
		// The new run leaves a result of the old run: root removes any result
		// before it starts, so this one appears only through the run itself.
		sys.onStart = func(string) {
			must(t, os.WriteFile(filepath.Join(h.paths.runtime, updates.HelperResultFile), raw, 0o600))
		}
		if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); !isErr(err, errHelperResult) {
			t.Fatalf("a stale result satisfied a new run: %v", err)
		}
	})
}

func TestHelperRefusesAnUnmanagedUnitAndAnOverlappingRun(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, _, sys := testHost(t)
	sys.unit(installer.UpdateBackup).base.Fragment = "/usr/lib/systemd/system/" + installer.UpdateBackup
	if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); err == nil {
		t.Fatal("ran a unit that is not the managed unit file")
	}
	h, _, sys = testHost(t)
	sys.unit(installer.UpdateBackup).base.Active = "activating"
	if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), 20*time.Millisecond); !isErr(err, errHelperRunning) {
		t.Fatalf("started a second helper over a running one: %v", err)
	}
	if len(sys.starts) != 0 {
		t.Fatal("the unit was started while it was running")
	}
}

// The full phase: backup and restore through Step record what they prove.
func TestBackupAndRestorePhasesNeedTheHelperProof(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	sys.unit(installer.UpdateBackup).script = runOf("run-1", 1, okEnd())
	sys.onStart = resultWriter(t, h, inst, nil)
	if archive, err := h.Step(t.Context(), stepState(PhaseBackup)); err != nil || archive != "before.vbackup" {
		t.Fatalf("%q %v", archive, err)
	}
	var tx transaction
	must(t, json.Unmarshal(inst.transaction, &tx))
	if !tx.Retain || tx.Instance != "inst_test" || tx.Version != "1.0.0" {
		t.Fatalf("transaction %+v", tx)
	}
	// A skipped restore (no hold) must stop the rollback, and keep the hold.
	sys.unit(installer.UpdateRestore).script = []UnitStatus{{Load: "loaded", Active: "inactive", Result: "success", Condition: "no"}}
	sys.onStart = nil
	inst.held, inst.stopped = false, false
	if _, err := h.Step(t.Context(), stepState(PhaseUndoData)); err == nil || !inst.held || !inst.stopped {
		t.Fatalf("a skipped restore passed or released the hold: %v (held %t, stopped %t)", err, inst.held, inst.stopped)
	}
	// And no restore without a recorded backup.
	s := stepState(PhaseUndoData)
	s.Archive = ""
	if _, err := h.Step(t.Context(), s); err == nil {
		t.Fatal("restored without a recorded backup")
	}
}

// systemd unloads a finished, unreferenced oneshot and then reports a freshly
// loaded unit: no invocation, Result success, exit status 0 and ConditionResult
// "no". The fake models that for every clean end (fakeSystem.keepLoaded off);
// these tests make the two orders explicit. The result file is the proof.
func unloadedStatus() UnitStatus {
	return UnitStatus{Load: "loaded", Active: "inactive", Result: "success", Condition: "no"}
}

func TestAHelperThatWasSeenRunningAndThenUnloadedSucceeds(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	sys.keepLoaded = true
	sys.unit(installer.UpdateBackup).script = append(runOf("run-1", 2, okEnd())[:2], unloadedStatus())
	sys.onStart = resultWriter(t, h, inst, nil)
	res, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup)
	if err != nil || res.Archive != "before.vbackup" {
		t.Fatalf("a successful, then unloaded helper run was refused: %+v %v", res, err)
	}
}

func TestAHelperThatFinishedAndWasUnloadedBetweenTwoPollsSucceeds(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	sys.keepLoaded = true
	u := sys.unit(installer.UpdateBackup)
	u.base = unloadedStatus()
	u.base.Fragment = h.paths.units + "/" + installer.UpdateBackup
	u.script = []UnitStatus{unloadedStatus()}
	sys.onStart = resultWriter(t, h, inst, nil)
	t0 := h.clk.Now()
	if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); err != nil {
		t.Fatalf("a fast successful helper run was refused: %v", err)
	}
	if h.clk.Now().Sub(t0) >= h.timing.Grace {
		t.Fatal("the result was found only after the grace time")
	}
}

// A failed unit is kept loaded, so a failure is still read from the unit even
// when the helper managed to leave a result before it failed.
func TestAFailedHelperIsAFailureEvenWithAFreshResult(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	sys.unit(installer.UpdateBackup).script = runOf("run-1", 1, UnitStatus{Active: "failed", Result: "exit-code", ExecStatus: 1, Condition: "yes"})
	sys.onStart = resultWriter(t, h, inst, nil)
	if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); !isErr(err, errHelperFailed) {
		t.Fatalf("got %v", err)
	}
}

// The unit was left failed by an earlier run and systemd has not yet started
// the new one: that failure is not this run's.
func TestAnEarlierFailureOfTheUnitIsNotThisRunsFailure(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	old := UnitStatus{Load: "loaded", Active: "failed", Result: "exit-code", ExecStatus: 1, Invocation: "=earlier", Condition: "yes"}
	base := old
	base.Invocation, base.Fragment = "earlier", h.paths.units+"/"+installer.UpdateBackup
	sys.unit(installer.UpdateBackup).base = base
	sys.unit(installer.UpdateBackup).script = append([]UnitStatus{old, old}, runOf("new", 1, okEnd())...)
	sys.onStart = resultWriter(t, h, inst, nil)
	if _, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup); err != nil {
		t.Fatalf("the earlier failure was taken for this run: %v", err)
	}
}

// lateResultSystem plays the helper that writes its result only after a few
// polls, so that a file standing in the way before the start can be told from the
// file the run itself leaves.
type lateResultSystem struct {
	unitSystem
	calls int
	at    int
	write func()
}

func (l *lateResultSystem) UnitStatus(ctx context.Context, name string) (UnitStatus, error) {
	l.calls++
	if l.calls == l.at {
		l.write()
	}
	return l.unitSystem.UnitStatus(ctx, name)
}

// After a crash between a helper's write and root's read, the old result is still
// in the runtime directory when the phase runs again. Root removes it before the
// start: otherwise the first poll finds it, refuses it (its nonce is gone) and
// fails the phase before the new run has had the chance to leave its own result.
func TestAResultLeftBeforeTheStartDoesNotFailTheNewRun(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := testHost(t)
	sys.keepLoaded = true
	sys.unit(installer.UpdateBackup).script = runOf("run-1", 1, okEnd())
	old, err := json.Marshal(helperResult{ID: "update_example", Action: actionBackup, Nonce: "00000000000000000000000000000abc", OK: true, FinishedAt: h.clk.Now().UTC(), Archive: "before.vbackup"})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(h.paths.runtime, updates.HelperResultFile), old, 0o600))
	write := resultWriter(t, h, inst, nil)
	// Calls: the status before, the wait, one running poll, the end state, and then
	// the result appears with the fifth.
	h.sys = &lateResultSystem{unitSystem: sys, at: 5, write: func() { write("") }}
	res, err := h.runHelper(t.Context(), installer.UpdateBackup, backupTx(), h.timing.Backup)
	if err != nil || res.Archive != "before.vbackup" {
		t.Fatalf("a result left before the start failed the new run: %+v %v", res, err)
	}
}
