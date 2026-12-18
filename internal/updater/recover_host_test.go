package updater

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// recoveryHost sets up a host that stopped in Recovery required: both release
// trees, the markers, a journal, and a helper that reports the given facts.
func recoveryHost(t *testing.T, facts Facts) (managedHost, *fakeInstaller, *fakeSystem) {
	t.Helper()
	h, inst, sys := repoHost(t)
	prev := makeRelease(t, h.paths.releases, "1.0.0", nil)
	next := makeRelease(t, h.paths.releases, "2.0.0", nil)
	must(t, os.Symlink("releases/1.0.0", h.paths.current))
	for _, m := range []string{"hold", "stopped"} {
		must(t, os.WriteFile(filepath.Join(h.paths.update, m), nil, 0o640))
	}
	inst.manifest, inst.held, inst.stopped = prev, true, true
	s := stepState(PhaseRecovery)
	s.State, s.Cause, s.Failed, s.Instance = updates.Recovery, "update_recovery_required", PhaseUndoData, "inst_test"
	s.InstalledManifest, s.PreviousManifest, s.Manifest = prev, prev, next
	s.PublisherProof = signCandidate(*s.Candidate, next)
	putJournal(t, inst, s)
	inst.mu.Lock()
	inst.calls = nil
	inst.mu.Unlock()
	sys.onStart = func(unit string) {
		var tx transaction
		must(t, json.Unmarshal(inst.transaction, &tx))
		r := helperResult{ID: tx.ID, Action: tx.Action, Nonce: tx.Nonce, OK: true, FinishedAt: h.clk.Now().UTC()}
		if tx.Action == actionInspect {
			f := facts
			r.Facts = &f
		}
		raw, _ := json.Marshal(r)
		must(t, os.WriteFile(filepath.Join(h.paths.runtime, updates.HelperResultFile), raw, 0o600))
	}
	return h, inst, sys
}

func scriptInspect(sys *fakeSystem) {
	sys.unit(installer.UpdateRestore).script = runOf("inspect-1", 1, okEnd())
}

func TestManualRecoverySavesUpdaterReport(t *testing.T) {
	_, s := recoveryState(t)
	h := newManagedHost(&installer.UpdateHost{}, nil, clock.Real(), DefaultTiming())
	inst := newFakeInstaller()
	h.inst = inst
	// Stop the retry before release activation. Both choice and recovery
	// status are saved through the same host that RunRecover constructs.
	inst.failures["Control stop "+daemon] = errUnit
	must(t, (Machine{Host: h, Clock: h.clk}).Recover(t.Context(), s, ChoiceRollback))
	var got statusWithReport
	must(t, json.Unmarshal(inst.status, &got))
	want := selfReport()
	if inst.writes != 2 || got.State != updates.Recovery || got.Updater == nil || want == nil ||
		got.Updater.Executable != want.Executable || got.Updater.Capabilities == nil || !slices.Equal(got.Updater.Capabilities, want.Capabilities) {
		t.Fatalf("recovery writes=%d state=%s report=%+v", inst.writes, got.State, got.Updater)
	}
}

func TestRecoverStatusShowsWhatIsPossibleAndRefusedWithoutChangingAnything(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := recoveryHost(t, Facts{Class: "new", ArchiveOK: true, Schema: 11, ArchiveSchema: 10})
	scriptInspect(sys)
	var out bytes.Buffer
	must(t, recoverWith(t.Context(), h, strings.NewReader(""), &out, "status", ""))
	for _, want := range []string{"forward: possible", "rollback: possible", "database files:   new", "backup archive:   authenticated"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in\n%s", want, out.String())
		}
	}
	if got := journalNow(t, inst); got.Phase != PhaseRecovery {
		t.Fatalf("status changed the journal: %+v", got)
	}
	if strings.Contains(inst.log(), "Control") || strings.Contains(inst.log(), "Hold") || strings.Contains(inst.log(), "Switch") {
		t.Fatalf("status acted on the host:\n%s", inst.log())
	}
	if len(sys.starts) != 1 || sys.starts[0] != installer.UpdateRestore {
		t.Fatalf("the inspection should be the one helper start: %v", sys.starts)
	}
}

func TestRecoverForwardFinishesTheUpdate(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := recoveryHost(t, Facts{Class: "backup", ArchiveOK: true})
	scriptInspect(sys)
	var out bytes.Buffer
	must(t, recoverWith(t.Context(), h, strings.NewReader(""), &out, ChoiceForward, "forward 2.0.0"))
	got := journalNow(t, inst)
	if got.State != updates.Complete || got.Phase != "" || got.Installed != "2.0.0" || got.Choice != ChoiceForward || inst.held || inst.stopped || inst.link != "2.0.0" {
		t.Fatalf("%+v held=%t link=%s\n%s", got, inst.held, inst.link, inst.log())
	}
}

func TestRecoverRollbackRestoresThePreviousRelease(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := recoveryHost(t, Facts{Class: "new", ArchiveOK: true})
	scriptInspect(sys)
	var out bytes.Buffer
	// The prompt path: the operator types the choice and the version.
	must(t, recoverWith(t.Context(), h, strings.NewReader("rollback 1.0.0\n"), &out, ChoiceRollback, ""))
	if !strings.Contains(out.String(), `Type exactly "rollback 1.0.0"`) {
		t.Fatalf("no prompt:\n%s", out.String())
	}
	got := journalNow(t, inst)
	if got.State != updates.Failed || got.Cause != updates.RecoveryResolved || got.Installed != "1.0.0" || inst.held || inst.link != "1.0.0" {
		t.Fatalf("%+v", got)
	}
	// The restore helper ran after the inspection, with the restore action.
	if len(sys.starts) < 2 {
		t.Fatalf("starts %v", sys.starts)
	}
}

func TestRecoverDoesNothingWithoutTheExactConfirmation(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	for name, tc := range map[string]struct{ in, confirm string }{
		"empty answer":      {"\n", ""},
		"another version":   {"forward 3.0.0\n", ""},
		"another choice":    {"rollback 2.0.0\n", ""},
		"flag with a typo":  {"", "forward  2.0.0"},
		"the other choice ": {"", "rollback 1.0.0"},
	} {
		t.Run(name, func(t *testing.T) {
			h, inst, sys := recoveryHost(t, Facts{Class: "backup", ArchiveOK: true})
			scriptInspect(sys)
			if err := recoverWith(t.Context(), h, strings.NewReader(tc.in), &bytes.Buffer{}, ChoiceForward, tc.confirm); err == nil {
				t.Fatal("went on")
			}
			if got := journalNow(t, inst); got.Phase != PhaseRecovery || got.Choice != "" {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestRecoverRefusesAMismatchAndLeavesTheHostAlone(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	for name, tc := range map[string]struct {
		facts Facts
		edit  func(h managedHost, inst *fakeInstaller, sys *fakeSystem)
		want  string
	}{
		"daemon running": {Facts{Class: "backup", ArchiveOK: true}, func(h managedHost, _ *fakeInstaller, sys *fakeSystem) { sys.unit(daemon).base.Active = "active" }, "daemon must be stopped"},
		"hold removed by hand": {Facts{Class: "backup", ArchiveOK: true}, func(h managedHost, _ *fakeInstaller, _ *fakeSystem) {
			must(t, os.Remove(filepath.Join(h.paths.update, "hold")))
		}, "markers"},
		"the installer says the update committed": {Facts{Class: "new", ArchiveOK: true}, func(_ managedHost, inst *fakeInstaller, _ *fakeSystem) { inst.version = "2.0.0" }, "may have committed"},
		"tampered archive":                        {Facts{ArchiveOK: false, Detail: "authentication failed"}, nil, "cannot be used"},
		"a database of another origin":            {Facts{Class: "unknown", ArchiveOK: true}, nil, "neither the pre-update backup"},
		"the new tree was modified": {Facts{Class: "new", ArchiveOK: true}, func(h managedHost, _ *fakeInstaller, _ *fakeSystem) {
			must(t, os.WriteFile(filepath.Join(h.paths.releases, "2.0.0", "web", "static", "index.html"), []byte("changed"), 0o644))
		}, "new release tree is not intact"},
	} {
		t.Run(name, func(t *testing.T) {
			h, inst, sys := recoveryHost(t, tc.facts)
			scriptInspect(sys)
			if tc.edit != nil {
				tc.edit(h, inst, sys)
			}
			var out bytes.Buffer
			err := recoverWith(t.Context(), h, strings.NewReader(""), &out, ChoiceForward, "forward 2.0.0")
			if err == nil || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("err %v; output:\n%s", err, out.String())
			}
			if got := journalNow(t, inst); got.Phase != PhaseRecovery {
				t.Fatalf("the journal moved: %+v", got)
			}
			if strings.Contains(inst.log(), "Control start") || strings.Contains(inst.log(), "Switch") {
				t.Fatalf("the host was touched:\n%s", inst.log())
			}
		})
	}
}

func TestRecoverWithoutRecoveryAndAfterwards(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := recoveryHost(t, Facts{Class: "backup", ArchiveOK: true})
	scriptInspect(sys)
	must(t, recoverWith(t.Context(), h, strings.NewReader(""), &bytes.Buffer{}, ChoiceForward, "forward 2.0.0"))
	// The choice cannot be made twice; the journal is no longer in recovery.
	if err := recoverWith(t.Context(), h, strings.NewReader(""), &bytes.Buffer{}, ChoiceRollback, "rollback 1.0.0"); err == nil {
		t.Fatal("recovered twice")
	}
	if got := journalNow(t, inst); got.State != updates.Complete {
		t.Fatalf("%+v", got)
	}
}

// A crash during the recovery, after the choice was journalled: the ordinary
// run resumes it from the journalled phase and finishes it.
func TestACrashDuringRecoveryResumesThroughTheNormalRun(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := recoveryHost(t, Facts{Class: "backup", ArchiveOK: true})
	scriptInspect(sys)
	inst.writes, inst.failWrite = 0, 2 // the choice is write 1; the next record is lost
	if err := recoverWith(t.Context(), h, strings.NewReader(""), &bytes.Buffer{}, ChoiceForward, "forward 2.0.0"); err == nil {
		t.Fatal("the crash was not reported")
	}
	mid := journalNow(t, inst)
	if mid.Choice != ChoiceForward || mid.Phase != PhaseSwitch {
		t.Fatalf("the choice was not journalled first: %+v", mid)
	}
	must(t, runHost(t.Context(), h))
	if got := journalNow(t, inst); got.State != updates.Complete || got.Installed != "2.0.0" || inst.held {
		t.Fatalf("%+v", got)
	}
}

// The abort chain failed before the new release ever ran, so there is no
// archive: recover offers to start the previous release on the database as it
// is, and a failed (not yet reset) helper unit does not hide that.
func TestRecoverAbortStartsThePreviousReleaseOnTheUntouchedDatabase(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, sys := recoveryHost(t, Facts{})
	s := journalNow(t, inst)
	s.Failed, s.Archive, s.Opened = PhaseAbortStart, "", false
	putJournal(t, inst, s)
	sys.unit(installer.UpdateBackup).base.Active = "failed"
	var out bytes.Buffer
	must(t, recoverWith(t.Context(), h, strings.NewReader(""), &out, "status", ""))
	if !strings.Contains(out.String(), "abort: possible") || !strings.Contains(out.String(), "forward: refused") || !strings.Contains(out.String(), "rollback: refused") {
		t.Fatalf("status:\n%s", out.String())
	}
	if err := recoverWith(t.Context(), h, strings.NewReader(""), &bytes.Buffer{}, ChoiceAbort, "abort 2.0.0"); err == nil {
		t.Fatal("went on with the wrong confirmation")
	}
	must(t, recoverWith(t.Context(), h, strings.NewReader(""), &bytes.Buffer{}, ChoiceAbort, "abort 1.0.0"))
	got := journalNow(t, inst)
	if got.State != updates.Failed || got.Cause != updates.RecoveryAborted || got.Installed != "1.0.0" || inst.held || inst.stopped || inst.link != "1.0.0" {
		t.Fatalf("%+v held=%t\n%s", got, inst.held, inst.log())
	}
	for _, h := range sys.starts {
		if h == installer.UpdateRestore {
			t.Fatalf("abort ran the restore helper: %v", sys.starts)
		}
	}
}

func TestRecoverAbortIsRefusedOnceTheNewReleaseRan(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, inst, _ := recoveryHost(t, Facts{})
	s := journalNow(t, inst)
	s.Failed, s.Archive, s.Opened = PhaseAbortStart, "", true
	putJournal(t, inst, s)
	var out bytes.Buffer
	if err := recoverWith(t.Context(), h, strings.NewReader(""), &out, ChoiceAbort, "abort 1.0.0"); err == nil || !strings.Contains(out.String(), "was started in this update") {
		t.Fatalf("err %v\n%s", err, out.String())
	}
	if strings.Contains(inst.log(), "Control start") {
		t.Fatalf("the host was touched:\n%s", inst.log())
	}
}

// A helper unit that ended in failure stays "failed" until reset-failed. Nothing
// is running then, so the inspection still runs and the choices are offered; the
// report names the command that clears the unit.
func TestAFailedHelperUnitDoesNotStopTheInspection(t *testing.T) {
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	h, _, sys := recoveryHost(t, Facts{Class: "new", ArchiveOK: true, Schema: 11, ArchiveSchema: 10})
	scriptInspect(sys)
	sys.unit(installer.UpdateBackup).base.Active = "failed"
	var out bytes.Buffer
	must(t, recoverWith(t.Context(), h, strings.NewReader(""), &out, "status", ""))
	for _, want := range []string{"database files:   new", "rollback: possible", "systemctl reset-failed " + installer.UpdateBackup} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in\n%s", want, out.String())
		}
	}
}
