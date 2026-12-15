package updater

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func stepState(phase string) State {
	c := &updates.Candidate{Version: "2.0.0", ReleaseID: 7, AssetID: 12, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64), Size: 19}
	return State{Status: updates.Status{State: updates.Installing, Installed: "1.0.0", Candidate: c, RequestID: "update_example"}, Phase: phase,
		Previous: "1.0.0", PreviousManifest: strings.Repeat("c", 64), InstalledManifest: strings.Repeat("c", 64), Manifest: strings.Repeat("d", 64), Archive: "before.vbackup",
		PublisherProof: signCandidate(*c, strings.Repeat("d", 64))}
}

func TestInstallStepRefusesPreparedReleaseWithoutPublisherProof(t *testing.T) {
	h, inst, _ := testHost(t)
	for _, phase := range []string{PhaseHold, PhaseSwitch} {
		s := stepState(phase)
		s.PublisherProof = nil
		if _, err := h.Step(t.Context(), s); !errors.Is(err, updates.ErrUnsigned) || inst.log() != "" {
			t.Fatalf("%s advanced without proof: %v, %s", phase, err, inst.log())
		}
	}
}

// The phase-to-action mapping of the root step, for the phases that touch only
// the installer's host adapter. The state machine tests use a fake host whose
// Step ignores which unit it touches; this is the test that does not.
func TestStepCallsTheExpectedUnitsAndActionsForEachPhase(t *testing.T) {
	for _, tc := range []struct {
		phase string
		calls string
	}{
		{PhaseHold, "Hold true"},
		{PhaseDrain, "CheckReady 1.0.0 true"},
		{PhaseStop, "AllowBoot false\nControl stop vernimpd-backup.timer\nControl stop vernimpd-backup.service\nControl stop vernimpd.service"},
		{PhaseStart, "AllowBoot true\nControl start vernimpd.service"},
		{PhaseUndoStart, "AllowBoot true\nControl start vernimpd.service"},
		{PhaseReady, "CheckReady 2.0.0 true"},
		{PhaseCommit, "CommitVersion 2.0.0"},
		{PhaseRelease, "Control start vernimpd-backup.timer\nHold false"},
		{PhaseUndoRelease, "Control start vernimpd-backup.timer\nHold false"},
		{PhaseAbortRelease, "Control start vernimpd-backup.timer\nHold false"},
		{PhaseUndoStop, "AllowBoot false\nControl stop vernimpd.service"},
		{PhaseUndoReady, "CheckReady 1.0.0 true"},
		{PhaseAbortReady, "CheckReady 1.0.0 true"},
		{PhasePrune, "RefreshUpdater"},
	} {
		t.Run(tc.phase, func(t *testing.T) {
			h, inst, _ := testHost(t)
			s := stepState(tc.phase)
			s.History = []string{"0.9.0"}
			if _, err := h.Step(t.Context(), s); err != nil {
				t.Fatal(err)
			}
			if got := inst.log(); got != tc.calls {
				t.Fatalf("calls:\n%s\nwant:\n%s", got, tc.calls)
			}
		})
	}
}

// Every step that undoes or aborts an update must, when it fails, leave the
// daemon stopped, the stop marker and the hold in place. With that removed an
// old version could start on a half-restored database.
func TestFailedUndoOrAbortStepKeepsTheHoldAndStopsTheDaemon(t *testing.T) {
	for _, phase := range []string{PhaseUndoStop, PhaseUndoLink, PhaseUndoStart, PhaseUndoReady, PhaseUndoRelease, PhaseAbortStart, PhaseAbortReady, PhaseAbortRelease} {
		t.Run(phase, func(t *testing.T) {
			h, inst, _ := testHost(t)
			inst.held, inst.stopped = false, false
			fail := map[string]string{
				PhaseUndoStop: "Control stop vernimpd.service", PhaseUndoLink: "Switch 1.0.0", PhaseUndoStart: "Control start vernimpd.service", PhaseUndoRelease: "Control start vernimpd-backup.timer",
				PhaseAbortStart: "Control stop vernimp-update-backup.service", PhaseAbortRelease: "Control start vernimpd-backup.timer",
			}[phase]
			if fail == "" {
				inst.ready = func(string, bool) (bool, error) { return false, errors.New("not ready") }
			} else {
				inst.failures[fail] = errors.New("simulated failure")
			}
			if _, err := h.Step(t.Context(), stepState(phase)); err == nil {
				t.Fatal("the step did not fail")
			}
			if !inst.held || !inst.stopped {
				t.Fatalf("hold %t, stop marker %t after a failed %s", inst.held, inst.stopped, phase)
			}
			if !strings.Contains(inst.log(), "Control stop vernimpd.service") {
				t.Fatalf("the daemon was not stopped:\n%s", inst.log())
			}
		})
	}
}

func TestFailedForwardStepDoesNotTouchTheHold(t *testing.T) {
	h, inst, _ := testHost(t)
	inst.held, inst.stopped = true, false
	inst.failures["CommitVersion 2.0.0"] = errors.New("disk full")
	if _, err := h.Step(t.Context(), stepState(PhaseCommit)); err == nil {
		t.Fatal("the step did not fail")
	}
	if strings.Contains(inst.log(), "Control stop") || !inst.held {
		t.Fatalf("a forward failure changed the hold or stopped the committed daemon:\n%s", inst.log())
	}
}

// A start that is slow but alive gets a second round on the way back; a dead
// daemon does not, and the candidate's own wait is never extended.
// Model the polling interval without counting time the scheduler gives to
// other processes. A delayed wakeup could otherwise skip the first deadline.
type readinessClock struct{ *clock.Fake }

func (c readinessClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.Advance(d)
	return ctx.Err()
}

func TestReadyWaitExtendsOnlyForALiveDaemonAndOnlyOnTheWayBack(t *testing.T) {
	h, inst, sys := testHost(t)
	h.clk = readinessClock{clock.NewFake(time.Unix(0, 0).UTC())}
	h.timing.Ready, h.timing.RollbackReady = 40*time.Millisecond, 40*time.Millisecond
	var start time.Time
	inst.ready = func(string, bool) (bool, error) {
		if h.clk.Now().Sub(start) <= 60*time.Millisecond {
			return false, errors.New("starting")
		}
		return true, nil
	}
	try := func(phase, daemonState string) error {
		sys.unit(daemon).base.Active = daemonState
		start = h.clk.Now()
		_, err := h.Step(t.Context(), stepState(phase))
		return err
	}
	if err := try(PhaseUndoReady, "activating"); err != nil {
		t.Fatalf("a slow but live rollback start was given up: %v", err)
	}
	if err := try(PhaseAbortReady, "active"); err != nil {
		t.Fatalf("a slow but live abort start was given up: %v", err)
	}
	if err := try(PhaseUndoReady, "failed"); err == nil {
		t.Fatal("a daemon that is gone was waited for twice")
	}
	if err := try(PhaseReady, "activating"); err == nil {
		t.Fatal("the candidate's readiness wait was extended")
	}
	// A live daemon that never becomes ready gets exactly one extra round.
	inst.ready = func(string, bool) (bool, error) { return false, errors.New("starting") }
	if err := try(PhaseUndoReady, "active"); err == nil || h.clk.Now().Sub(start) != 2*h.timing.RollbackReady {
		t.Fatalf("rollback wait lasted %v, want two rounds and a timeout, got %v", h.clk.Now().Sub(start), err)
	}
}

func TestPruneKeepsTheInstalledAndTwoPreviousReleasesOnly(t *testing.T) {
	h, inst, _ := testHost(t)
	for _, v := range []string{"0.7.0", "0.8.0", "0.9.0", "1.0.0", "2.0.0", "3.0.0"} {
		must(t, mkdirAll(h.paths.releases, v))
	}
	must(t, mkdirAll(h.paths.releases, "not-a-version"))
	s := stepState(PhasePrune)
	s.Installed, s.History = "2.0.0", []string{"0.8.0", "0.9.0", "1.0.0"}
	if _, err := h.Step(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	// Kept: 2.0.0 (installed), 1.0.0 and 0.9.0 (the last two of the history).
	// Removed: everything else that is a release, including the rolled back 3.0.0.
	if got, want := strings.Join(inst.pruned, ","), "0.7.0,0.8.0,3.0.0"; got != want {
		t.Fatalf("pruned %s, want %s", got, want)
	}
}

func TestPruneFailureDoesNotFailTheUpdate(t *testing.T) {
	h, inst, _ := testHost(t)
	must(t, mkdirAll(h.paths.releases, "0.5.0"))
	inst.failures["Prune 0.5.0"] = errors.New("busy")
	s := stepState(PhasePrune)
	s.Installed = "2.0.0"
	if _, err := h.Step(t.Context(), s); err != nil {
		t.Fatalf("a tree that cannot be removed failed the update: %v", err)
	}
	inst.failures["RefreshUpdater"] = errors.New("cannot publish")
	if _, err := h.Step(t.Context(), s); err == nil {
		t.Fatal("a failed updater refresh was ignored")
	}
}

func TestRetainedListNamesTheLastCommittedAndFailedTransactions(t *testing.T) {
	s := State{Archives: []string{"update_a", "update_b", "update_c"}, FailedArchives: []string{"update_x", "update_y", "update_z"}}
	if got := strings.Join(retained(s), ","); got != "update_b,update_c,update_z" {
		t.Fatal(got)
	}
	if got := retained(State{}); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestHelperUnitsAreTheInstallerManagedOnes(t *testing.T) {
	if installer.UpdateBackup != "vernimp-update-backup.service" || installer.UpdateRestore != "vernimp-update-restore.service" {
		t.Fatal("the helper unit names changed; the deploy units and the runbook must follow")
	}
}

func mkdirAll(root, name string) error { return os.MkdirAll(filepath.Join(root, name), 0o755) }

// The real installer host offers everything the updater needs. Both
// assertions are checked by the compiler; the second is the one RunHost and
// RunRecover make at run time, where a failure would be ErrNoUnitControl.
var (
	_ installerAPI = (*installer.UpdateHost)(nil)
	_ unitSystem   = (*installer.UpdateHost)(nil)
)

func TestTheRealInstallerHostHasUnitControl(t *testing.T) {
	if _, ok := any((*installer.UpdateHost)(nil)).(unitSystem); !ok {
		t.Fatal(ErrNoUnitControl)
	}
	if _, ok := any((*installer.UpdateHost)(nil)).(installerAPI); !ok {
		t.Fatal("the installer host does not satisfy what the updater calls")
	}
}

// A recorded signature goes with its release, also when only the signature is
// left, and the kept releases keep theirs.
func TestPruneRemovesReleaseSignaturesWithTheirRelease(t *testing.T) {
	h, inst, _ := testHost(t)
	for _, v := range []string{"0.8.0", "0.9.0", "2.0.0"} {
		must(t, mkdirAll(h.paths.releases, v))
	}
	for _, v := range []string{"0.7.0", "0.8.0", "0.9.0", "2.0.0", "not-a-version"} {
		must(t, os.WriteFile(filepath.Join(h.paths.releases, v+".sig.json"), []byte("{}\n"), 0o644))
	}
	s := stepState(PhasePrune)
	s.Installed, s.History = "2.0.0", []string{"0.9.0"}
	if _, err := h.Step(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(inst.pruned, ","), "0.7.0,0.8.0"; got != want {
		t.Fatalf("pruned %s, want %s", got, want)
	}
}
