package updater

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/installer"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// stepRecorder wraps the journal host of updater_test.go: it fails a phase a set
// number of times and records the phases and the saved causes.
type stepRecorder struct {
	*journalHost
	failures map[string]int
	phases   []string
	causes   []string
	attempts []int
}

func (r *stepRecorder) Step(ctx context.Context, s State) (string, error) {
	r.phases = append(r.phases, s.Phase)
	if r.failures[s.Phase] > 0 {
		r.failures[s.Phase]--
		return "", errors.New("step failed")
	}
	return r.journalHost.Step(ctx, s)
}

func (r *stepRecorder) Save(s State) error {
	r.causes = append(r.causes, s.Cause)
	r.attempts = append(r.attempts, s.Attempts)
	return r.journalHost.Save(s)
}

func newRecorder(t *testing.T) (*stepRecorder, State, updates.Request) {
	t.Helper()
	h, s, r := fixture(t)
	return &stepRecorder{journalHost: h, failures: map[string]int{}}, s, r
}

func noWait(int) time.Duration { return 0 }

func TestAForwardStepThatKeepsFailingIsRetriedAndEscalatesToTheStatus(t *testing.T) {
	for _, phase := range []string{PhaseCommit, PhaseRelease, PhasePrune} {
		t.Run(phase, func(t *testing.T) {
			rec, s, r := newRecorder(t)
			rec.failures[phase] = 5
			m := Machine{Host: rec, Clock: clock.Real(), Backoff: noWait}
			if err := m.Apply(t.Context(), s, &r); err != nil {
				t.Fatal(err)
			}
			got := rec.load(t)
			if got.State != updates.Complete || got.Installed != "2.0.0" || got.Cause != "" || got.Attempts != 0 || rec.held || rec.link != "2.0.0" {
				t.Fatalf("not completed after the retries: %+v", got)
			}
			if rec.restored {
				t.Fatal("a failure after the commit point restored the backup")
			}
			// The cause appears with the third failure and not before; it clears on success.
			first := -1
			for i, c := range rec.causes {
				if c == updates.ForwardRetrying {
					first = i
					break
				}
			}
			if first < 0 || rec.attempts[first] != DefaultEscalateAfter {
				t.Fatalf("escalated at %d (attempts %v, causes %v)", first, rec.attempts, rec.causes)
			}
			if len(got.Archives) != 1 || got.Archives[0] != r.ID {
				t.Fatalf("archives %v", got.Archives)
			}
		})
	}
}

func TestAForwardRetryStopsWithTheContextAndKeepsItsCount(t *testing.T) {
	rec, s, r := newRecorder(t)
	rec.failures[PhaseCommit] = 1 << 20
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	m := Machine{Host: rec, Clock: clock.Real(), Backoff: func(attempt int) time.Duration {
		if attempt == 4 {
			cancel()
			return time.Hour
		}
		return 0
	}}
	if err := m.Apply(ctx, s, &r); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
	got := rec.load(t)
	if got.Phase != PhaseCommit || got.Attempts != 4 || got.Cause != updates.ForwardRetrying || got.State != updates.Installing {
		t.Fatalf("%+v", got)
	}
	if rec.restored || !rec.held {
		t.Fatal("an interrupted forward retry touched the rollback or the hold")
	}
}

func TestAFailedSwitchStartsThePreviousReleaseWithoutRestoringTheDatabase(t *testing.T) {
	rec, s, r := newRecorder(t)
	rec.failures[PhaseSwitch] = 1
	m := Machine{Host: rec, Clock: clock.Real()}
	if err := m.Apply(t.Context(), s, &r); err != nil {
		t.Fatal(err)
	}
	got := rec.load(t)
	if got.State != updates.Failed || got.Cause != updates.SwitchFailed || rec.restored || rec.held || rec.link != "1.0.0" || got.Installed != "1.0.0" {
		t.Fatalf("%+v restored=%t held=%t link=%s", got, rec.restored, rec.held, rec.link)
	}
	if want := "hold,drain,stop,backup,switch,abort_start,abort_ready,abort_release"; strings.Join(rec.phases, ",") != want {
		t.Fatalf("phases %v", rec.phases)
	}
	if len(got.FailedArchives) != 1 {
		t.Fatalf("failed archives %v", got.FailedArchives)
	}
}

// An update that failed before its backup has nothing to look at and must not
// displace the last failed one that has.
func TestFailureBeforeTheBackupKeepsTheLastDiagnosticArchive(t *testing.T) {
	rec, s, r := newRecorder(t)
	s.FailedArchives = []string{"update_x"}
	rec.failures[PhaseDrain] = 1
	if err := (Machine{Host: rec, Clock: clock.Real()}).Apply(t.Context(), s, &r); err != nil {
		t.Fatal(err)
	}
	if got := rec.load(t); got.State != updates.Failed || strings.Join(got.FailedArchives, ",") != "update_x" {
		t.Fatalf("%s %v", got.State, got.FailedArchives)
	}
}

func TestRetentionBookkeepingIsBounded(t *testing.T) {
	rec, s, r := newRecorder(t)
	s.Archives, s.FailedArchives, s.History = []string{"update_a", "update_b"}, []string{"update_x", "update_y"}, []string{"0.8.0", "0.9.0"}
	m := Machine{Host: rec, Clock: clock.Real()}
	if err := m.Apply(t.Context(), s, &r); err != nil {
		t.Fatal(err)
	}
	got := rec.load(t)
	if len(got.Archives) != 2 || got.Archives[1] != r.ID || got.Archives[0] != "update_b" || len(got.History) != 2 || got.History[1] != "1.0.0" {
		t.Fatalf("%+v", got)
	}
	rec, s, r = newRecorder(t)
	s.FailedArchives = []string{"update_x", "update_y"}
	rec.failures[PhaseReady] = 1
	if err := (Machine{Host: rec, Clock: clock.Real()}).Apply(t.Context(), s, &r); err != nil {
		t.Fatal(err)
	}
	if got := rec.load(t); len(got.FailedArchives) != 1 || got.FailedArchives[0] != r.ID {
		t.Fatalf("%v", got.FailedArchives)
	}
}

// ---- Recover (the journal part of `vernimp-updater recover`)

func recoveryState(t *testing.T) (*stepRecorder, State) {
	t.Helper()
	rec, s, r := newRecorder(t)
	rec.held, rec.stopped, rec.backed = true, true, true
	s.State, s.Phase, s.Previous, s.PreviousManifest, s.Archive, s.RequestID = updates.Recovery, PhaseRecovery, "1.0.0", s.InstalledManifest, "before.vbackup", r.ID
	s.Cause, s.Failed = "update_recovery_required", PhaseUndoData
	must(t, rec.journalHost.Save(s))
	return rec, s
}

func TestRecoverForwardRunsTheForwardChainFromTheSwitch(t *testing.T) {
	rec, s := recoveryState(t)
	if err := (Machine{Host: rec, Clock: clock.Real()}).Recover(t.Context(), s, ChoiceForward); err != nil {
		t.Fatal(err)
	}
	got := rec.load(t)
	if got.State != updates.Complete || got.Phase != "" || got.Installed != "2.0.0" || got.Choice != ChoiceForward || got.Failed != "" || got.Cause != "" || rec.held || rec.stopped {
		t.Fatalf("%+v", got)
	}
	if want := "switch,start_pending,ready,commit,release_hold,prune"; strings.Join(rec.phases, ",") != want {
		t.Fatalf("phases %v", rec.phases)
	}
}

func TestSetRollbackRestrictionSurvivesFailedRetriesUntilProof(t *testing.T) {
	rec, s := recoveryState(t)
	s.Archive = setReceiptFile
	m := Machine{Host: rec, Clock: clock.Real()}
	for _, phase := range []string{PhaseUndoStop, PhaseUndoLink, PhaseUndoStart} {
		before := len(rec.phases)
		if err := m.Recover(t.Context(), s, ChoiceForward); err == nil || len(rec.phases) != before {
			t.Fatalf("forward allowed after %s", s.Failed)
		}
		rec.failures[phase] = 1
		must(t, m.Recover(t.Context(), s, ChoiceRollback))
		s = rec.load(t)
		if s.Phase != PhaseRecovery || s.Failed != phase {
			t.Fatalf("expected recovery at %s, got %s/%s", phase, s.Phase, s.Failed)
		}
		o := goodObservation()
		o.Journal = s
		if no := decide(o, ChoiceRollback); len(no) != 0 {
			t.Fatalf("rollback after %s: %v", phase, no)
		}
		if no := decide(o, ChoiceForward); (len(no) == 0) != rec.restored {
			t.Fatalf("after %s, proved=%t, forward refusals: %v", phase, rec.restored, no)
		}
	}
}

func TestRecoverRollbackRunsTheUndoChainAndEndsFailed(t *testing.T) {
	rec, s := recoveryState(t)
	if err := (Machine{Host: rec, Clock: clock.Real()}).Recover(t.Context(), s, ChoiceRollback); err != nil {
		t.Fatal(err)
	}
	got := rec.load(t)
	if got.State != updates.Failed || got.Cause != updates.RecoveryResolved || got.Choice != ChoiceRollback || got.Installed != "1.0.0" || !rec.restored || rec.held || rec.link != "1.0.0" {
		t.Fatalf("%+v restored=%t", got, rec.restored)
	}
	if want := "rollback_stop,rollback_link,rollback_data,rollback_start,rollback_ready,rollback_release"; strings.Join(rec.phases, ",") != want {
		t.Fatalf("phases %v", rec.phases)
	}
}

func TestRecoverRefusesWhatTheJournalCannotSupport(t *testing.T) {
	rec, s := recoveryState(t)
	m := Machine{Host: rec, Clock: clock.Real()}
	for name, tc := range map[string]struct {
		edit   func(*State)
		choice string
	}{
		"not in recovery":    {func(s *State) { s.Phase = PhaseStop }, ChoiceForward},
		"no archive":         {func(s *State) { s.Archive = "" }, ChoiceForward},
		"no candidate":       {func(s *State) { s.Candidate = nil }, ChoiceRollback},
		"no previous":        {func(s *State) { s.Previous = "" }, ChoiceRollback},
		"unknown choice":     {func(s *State) {}, "ignore"},
		"an invalid request": {func(s *State) { s.RequestID = "../x" }, ChoiceForward},
	} {
		t.Run(name, func(t *testing.T) {
			c := s
			tc.edit(&c)
			if err := m.Recover(t.Context(), c, tc.choice); err == nil {
				t.Fatal("accepted")
			}
			if len(rec.phases) != 0 {
				t.Fatalf("a step ran: %v", rec.phases)
			}
		})
	}
}

// The choice is one journal write. A crash after it resumes through the
// ordinary chain, and asking again is refused because the phase has moved on.
func TestRecoveryChoiceIsJournalledAndSurvivesACrash(t *testing.T) {
	rec, s := recoveryState(t)
	rec.phase = PhaseSwitch // the journal host fails the first save of this phase
	m := Machine{Host: rec, Clock: clock.Real()}
	if err := m.Recover(t.Context(), s, ChoiceForward); !errors.Is(err, errCrash) {
		t.Fatalf("expected the simulated crash, got %v", err)
	}
	// Nothing was journalled; the journal still says recovery, and the same choice may be asked again.
	if got := rec.load(t); got.Phase != PhaseRecovery {
		t.Fatalf("journal phase after the crash: %q", got.Phase)
	}
	rec.fired = true
	if err := m.Recover(t.Context(), rec.load(t), ChoiceForward); err != nil {
		t.Fatalf("the repeated choice failed: %v", err)
	}
	done := rec.load(t)
	if done.State != updates.Complete {
		t.Fatalf("%+v", done)
	}
	if err := m.Recover(t.Context(), done, ChoiceRollback); err == nil {
		t.Fatal("a recovery choice was accepted on a journal that is not in recovery")
	}
}

func TestACrashAfterTheChoiceResumesThroughTheNormalPhaseChain(t *testing.T) {
	rec, s := recoveryState(t)
	rec.phase, rec.crashAfter = PhaseStart, true
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rec.cancel = cancel
	m := Machine{Host: rec, Clock: clock.Real()}
	if err := m.Recover(ctx, s, ChoiceForward); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected an interruption, got %v", err)
	}
	mid := rec.load(t)
	if mid.Phase != PhaseStart || mid.Choice != ChoiceForward {
		t.Fatalf("the choice was not journalled before the step: %+v", mid)
	}
	if err := m.Apply(t.Context(), mid, nil); err != nil {
		t.Fatal(err)
	}
	if got := rec.load(t); got.State != updates.Complete || got.Installed != "2.0.0" || rec.held {
		t.Fatalf("%+v", got)
	}
}

// ---- Abort: a way out when the abort chain itself failed

// The review's demonstration: the backup fails (a full disk), and then the
// abort chain cannot start the previous release either. The journal is in
// Recovery required with no archive. `abort` must be the way out, and it must
// finish the abort without restoring anything.
func TestReviewRecoveryFromTheAbortChainHasAWayOut(t *testing.T) {
	rec, s, r := newRecorder(t)
	rec.failures[PhaseBackup] = 1
	rec.failures[PhaseAbortReady] = 1
	m := Machine{Host: rec, Clock: clock.Real(), Backoff: noWait}
	if err := m.Apply(t.Context(), s, &r); err != nil {
		t.Fatal(err)
	}
	got := rec.load(t)
	if got.Phase != PhaseRecovery || got.Failed != PhaseAbortReady || got.Archive != "" || got.Opened {
		t.Fatalf("setup: %+v", got)
	}
	o := Observation{Journal: got, Hold: true, Stopped: true, Daemon: "inactive", Helpers: map[string]string{installer.UpdateRestore: "inactive", installer.UpdateBackup: "inactive"},
		Inventory: got.Installed, InventoryManifest: got.InstalledManifest, Link: got.Previous, FactsErr: "not inspected"}
	if no := decide(o, ChoiceAbort); len(no) != 0 {
		t.Fatalf("abort refused: %v", no)
	}
	if no := decide(o, ChoiceForward); len(no) == 0 {
		t.Fatal("forward is not possible without an archive")
	}
	rec.phases = nil
	if err := m.Recover(t.Context(), got, ChoiceAbort); err != nil {
		t.Fatal(err)
	}
	end := rec.load(t)
	if end.State != updates.Failed || end.Cause != updates.RecoveryAborted || end.Choice != ChoiceAbort || end.Installed != "1.0.0" || rec.held || rec.restored {
		t.Fatalf("%+v held=%t restored=%t", end, rec.held, rec.restored)
	}
	if want := "abort_start,abort_ready,abort_release"; strings.Join(rec.phases, ",") != want {
		t.Fatalf("phases %v", rec.phases)
	}
}

func TestTheJournalSaysWhenTheNewReleaseWasStarted(t *testing.T) {
	// A readiness failure: the new release was started, so `abort` is not possible.
	rec, s, r := newRecorder(t)
	rec.failures[PhaseReady] = 1
	rec.failures[PhaseUndoReady] = 1 << 10
	m := Machine{Host: rec, Clock: clock.Real(), Backoff: noWait}
	if err := m.Apply(t.Context(), s, &r); err != nil {
		t.Fatal(err)
	}
	got := rec.load(t)
	if got.Phase != PhaseRecovery || !got.Opened {
		t.Fatalf("%+v", got)
	}
	if err := m.Recover(t.Context(), got, ChoiceAbort); err == nil {
		t.Fatal("abort was allowed after the new release had started")
	}
}

func TestAbortRefusesWhatTheJournalDoesNotProve(t *testing.T) {
	rec, s, r := newRecorder(t)
	rec.failures[PhaseBackup] = 1
	rec.failures[PhaseAbortStart] = 1
	m := Machine{Host: rec, Clock: clock.Real(), Backoff: noWait}
	must(t, m.Apply(t.Context(), s, &r))
	base := rec.load(t)
	if base.Phase != PhaseRecovery || base.Failed != PhaseAbortStart {
		t.Fatalf("setup: %+v", base)
	}
	for name, edit := range map[string]func(*State){
		"the new release ran":             func(s *State) { s.Opened = true },
		"the failed step is not an abort": func(s *State) { s.Failed = PhaseUndoData },
		"the failed step is not recorded": func(s *State) { s.Failed = "" },
		"no previous release":             func(s *State) { s.Previous = "" },
		"not in recovery":                 func(s *State) { s.Phase = PhaseStop },
		"no candidate":                    func(s *State) { s.Candidate = nil },
		"an invalid request":              func(s *State) { s.RequestID = "../x" },
	} {
		t.Run(name, func(t *testing.T) {
			st := base
			edit(&st)
			if err := m.Recover(t.Context(), st, ChoiceAbort); err == nil {
				t.Fatal("abort was accepted")
			}
		})
	}
}

// ---- The one rule for the automatic abort path

// The review's demonstration (UF2+IF4 finding 1). The new release started and
// failed readiness, the undo chain then failed at rollback_data, and the operator
// chose forward. A switch that fails now must not start the previous release on
// the database the new release has opened: it is Recovery required again, with
// the database and the hold as they are.
func TestReviewASwitchThatFailsDuringForwardRecoveryIsRecoveryRequiredNotAnAbort(t *testing.T) {
	rec, s, r := newRecorder(t)
	rec.failures[PhaseReady] = 1
	rec.failures[PhaseUndoData] = 1
	m := Machine{Host: rec, Clock: clock.Real(), Backoff: noWait}
	if err := m.Apply(t.Context(), s, &r); err != nil {
		t.Fatal(err)
	}
	got := rec.load(t)
	if got.Phase != PhaseRecovery || got.Failed != PhaseUndoData || !got.Opened {
		t.Fatalf("setup: %+v", got)
	}
	rec.phases, rec.restored = nil, false
	rec.failures[PhaseSwitch] = 1
	if err := m.Recover(t.Context(), got, ChoiceForward); err != nil {
		t.Fatal(err)
	}
	end := rec.load(t)
	if end.Phase != PhaseRecovery || end.State != updates.Recovery || end.Failed != PhaseSwitch || !end.Opened || end.Archive != "before.vbackup" || end.Installed != "1.0.0" || end.Choice != ChoiceForward {
		t.Fatalf("not Recovery required at the switch: %+v", end)
	}
	if want := "switch"; strings.Join(rec.phases, ",") != want {
		t.Fatalf("phases after forward: %v (an abort step started the previous release on the opened database)", rec.phases)
	}
	if !rec.held || rec.restored {
		t.Fatalf("the hold or the database was touched: held=%t restored=%t", rec.held, rec.restored)
	}
	// Both ways out stay open, and the abort does not: the new release has run.
	rec.phases = nil
	if err := m.Recover(t.Context(), end, ChoiceAbort); err == nil {
		t.Fatal("abort was accepted after the new release had run")
	}
	if len(rec.phases) != 0 {
		t.Fatalf("abort ran steps: %v", rec.phases)
	}
	if err := m.Recover(t.Context(), end, ChoiceRollback); err != nil {
		t.Fatalf("rollback after a failed forward switch: %v", err)
	}
	if fin := rec.load(t); fin.State != updates.Failed || !rec.restored || fin.Cause != updates.RecoveryResolved {
		t.Fatalf("%+v restored=%t", fin, rec.restored)
	}
}

// The rule itself: with Opened true, no failure of any phase before the start
// leads into the abort chain, whatever brought the journal there.
func TestTheAbortPathIsTakenOnlyWhenTheJournalProvesThatTheNewReleaseNeverOpenedTheDatabase(t *testing.T) {
	for _, phase := range []string{PhaseHold, PhaseDrain, PhaseStop, PhaseBackup, PhaseSwitch} {
		for _, opened := range []bool{false, true} {
			name := phase + "/never opened"
			if opened {
				name = phase + "/opened"
			}
			t.Run(name, func(t *testing.T) {
				rec, s, _ := newRecorder(t)
				rec.held, rec.stopped, rec.backed = true, true, true
				s.State, s.Phase, s.Previous, s.PreviousManifest, s.Opened = updates.Installing, phase, "1.0.0", s.InstalledManifest, opened
				s.RequestID = "update_example"
				rec.failures[phase] = 1
				if err := (Machine{Host: rec, Clock: clock.Real()}).Apply(t.Context(), s, nil); err != nil {
					t.Fatal(err)
				}
				got := rec.load(t)
				ranAbort := false
				for _, p := range rec.phases {
					ranAbort = ranAbort || abortPhase(p)
				}
				if opened {
					if ranAbort || got.Phase != PhaseRecovery || got.State != updates.Recovery || got.Failed != phase || !got.Opened {
						t.Fatalf("an opened journal took the abort path or lost its cause: phases %v, %+v", rec.phases, got)
					}
					if !rec.held {
						t.Fatal("the hold was released")
					}
					return
				}
				if !ranAbort || got.Phase != "" || got.State != updates.Failed {
					t.Fatalf("a journal that proves the new release never ran did not abort: phases %v, %+v", rec.phases, got)
				}
			})
		}
	}
}

// Opened says what happened in this update. An update that started the new
// release must not leave `opened` standing for the next one: with a stale flag
// every later abort-chain recovery would refuse `abort`, the dead end that the
// flag was meant to remove.
func TestOpenedIsResetForEachNewUpdate(t *testing.T) {
	rec, s, r := newRecorder(t)
	m := Machine{Host: rec, Clock: clock.Real(), Backoff: noWait}
	must(t, m.Apply(t.Context(), s, &r)) // the first update starts the new release and commits
	first := rec.load(t)
	if first.State != updates.Complete || !first.Opened {
		t.Fatalf("setup: %+v", first)
	}
	// A second update: its backup fails and then the abort chain cannot start the
	// previous release either.
	second := first
	second.State, second.Phase, second.Cause = updates.Prepared, "", ""
	second.Candidate = &updates.Candidate{Version: "3.0.0", ReleaseID: 8, AssetID: 13, Commit: strings.Repeat("e", 40), Digest: strings.Repeat("f", 64), Size: 19}
	second.Manifest = strings.Repeat("9", 64)
	must(t, rec.journalHost.Save(second))
	req := updates.Request{ID: "update_second", Action: "install", Version: "3.0.0", ReleaseID: 8}
	rec.phases, rec.failures[PhaseBackup], rec.failures[PhaseAbortReady] = nil, 1, 1
	must(t, m.Apply(t.Context(), second, &req))
	got := rec.load(t)
	if got.Phase != PhaseRecovery || got.Failed != PhaseAbortReady || got.Opened {
		t.Fatalf("the second update inherited the first one's opened flag: %+v", got)
	}
	if err := m.Recover(t.Context(), got, ChoiceAbort); err != nil {
		t.Fatalf("abort is refused after an update that never started the new release: %v", err)
	}
}
