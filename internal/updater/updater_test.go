package updater

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

var errCrash = errors.New("simulated process interruption")

type journalHost struct {
	path                            string
	phase, failure                  string
	crashAfter                      bool
	cancel                          context.CancelFunc
	fired                           bool
	link, version                   string
	held, stopped, backed, restored bool
	prepareErr                      error
}

func (h *journalHost) Save(s State) error {
	if h.phase != "" && h.phase == s.Phase && !h.fired && !h.crashAfter {
		h.fired = true
		return errCrash
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	return os.WriteFile(h.path, b, 0600)
}
func (h *journalHost) load(t *testing.T) State {
	t.Helper()
	var s State
	b, e := os.ReadFile(h.path)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &s); e != nil {
		t.Fatal(e)
	}
	return s
}
func (h *journalHost) Prepare(context.Context, updates.Request) (updates.Candidate, string, error) {
	if h.prepareErr != nil {
		return updates.Candidate{}, "", h.prepareErr
	}
	return updates.Candidate{}, "", errors.New("unexpected prepare")
}
func (h *journalHost) Step(ctx context.Context, s State) (string, error) {
	if s.Phase == h.phase && !h.fired && h.crashAfter {
		h.fired = true
		defer h.cancel()
	}
	if s.Phase == h.failure {
		return "", errors.New("step failed")
	}
	switch s.Phase {
	case PhaseHold:
		h.held = true
	case PhaseStop, PhaseUndoStop:
		h.stopped = true
	case PhaseBackup:
		if !h.stopped || !h.held {
			return "", errors.New("unsafe backup")
		}
		h.backed = true
		return "before.vbackup", nil
	case PhaseSwitch:
		if !h.backed {
			return "", errors.New("no backup")
		}
		h.link = s.Candidate.Version
	case PhaseStart, PhaseUndoStart, PhaseAbortStart:
		if !h.held {
			return "", errors.New("unsafe start")
		}
		h.stopped = false
	case PhaseCommit:
		h.version = s.Candidate.Version
	case PhaseRelease, PhaseUndoRelease, PhaseAbortRelease:
		h.held = false
	case PhaseUndoLink:
		h.link = s.Previous
	case PhaseUndoData:
		if !h.stopped || !h.backed {
			return "", errors.New("unsafe restore")
		}
		h.restored = true
	}
	return "", nil
}
func fixture(t *testing.T) (*journalHost, State, updates.Request) {
	t.Helper()
	h := &journalHost{path: filepath.Join(t.TempDir(), "journal"), link: "1.0.0", version: "1.0.0", fired: true}
	c := &updates.Candidate{Version: "2.0.0", ReleaseID: 7, AssetID: 12, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64), Size: 19}
	s := State{Status: updates.Status{State: updates.Prepared, Installed: "1.0.0", Candidate: c}, InstalledManifest: strings.Repeat("c", 64), Manifest: strings.Repeat("d", 64)}
	if err := h.Save(s); err != nil {
		t.Fatal(err)
	}
	h.fired = false
	return h, s, updates.Request{ID: "update_example", Action: "install", Version: c.Version, ReleaseID: c.ReleaseID}
}

func TestPrepareRecordsActionableCausesWithoutRawErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{{updates.ErrManifestUnreadable, updates.ManifestUnreadable}, {updates.ErrManifestSchema, updates.ManifestSchema}, {updates.ErrAsset, updates.DigestMismatch}} {
		t.Run(tc.code, func(t *testing.T) {
			h, s, r := fixture(t)
			s.State, r.Action = updates.Ready, "prepare"
			h.prepareErr = errors.Join(tc.err, errors.New("test-only raw response must not be persisted"))
			m := Machine{Host: h, Clock: clock.Real()}
			must(t, m.Apply(t.Context(), s, &r))
			got := h.load(t)
			if got.Phase != "" || got.State != updates.Failed || got.Cause != tc.code {
				t.Fatalf("incorrect prepare failure: %+v", got)
			}
			data, err := os.ReadFile(h.path)
			must(t, err)
			if strings.Contains(string(data), "test-only raw response") {
				t.Fatal("raw preparation error reached the journal")
			}
		})
	}
}

func TestInstallResumesBeforeEachPhaseRecord(t *testing.T) {
	for _, phase := range []string{PhaseHold, PhaseDrain, PhaseStop, PhaseBackup, PhaseSwitch, PhaseStart, PhaseReady, PhaseCommit, PhaseRelease, PhasePrune} {
		t.Run(phase, func(t *testing.T) {
			h, s, r := fixture(t)
			h.phase = phase
			m := Machine{Host: h, Clock: clock.Real()}
			if err := m.Apply(t.Context(), s, &r); !errors.Is(err, errCrash) {
				t.Fatalf("expected interruption, got %v", err)
			}
			s = h.load(t)
			var req *updates.Request
			if s.Phase == "" {
				req = &r
			}
			if err := m.Apply(t.Context(), s, req); err != nil {
				t.Fatal(err)
			}
			if got := h.load(t); got.State != updates.Complete || h.held || h.stopped || h.link != "2.0.0" || got.Installed != "2.0.0" {
				t.Fatalf("wrong completed state: %+v", got)
			}
		})
	}
}

func TestInstallResumesAfterEachRecordedSideEffect(t *testing.T) {
	for _, phase := range []string{PhaseHold, PhaseDrain, PhaseStop, PhaseBackup, PhaseSwitch, PhaseStart, PhaseReady, PhaseCommit, PhaseRelease, PhasePrune} {
		t.Run(phase, func(t *testing.T) {
			h, s, r := fixture(t)
			h.phase, h.crashAfter = phase, true
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h.cancel = cancel
			m := Machine{Host: h, Clock: clock.Real()}
			if err := m.Apply(ctx, s, &r); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected interruption, got %v", err)
			}
			if got := h.load(t); got.Phase != phase {
				t.Fatalf("missing durable intent for %s", phase)
			}
			if err := m.Apply(t.Context(), h.load(t), nil); err != nil {
				t.Fatal(err)
			}
			if got := h.load(t); got.State != updates.Complete || h.held || h.stopped || h.link != "2.0.0" || got.Installed != "2.0.0" {
				t.Fatalf("wrong completed state: %+v", got)
			}
		})
	}
}

func TestMissedReadinessRestoresOrRequiresRecovery(t *testing.T) {
	h, s, r := fixture(t)
	h.failure = PhaseReady
	m := Machine{Host: h, Clock: clock.Real()}
	if err := m.Apply(t.Context(), s, &r); err != nil {
		t.Fatal(err)
	}
	if got := h.load(t); got.State != updates.Failed || !h.restored || h.held || h.link != "1.0.0" || got.Installed != "1.0.0" {
		t.Fatalf("rollback not confirmed: %+v", got)
	}
	h, s, r = fixture(t)
	h.failure = PhaseUndoData
	m.Host = h
	s.State, s.Phase, s.Previous, s.Archive = updates.Installing, PhaseUndoData, "1.0.0", "before.vbackup"
	h.held, h.stopped, h.backed = true, true, true
	if err := m.Apply(t.Context(), s, nil); err != nil {
		t.Fatal(err)
	}
	if got := h.load(t); got.State != updates.Recovery || !h.held || !h.stopped {
		t.Fatalf("recovery did not retain hold: %+v", got)
	}
}

func TestEveryRollbackStepFailureRequiresRecovery(t *testing.T) {
	for _, phase := range []string{PhaseUndoStop, PhaseUndoLink, PhaseUndoData, PhaseUndoStart, PhaseUndoReady, PhaseUndoRelease, PhaseAbortStart, PhaseAbortReady, PhaseAbortRelease} {
		t.Run(phase, func(t *testing.T) {
			h, s, _ := fixture(t)
			h.held, h.stopped, h.backed, h.failure = true, true, true, phase
			s.State, s.Phase, s.Previous, s.Archive = updates.Installing, phase, "1.0.0", "before.vbackup"
			m := Machine{Host: h, Clock: clock.Real()}
			if err := m.Apply(t.Context(), s, nil); err != nil {
				t.Fatal(err)
			}
			if got := h.load(t); got.State != updates.Recovery || got.Phase != PhaseRecovery || !h.held {
				t.Fatalf("failed to retain recovery state: %+v", got)
			}
		})
	}
}

func TestRootJournalRefusesOlderOrEqualRelease(t *testing.T) {
	h, s, r := fixture(t)
	m := Machine{Host: h, Clock: clock.Real()}
	for _, v := range []string{"0.99.99", "1.0.0", "../2.0.0"} {
		r.Version, r.Action, r.ID = v, "prepare", "update_other"
		if err := m.Apply(t.Context(), s, &r); err == nil || !strings.Contains(err.Error(), "not newer") {
			t.Fatalf("accepted %s: %v", v, err)
		}
	}
}
