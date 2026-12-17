// Package updater owns the root update journal. Its Host operations must
// reconcile observable results: every phase may be resumed after a crash.
package updater

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const (
	PhasePrepare      = "prepare"
	PhaseHold         = "hold"
	PhaseDrain        = "drain"
	PhaseStop         = "stop"
	PhaseBackup       = "backup"
	PhaseSwitch       = "switch"
	PhaseStart        = "start_pending"
	PhaseReady        = "ready"
	PhaseCommit       = "commit"
	PhaseRelease      = "release_hold"
	PhasePrune        = "prune"
	PhaseUndoStop     = "rollback_stop"
	PhaseUndoLink     = "rollback_link"
	PhaseUndoData     = "rollback_data"
	PhaseUndoStart    = "rollback_start"
	PhaseUndoReady    = "rollback_ready"
	PhaseUndoRelease  = "rollback_release"
	PhaseAbortStart   = "abort_start"
	PhaseAbortReady   = "abort_ready"
	PhaseAbortRelease = "abort_release"
	PhaseRecovery     = "recovery"
)

type State struct {
	updates.Status
	Phase             string             `json:"phase"`
	Previous          string             `json:"previous,omitempty"`
	PreviousManifest  string             `json:"previousManifest,omitempty"`
	InstalledManifest string             `json:"installedManifest"`
	Manifest          string             `json:"manifest,omitempty"`
	PublisherProof    *updates.Signature `json:"publisherSignature,omitempty"`
	Archive           string             `json:"archive,omitempty"`
	History           []string           `json:"history,omitempty"`
	Repository        string             `json:"repository,omitempty"`
	// Instance is the installation this journal belongs to. A journal at rest
	// that names another installation or release than the installer inventory is
	// a leftover (uninstall keeps it) and is adopted, never obeyed.
	Instance string `json:"instance,omitempty"`
	// Failed is the phase whose failure sent the journal to Recovery required.
	Failed string `json:"failed,omitempty"`
	// SetRestorePending carries a failed rollback_data across a retry that
	// can itself fail at rollback_stop or rollback_link, replacing Failed.
	SetRestorePending bool `json:"setRestorePending,omitempty"`
	// Choice is the recovery choice an operator journalled ("forward" or
	// "rollback"); it stays as the record of how the recovery ended.
	Choice string `json:"recoveryChoice,omitempty"`
	// Opened says that the journal reached the start of the new release (phase
	// start_pending) in this update. Until then the new release has never opened
	// the database, and `recover abort` is possible; from then on it is not.
	Opened bool `json:"opened,omitempty"`
	// Attempts counts consecutive failures of the current forward phase.
	Attempts int `json:"attempts,omitempty"`
	// Archives and FailedArchives are the transaction directories (named by
	// request id, below the data directory) of the most recent committed and of
	// the most recent unsuccessful updates. The offline helper keeps exactly
	// those and the current one.
	Archives       []string `json:"archives,omitempty"`
	FailedArchives []string `json:"failedArchives,omitempty"`
}

// Retention: how many previous releases and pre-update archives stay on disk
// after a committed update (RELEASE.md), and how many failed transactions are
// kept for diagnosis: the last one.
const keepReleases = 2
const keepFailed = 1

// Host handles the fixed files and services of one installation. Step must be
// idempotent or stop with a known failure, and never run an unverified release.
// In particular Commit is an idempotent installer inventory update, and Rollback
// restores only the archive named by this transaction's Backup result.
type Host interface {
	Save(State) error
	Prepare(context.Context, updates.Request) (updates.Candidate, string, error)
	Step(context.Context, State) (string, error)
}

type Machine struct {
	Host  Host
	Clock clock.Clock
	// Backoff is the wait before retrying a failed forward phase. Nil means
	// ForwardBackoff. EscalateAfter is the number of consecutive failures after
	// which the status says so (zero means DefaultEscalateAfter).
	Backoff       func(attempt int) time.Duration
	EscalateAfter int
}

// DefaultEscalateAfter failures of one forward phase turn the status cause into
// update_forward_retrying, which the daemon raises as an alert.
const DefaultEscalateAfter = 3

// ForwardBackoff is 30 s, growing by 30 s each failure, capped at 5 minutes.
func ForwardBackoff(attempt int) time.Duration {
	return min(time.Duration(attempt)*30*time.Second, 5*time.Minute)
}

func (m Machine) save(state *State, next string) error {
	state.Phase = next
	state.ChangedAt = m.Clock.Now().UTC()
	return m.Host.Save(*state)
}

// Apply accepts at most one request. Crash recovery always takes precedence.
// Preparing is the sole phase that needs the (consumed) request credential.
func (m Machine) Apply(ctx context.Context, s State, r *updates.Request) error {
	if s.Phase == PhaseRecovery {
		return errors.New("manual update recovery is required; run `vernimp-updater recover` as root")
	}
	if s.Phase == PhasePrepare {
		s.State, s.Cause = updates.Failed, updates.PrepareInterrupted
		return m.save(&s, "")
	}
	if s.Phase != "" {
		return m.resume(ctx, &s)
	}
	if r == nil {
		return nil
	}
	defer r.Token.Zero()
	if r.ID == s.RequestID {
		return nil
	}
	if !updates.Newer(r.Version, s.Installed) {
		return errors.New("release is not newer than the root journal version")
	}
	switch r.Action {
	case "prepare":
		if s.State == updates.Prepared {
			return errors.New("cancel the prepared release first")
		}
		s.RequestID, s.State, s.Cause = r.ID, updates.Preparing, ""
		s.Candidate, s.Manifest, s.PublisherProof = nil, "", nil
		if err := m.save(&s, PhasePrepare); err != nil {
			return err
		}
		candidate, manifest, err := m.Host.Prepare(ctx, *r)
		if err != nil {
			s.State, s.Cause = updates.Failed, updates.PrepareCause(err)
			return m.save(&s, "")
		}
		s.Candidate, s.Manifest, s.State = &candidate, manifest, updates.Prepared
		s.PublisherProof = candidate.Proof
		return m.save(&s, "")
	case "install", "cancel":
		if s.State != updates.Prepared || s.Candidate == nil || s.Candidate.Version != r.Version || s.Candidate.ReleaseID != r.ReleaseID {
			return errors.New("request does not match a prepared release")
		}
		s.RequestID = r.ID
		if r.Action == "cancel" {
			s.State, s.Cause, s.Candidate, s.Manifest = updates.Available, "", nil, ""
			s.PublisherProof = nil
			return m.save(&s, "")
		}
		s.State, s.Cause, s.Previous, s.Archive, s.Opened = updates.Installing, "", s.Installed, "", false
		s.PreviousManifest = s.InstalledManifest
		if err := m.save(&s, PhaseHold); err != nil {
			return err
		}
		return m.resume(ctx, &s)
	default:
		return errors.New("invalid update action")
	}
}

var phases = map[string]string{
	PhaseHold: PhaseDrain, PhaseDrain: PhaseStop, PhaseStop: PhaseBackup, PhaseBackup: PhaseSwitch,
	PhaseSwitch: PhaseStart, PhaseStart: PhaseReady, PhaseReady: PhaseCommit, PhaseCommit: PhaseRelease, PhaseRelease: PhasePrune,
	PhasePrune: "", PhaseUndoStop: PhaseUndoLink, PhaseUndoLink: PhaseUndoData, PhaseUndoData: PhaseUndoStart,
	PhaseUndoStart: PhaseUndoReady, PhaseUndoReady: PhaseUndoRelease, PhaseUndoRelease: "",
	PhaseAbortStart: PhaseAbortReady, PhaseAbortReady: PhaseAbortRelease, PhaseAbortRelease: "",
}

func (m Machine) resume(ctx context.Context, s *State) error {
	for s.Phase != "" {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, known := phases[s.Phase]
		if !known {
			return errors.New("invalid root updater journal phase")
		}
		result, err := m.Host.Step(ctx, *s)
		if ctx.Err() != nil {
			return ctx.Err()
		} // unknown: reconcile this step on the next start
		if err != nil {
			switch s.Phase {
			case PhaseHold, PhaseDrain:
				s.Cause = "update_drain_failed"
				if cause := updates.SignatureCause(err); cause != "" {
					s.Cause = cause
				}
				next = PhaseAbortRelease
			case PhaseStop, PhaseBackup:
				s.Cause = "update_backup_failed"
				next = PhaseAbortStart
			case PhaseSwitch:
				// The candidate has never started, so the database is untouched: start
				// the previous release again. Restoring it would only add a path into
				// Recovery required. A switch that fails during `recover forward` is not
				// such a run (Opened is true): the rule after this switch sends it to
				// Recovery required instead.
				s.Cause = updates.SwitchFailed
				if cause := updates.SignatureCause(err); cause != "" {
					s.Cause = cause
				}
				next = PhaseAbortStart
			case PhaseStart, PhaseReady:
				s.Cause = "update_readiness_failed"
				next = PhaseUndoStop
			case PhaseCommit, PhaseRelease, PhasePrune:
				// The new version may already have committed. Resume forward; never
				// restore after it might have observed external effects. The step is
				// retried in this process, so an unattended host does not depend on the
				// service manager's start limit to try again.
				if err := m.retryForward(ctx, s, err); err != nil {
					return err
				}
				continue
			default:
				s.State, s.Cause, s.Failed = updates.Recovery, "update_recovery_required", s.Phase
				return m.save(s, PhaseRecovery)
			}
			// The one rule for the automatic abort path (start the previous release on
			// the database as it is, without a restore): it is taken only when the
			// journal proves that the new release never opened the database, that is,
			// Opened is false. Otherwise the failure is Recovery required with the failed
			// step, and the database and the hold stay as they are for the operator.
			if abortPhase(next) && s.Opened {
				s.State, s.Cause, s.Failed = updates.Recovery, "update_recovery_required", s.Phase
				return m.save(s, PhaseRecovery)
			}
		} else {
			if s.Attempts != 0 {
				s.Attempts = 0
				if s.Cause == updates.ForwardRetrying {
					s.Cause = ""
				}
			}
			switch s.Phase {
			case PhaseUndoData:
				// The helper has proved every restored member.
				s.SetRestorePending = false
			case PhaseBackup:
				s.Archive = result
			case PhaseCommit:
				s.Installed = s.Candidate.Version
				s.InstalledManifest = s.Manifest
				s.History = append(s.History, s.Previous)
				s.Archives = append(s.Archives, s.RequestID)
			case PhasePrune:
				if len(s.History) > keepReleases {
					s.History = s.History[len(s.History)-keepReleases:]
				}
				if len(s.Archives) > keepReleases {
					s.Archives = s.Archives[len(s.Archives)-keepReleases:]
				}
				s.State = updates.Complete
			case PhaseUndoRelease, PhaseAbortRelease:
				s.State = updates.Failed
				// An update that failed before its backup left nothing to look at,
				// and must not displace the last one that did.
				if s.Archive != "" {
					s.FailedArchives = append(s.FailedArchives, s.RequestID)
				}
				if len(s.FailedArchives) > keepFailed {
					s.FailedArchives = s.FailedArchives[len(s.FailedArchives)-keepFailed:]
				}
			}
		}
		if next == PhaseStart {
			// Recorded before the start itself: from here the new release may open
			// the database, and the journal must never say otherwise.
			s.Opened = true
		}
		if err := m.save(s, next); err != nil {
			return err
		}
	}
	return nil
}

// retryForward records a failed forward phase and waits before the next try.
// It returns an error only when the wait was interrupted.
func (m Machine) retryForward(ctx context.Context, s *State, cause error) error {
	_ = cause // the cause is the operator's to read in the unit log; never in the journal
	s.Attempts++
	if s.Attempts >= cmp.Or(m.EscalateAfter, DefaultEscalateAfter) {
		s.Cause = updates.ForwardRetrying
	}
	if err := m.save(s, s.Phase); err != nil {
		return err
	}
	wait := ForwardBackoff
	if m.Backoff != nil {
		wait = m.Backoff
	}
	return m.Clock.Sleep(ctx, wait(s.Attempts))
}

// Recovery choices. Both are journalled as one ordinary phase transition, so a
// crash at any point afterwards resumes through the normal phase chain, and
// asking again after it has been journalled is refused (the phase is no longer
// recovery).
const (
	ChoiceForward  = "forward"
	ChoiceRollback = "rollback"
	// ChoiceAbort ends an update whose own abort failed, before the new release
	// ever ran: it starts the previous release again on the database as it is.
	ChoiceAbort = "abort"
)

func abortPhase(p string) bool {
	return p == PhaseAbortStart || p == PhaseAbortReady || p == PhaseAbortRelease
}

// A uniform audit class cannot prove that all members were published.
// Only a successful rollback_data step clears this journal restriction.
func (s State) unfinishedSetRestore() bool {
	return s.Archive == setReceiptFile && (s.Failed == PhaseUndoData || s.SetRestorePending)
}

const unfinishedSetReason = "the database set rollback is unfinished; complete rollback before starting a release"

// Recover moves a journal out of Recovery required, and runs the chosen chain.
// The caller has already observed the host (see Decide); this checks only what
// the journal itself must say.
func (m Machine) Recover(ctx context.Context, s State, choice string) error {
	if s.Phase != PhaseRecovery {
		return errors.New("the journal is not in recovery")
	}
	if s.Candidate == nil || s.Previous == "" || !jobID.MatchString(s.RequestID) {
		return errors.New("the journal does not name the release and the previous release")
	}
	var first string
	switch choice {
	case ChoiceForward, ChoiceRollback:
		if !recordedArchive(s.Archive) {
			return errors.New("the journal does not name the pre-update archive")
		}
		if choice == ChoiceForward {
			if s.unfinishedSetRestore() {
				return errors.New(unfinishedSetReason)
			}
			first, s.Cause = PhaseSwitch, ""
		} else {
			s.SetRestorePending = s.unfinishedSetRestore()
			first, s.Cause = PhaseUndoStop, updates.RecoveryResolved
		}
	case ChoiceAbort:
		// Only the journal can say that the new release never ran: the abort chain
		// is entered only from the phases before the start, and Opened is set when
		// the start is journalled.
		if !abortPhase(s.Failed) || s.Opened {
			return errors.New("the journal does not prove that the new release never ran")
		}
		first, s.Cause = PhaseAbortStart, updates.RecoveryAborted
	default:
		return errors.New("unknown recovery choice")
	}
	s.State, s.Failed, s.Choice, s.Attempts = updates.Installing, "", choice, 0
	if err := m.save(&s, first); err != nil {
		return err
	}
	return m.resume(ctx, &s)
}
