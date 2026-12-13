package updates

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RecordOutcome imports the terminal root observation once. It is safe after
// rollback: the restored DB still records the install request from before the
// stopped snapshot, and the root record is independent of the restored DB.
func (s *Service) RecordOutcome(ctx context.Context) error {
	_, observed, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	if !idRE.MatchString(observed.RequestID) {
		return nil
	}
	switch observed.State {
	case Prepared, Complete, Failed, Recovery, Available:
	default:
		return nil
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.outcomeAlert(ctx, tx, observed); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE platform_updates SET observed_request=? WHERE one=1 AND observed_request<>?`, observed.RequestID, observed.RequestID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		details := map[string]any{"request_id": observed.RequestID, "state": observed.State, "installed": observed.Installed, "cause": observed.Cause}
		if observed.Candidate != nil {
			details["version"] = observed.Candidate.Version
			details["commit"] = observed.Candidate.Commit
			details["digest"] = observed.Candidate.Digest
		}
		return s.audit(ctx, tx, "system:update", "root_result", details)
	})
}

// UpdateFailed is the alert of an installation that was tried and did not end
// on the new version. It closes at the next successful update.
const UpdateFailed = "update_failed"

// outcomeAlert follows the state of the root record, not the import of one
// request: a recovery changes the outcome of a request already imported. It is
// idempotent. Signature failures have their own per-release alerts.
func (s *Service) outcomeAlert(ctx context.Context, tx *sql.Tx, observed Status) error {
	switch {
	case observed.State == Failed && signatureCause(observed.Cause):
		if observed.Candidate == nil {
			release, err := requestedRelease(ctx, tx, observed.RequestID)
			if err != nil {
				return err
			}
			return s.signatureAlert(ctx, tx, release, observed.Cause)
		}
		// Prepare clears the candidate before verification. A failed
		// signature check with a candidate was an installation recheck.
		if err := s.signatureAlert(ctx, tx, *observed.Candidate, observed.Cause); err != nil {
			return err
		}
	case observed.State == Prepared && observed.Candidate != nil:
		release := *observed.Candidate
		if code := s.candidateTrustCause(&release); code != "" {
			if signatureCause(code) {
				return s.signatureAlert(ctx, tx, release, code)
			}
			return nil
		}
		if release.Proof != nil {
			return s.closeSignatureAlerts(ctx, tx, release)
		}
		return nil
	case observed.State == Complete:
		return s.Audit.CloseAlert(ctx, tx, "system", object, UpdateFailed)
	case observed.State == Failed && !prepareFailure(observed.Cause), observed.State == Recovery:
	default:
		return nil
	}
	what := "The platform update"
	if observed.Candidate != nil {
		what += " to " + observed.Candidate.Version
	}
	message := what + " did not complete. " + cause.Sentence(cause.Cause{Code: observed.Cause}, false)
	// Update the open alert in place when a later failure has a new cause.
	// Repeating the same message must not trigger another notification.
	var current string
	err := tx.QueryRowContext(ctx, `SELECT message FROM alerts WHERE object_type='system' AND object_id=? AND condition=? AND state='open'`, object, UpdateFailed).Scan(&current)
	switch {
	case err == nil && current == message:
		return nil
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return err
	}
	return s.Audit.RaiseAlert(ctx, tx, "system", object, UpdateFailed, message)
}

func requestedRelease(ctx context.Context, q store.Querier, request string) (Candidate, error) {
	var c Candidate
	err := q.QueryRowContext(ctx, `SELECT coalesce(json_extract(detail,'$.version'),''), coalesce(json_extract(detail,'$.release_id'),0)
		FROM audit_log WHERE object_type='system' AND object_id=?
		AND action IN ('update.prepare_requested','update.install_requested','update.cancel_requested')
		AND json_extract(detail,'$.request_id')=? ORDER BY seq DESC LIMIT 1`, object, request).Scan(&c.Version, &c.ReleaseID)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return c, err
}

func (s *Service) releaseAlertID(c Candidate) string {
	if !ValidRepository(s.Repository) || !ValidVersion(c.Version) || c.ReleaseID <= 0 {
		return ""
	}
	return s.Repository + ":" + strconv.FormatInt(c.ReleaseID, 10)
}

func (s *Service) signatureAlert(ctx context.Context, tx *sql.Tx, release Candidate, code string) error {
	id := s.releaseAlertID(release)
	if id == "" {
		return nil
	}
	condition := SignatureInvalid
	reason := "The publisher signature is invalid"
	switch code {
	case SignatureMissing:
		reason = "The publisher signature is missing"
	case SignatureTrustUnavailable:
		condition = SignatureTrustUnavailable
		reason = "The server could not load its release trust keys"
	}
	message := "Release " + release.Version + ". " + reason + ". Treat this as a possible compromise of the release source; do not install."
	var current string
	err := tx.QueryRowContext(ctx, `SELECT message FROM alerts WHERE object_type='release' AND object_id=? AND condition=? AND state='open'`, id, condition).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if current == message {
		return nil
	}
	return s.Audit.RaiseAlert(ctx, tx, "release", id, condition, message)
}

func (s *Service) closeSignatureAlerts(ctx context.Context, tx *sql.Tx, release Candidate) error {
	id := s.releaseAlertID(release)
	if id == "" {
		return nil
	}
	for _, condition := range []string{SignatureInvalid, SignatureTrustUnavailable} {
		if err := s.Audit.CloseAlert(ctx, tx, "release", id, condition); err != nil {
			return err
		}
	}
	return nil
}

// HoldStuck is the alert condition for a hold that has outlived any plausible
// update. ForwardRetrying (the status cause) is the alert condition for a step
// after the commit point that keeps failing.
const HoldStuck = "update_hold_stuck"

// HoldAlertAfter is how long the hold may last before the daemon raises
// HoldStuck by itself. A backup of a large database and a slow cold start fit
// well inside it; see docs/RUNBOOK.md for the timings it is sized against.
const HoldAlertAfter = time.Hour

// ObserveHold runs outside the update gate: the gate is exactly what the hold
// closes. It writes only the local alert rows (no outbound call). Root's status
// decides ForwardRetrying; the hold marker's age decides HoldStuck. Both close
// as soon as the cause is gone.
func (s *Service) ObserveHold(ctx context.Context) error {
	if s.Dir == "" || s.Audit == nil {
		return nil
	}
	forward := ForwardRetryingNow(s.Dir)
	view := s.holdView()
	stuck := view.Active && !view.Since.IsZero() && s.Clock.Now().Sub(view.Since) > HoldAlertAfter
	for _, c := range []struct {
		condition, message string
		on                 bool
	}{
		{ForwardRetrying, "The update already switched to the new version, but a later step keeps failing. The updater keeps retrying it, and renewals and deliveries stay stopped until it succeeds. Inspect the updater unit and follow the update runbook.", forward},
		{HoldStuck, "The update hold has lasted more than an hour, so renewals, deliveries and worker requests are stopped. Inspect the updater unit and follow the update runbook.", stuck},
	} {
		var err error
		if c.on {
			err = s.Audit.RaiseAlert(ctx, s.DB.SQL(), "system", object, c.condition, c.message)
		} else {
			err = s.Audit.CloseAlert(ctx, s.DB.SQL(), "system", object, c.condition)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
