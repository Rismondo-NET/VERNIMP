package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func (s *Service) UpdateView(ctx context.Context) (updates.View, error) {
	v, err := s.Updates.View(ctx)
	if err == nil && v.Hold.Active && authz.VisibleOwner(ctx, "") {
		v.Hold.LocalWarnings = s.localWarningCounts(ctx)
	}
	if err != nil || !slices.Contains(v.Actions, "install") {
		return v, err
	}
	s.reviewInstallAction(ctx, &v)
	return v, nil
}

// Keep update status available if this separate read fails. Only return zero
// counts after a successful read. GLOB matches underscores literally and ?*
// requires a nonempty binding ID after the prefix. Only an invalid window can be
// of a whole system or, with a certificate ID, of one certificate there.
func (s *Service) localWarningCounts(ctx context.Context) *updates.LocalWarnings {
	var counts updates.LocalWarnings
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT
		count(*) FILTER (WHERE object_type='certificate' AND condition=?),
		count(*) FILTER (WHERE object_type='consumer' AND condition GLOB ?),
		count(*) FILTER (WHERE object_type='consumer' AND condition GLOB ?),
		count(*) FILTER (WHERE object_type='consumer' AND condition GLOB ?),
		count(*) FILTER (WHERE object_type='consumer' AND condition GLOB ?)
		FROM alerts WHERE state='open'`, localWarningConditions()...).
		Scan(&counts.Expiring, &counts.LiveExpiring, &counts.LiveStale, &counts.WindowExpiry, &counts.WindowInvalid)
	if err != nil {
		return nil
	}
	return &counts
}

// The five conditions the local expiry pass evaluates, in the order in which
// the counts and the list of HeldExpiryWarnings bind them.
func localWarningConditions() []any {
	return []any{ConditionExpiring, liveExpiring + "?*", liveStale + "?*", windowExpiry + "?*", windowInvalid + "*"}
}

func (s *Service) reviewInstallAction(ctx context.Context, v *updates.View) {
	block, err := s.installBlocker(ctx)
	if err != nil {
		// Keep status available, but never offer a restart on an incomplete check.
		block = &updates.InstallBlock{Reason: "Could not check for work in progress. Refresh status before installing."}
	}
	v.InstallBlocked = block
	if v.InstallBlocked != nil {
		v.Actions = slices.DeleteFunc(v.Actions, func(action string) bool { return action == "install" })
	}
}

func (a Acting) CheckUpdate(ctx context.Context) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return updateError(a.s.Updates.Check(ctx, a.who.ID, false))
}

func (a Acting) DismissUpdate(ctx context.Context, id string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return updateError(a.s.Updates.Dismiss(ctx, a.who.ID, id))
}

func (a Acting) UpdatePolicy(ctx context.Context, daily bool, token *vault.Secret, expected *string) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	return updateError(a.s.Updates.Policy(ctx, a.who.ID, daily, token, expected))
}

func (a Acting) RequestUpdate(ctx context.Context, action, version string, releaseID int64, confirm func() (context.Context, error)) error {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return err
	}
	if action == "install" {
		if confirm == nil {
			return authz.ErrRole
		}
		// A request that would be refused does not cost the confirmation.
		if err := a.s.CheckUpdateRequest(ctx, action, version, releaseID); err != nil {
			return err
		}
		var err error
		if ctx, err = confirm(); err != nil {
			return err
		}
	}
	return updateError(a.s.Updates.Request(ctx, a.who.ID, action, version, releaseID))
}

// CheckUpdateRequest says why RequestUpdate would refuse, so that it is said
// before anybody confirms an installation.
func (s *Service) CheckUpdateRequest(ctx context.Context, action, version string, releaseID int64) error {
	return updateError(s.Updates.CheckRequest(ctx, action, version, releaseID))
}

func updateError(err error) error {
	switch {
	case errors.Is(err, updates.ErrPublicToken):
		return invalid("the public release source does not accept a token")
	case errors.Is(err, updates.ErrUnavailable), errors.Is(err, updates.ErrBusy), errors.Is(err, updates.ErrStale),
		errors.Is(err, updates.ErrPolicyChanged), errors.Is(err, updates.ErrDelivery), errors.Is(err, updates.ErrWait):
		return fmt.Errorf("%w: %w", ErrConflict, err)
	default:
		return err
	}
}

func (s *Service) CheckUpdateAllowed(ctx context.Context) error { return s.checkRestore(ctx) }

func (s *Service) UpdatePending() (bool, error) {
	if s.UpdateHold == nil {
		return false, nil
	}
	return s.UpdateHold()
}

// UpdateDrained requires no in-process pass or outstanding lease. Lease state
// is durable; an unreported expiry is not treated as a safe step boundary.
func (s *Service) UpdateDrained(ctx context.Context) (bool, error) {
	pending, err := s.UpdatePending()
	if err != nil || !pending || s.Engine.Running() != 0 {
		return false, err
	}
	if quarantined, err := backup.Quarantined(ctx, s.DB.SQL()); err != nil || quarantined {
		return false, err
	}
	block, err := s.installBlocker(ctx)
	return block == nil && err == nil, err
}

// The channel ends each plan call key with a hex encoded SHA-256 digest.
var planReadDigest = regexp.MustCompile(`/[0-9a-f]{64}$`)

func invalidatedPlanRead(o store.RetireOperation, planJob string) bool {
	return deliveryReads.InvalidatedPlanRead(o, planJob) && planReadDigest.MatchString(o.CallKey)
}

// Take a fresh snapshot at preview, admission and drain, using the same rule.
// Older servers invalidated unclaimed plan reads as "unknown". They never
// left the server. Keep their history and never infer safety from age alone.
func (s *Service) installBlocker(ctx context.Context) (*updates.InstallBlock, error) {
	tx, err := s.DB.SQL().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT o.state,o.lease,o.expires_ms,o.job_id,o.call_key,
		COALESCE(CASE WHEN json_valid(o.operation) THEN json_extract(o.operation,'$.kind') END,''),
		o.artifact_digest IS NOT NULL,o.password_secret_id IS NOT NULL,COALESCE(j.id,'')
		FROM worker_operations o
		LEFT JOIN deployments d ON d.id=o.delivery_id AND d.job_id=o.job_id
		LEFT JOIN jobs j ON j.id=d.job_id AND j.kind=? AND j.subject_type='deployment'
			AND j.subject_id=d.id AND j.state IN ('failed','needs_attention','cancelled','succeeded')
			AND EXISTS (SELECT 1 FROM steps WHERE job_id=j.id AND seq=0 AND name=?)
		WHERE o.state IN ('leased','unknown')
		ORDER BY o.state DESC,o.offered_ms,o.id`, deploy.Kind, deliveryPlanStep)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var o store.RetireOperation
		var planJob string
		if err := rows.Scan(&o.State, &o.Lease, &o.Expires, &o.JobID, &o.CallKey, &o.Kind, &o.Artifact, &o.Password, &planJob); err != nil {
			return nil, err
		}
		if invalidatedPlanRead(o, planJob) {
			continue
		}
		reason := "A host operation is still in progress. Wait for the agent to report, then refresh status."
		if o.State == "unknown" {
			reason = "A host operation has an unknown outcome. Review the job and check the host before retrying any change."
		}
		return &updates.InstallBlock{Reason: reason, JobID: o.JobID}, nil
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var agent, sending bool
	if err := tx.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM worker_agent_updates WHERE state IN ('leased','downloaded')),
		EXISTS(SELECT 1 FROM notification_outbox WHERE state='sending')`).Scan(&agent, &sending); err != nil {
		return nil, err
	}
	if agent {
		return &updates.InstallBlock{Reason: "An agent update is in progress. Check Agents and refresh status when it finishes."}, nil
	}
	if sending {
		return &updates.InstallBlock{Reason: "A notification is being sent. Wait for it to finish, then refresh status."}, nil
	}
	return nil, nil
}

func (s *Service) CanInstallUpdate(ctx context.Context) error {
	paused, err := backup.Quarantined(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	if paused {
		return backup.QuarantineError()
	}
	block, err := s.installBlocker(ctx)
	if err != nil {
		return err
	}
	if block != nil {
		return block
	}
	return nil
}
