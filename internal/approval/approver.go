package approval

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ConditionApproverDisabled keeps the original alert code when a responsible
// account loses global administrator access. The standing grant stays in force.
const ConditionApproverDisabled = "approver_disabled"

const responsibleApprover = `COALESCE(NULLIF(json_extract(objects,'$.confirmedBy'),''),created_by)`

// Team-only and request-only roles override the stored role. Retirement
// always disables the account. Use the same rule for alerts and takeovers.
const activeGlobalAdmin = `disabled=0 AND role='admin' AND team_only=0 AND request_only=0`

func isActiveGlobalAdmin(ctx context.Context, q store.Querier, id string) (bool, error) {
	var active bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND `+activeGlobalAdmin+`)`, id).Scan(&active)
	return active, err
}

// Given is what one user gave that is still in force.
type Given struct {
	// SingleUse are the unspent single-use approvals.
	SingleUse []Approval
	// Standing are the standing approvals that were not replaced.
	Standing []Approval
}

// GivenBy lists what is still in force of what one user gave: what disabling the
// user would revoke, and what would stay.
func (s *Service) GivenBy(ctx context.Context, q store.Querier, userID string) (Given, error) {
	var out Given
	rows, err := q.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE `+responsibleApprover+`=? AND state='active' AND superseded_by='' AND `+liveExpiry+` ORDER BY created_ms, id`,
		userID, store.Ms(s.Clock.Now()))
	if err != nil {
		return out, err
	}
	list, err := collect(rows)
	if err != nil {
		return out, err
	}
	for _, a := range list {
		if a.Kind == SingleUse {
			out.SingleUse = append(out.SingleUse, a)
		} else {
			matches, err := a.scopeMatches(ctx, q)
			if err != nil {
				return out, err
			}
			if matches {
				out.Standing = append(out.Standing, a)
			}
		}
	}
	return out, nil
}

// ApproverChanged is called in the transaction that changes account access.
// Disabling revokes the unspent single-use approvals the user gave: nothing new
// starts on the word of somebody who may no longer act. It returns what it
// revoked and what stays in force.
func (s *Service) ApproverChanged(ctx context.Context, tx *sql.Tx, actor, userID string, disabled bool) (Given, error) {
	var out Given
	if disabled {
		var err error
		if out, err = s.GivenBy(ctx, tx, userID); err != nil {
			return out, err
		}
		now := s.Clock.Now()
		for i := range out.SingleUse {
			a := &out.SingleUse[i]
			if _, err := tx.ExecContext(ctx, `UPDATE approvals SET state='revoked',revoked_ms=?,revoked_by=? WHERE id=? AND state='active'`, store.Ms(now), actor, a.ID); err != nil {
				return out, err
			}
			a.State, a.Revoked, a.RevokedBy = StateRevoked, store.T(store.Ms(now)), actor
			if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.revoked", ObjectType: "approval", ObjectID: a.ID,
				Detail: map[string]any{"kind": a.Kind, "action": a.Action, "why": ConditionApproverDisabled, "given_by": userID}}); err != nil {
				return out, err
			}
		}
	}
	return out, s.checkApprovers(ctx, tx)
}

// checkApprovers brings the approver_disabled alerts in line with what is
// stored: one is open for each standing approval in force whose giver is
// disabled or no longer a global administrator, and for no other.
func (s *Service) checkApprovers(ctx context.Context, tx *sql.Tx) error {
	missing, over, err := s.approverAlerts(ctx, tx)
	if err != nil {
		return err
	}
	for _, m := range missing {
		if err := s.Audit.RaiseAlertEpisode(ctx, tx, "approval", m.approval, ConditionApproverDisabled, m.message, map[string]any{"certificate": m.certificate}); err != nil {
			return err
		}
	}
	for id := range over {
		if err := s.Audit.CloseAlert(ctx, tx, "approval", id, ConditionApproverDisabled); err != nil {
			return err
		}
	}
	return nil
}

type approverAlert struct{ approval, certificate, message string }

// approverAlerts returns the alerts that are missing or say something else by
// now, and the open ones, by approval, that are over.
func (s *Service) approverAlerts(ctx context.Context, tx *sql.Tx) (missing []approverAlert, open map[string]string, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+cols+` FROM approvals WHERE kind='standing' AND state='active' AND superseded_by='' AND `+liveExpiry+`
		AND NOT EXISTS (SELECT 1 FROM users WHERE users.id=`+responsibleApprover+` AND `+activeGlobalAdmin+`)
		ORDER BY created_ms, id`, store.Ms(s.Clock.Now()))
	if err != nil {
		return nil, nil, err
	}
	due, err := collect(rows)
	if err != nil {
		return nil, nil, err
	}
	open = map[string]string{}
	ids, err := tx.QueryContext(ctx, `SELECT object_id,message FROM alerts WHERE object_type='approval' AND condition=? AND state='open'`, ConditionApproverDisabled)
	if err != nil {
		return nil, nil, err
	}
	for ids.Next() {
		var id, message string
		if err := ids.Scan(&id, &message); err != nil {
			ids.Close()
			return nil, nil, err
		}
		open[id] = message
	}
	if err := errors.Join(ids.Err(), ids.Close()); err != nil {
		return nil, nil, err
	}
	for _, a := range due {
		matches, err := a.scopeMatches(ctx, tx)
		if err != nil {
			return nil, nil, err
		}
		if !matches {
			continue
		}
		lifetime := "It stays in force and has no end date."
		if !a.hasNoEnd() {
			lifetime = "It stays in force until " + a.Expires.UTC().Format("2006-01-02") + "."
		}
		action := " A global administrator can replace or revoke the grant."
		if a.renewalStanding() {
			action = " Re-confirm the approval as a global administrator or revoke it."
		}
		message := "The person responsible for this standing approval no longer has global administrator access. " + lifetime + action
		previous, exists := open[a.ID]
		delete(open, a.ID)
		if exists && previous == message {
			continue
		}
		missing = append(missing, approverAlert{a.ID, a.CertificateID, message})
	}
	return missing, open, nil
}

// collect reads and closes a result of approval rows.
func collect(rows *sql.Rows) ([]Approval, error) {
	var out []Approval
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, a)
	}
	return out, errors.Join(rows.Err(), rows.Close())
}
