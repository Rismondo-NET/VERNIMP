package acmeserver

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (s *Server) Sweep(ctx context.Context) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.sweepValidationAlerts(ctx, tx); err != nil {
			return err
		}
		if err := s.sweepGrantAlerts(ctx, tx); err != nil {
			return err
		}
		if err := s.eraseSpentEAB(ctx, tx); err != nil {
			return err
		}
		return s.sweepCSRs(ctx, tx)
	})
}

// eraseSpentEAB clears registration credentials that no longer open. One that
// was revoked or has registered its account is never asked for again.
func (s *Server) eraseSpentEAB(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT id,secret_id FROM acmes_eab e
		WHERE revoked_ms IS NOT NULL OR EXISTS(SELECT 1 FROM acmes_accounts a WHERE a.eab_id=e.id)`)
	if err != nil {
		return err
	}
	var spent [][2]string
	for rows.Next() {
		var c [2]string
		if err := rows.Scan(&c[0], &c[1]); err != nil {
			rows.Close()
			return err
		}
		spent = append(spent, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, c := range spent {
		if err := s.ca.Keys.EraseUnreadable(ctx, tx, c[1], c[0], eabPurpose); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) sweepGrantAlerts(ctx context.Context, tx *sql.Tx) error {
	now := s.now()
	days := s.opts.GrantWarningDays
	if s.opts.CurrentGrantWarningDays != nil {
		days = s.opts.CurrentGrantWarningDays()
	}
	cutoff := now.Add(time.Duration(days) * 24 * time.Hour)
	rows, err := tx.QueryContext(ctx, `SELECT a.profile_id,a.id,`+grantColumns+`
		FROM acmes_accounts a JOIN acmes_eab e ON e.id=a.eab_id
		LEFT JOIN approvals g ON g.id=e.enrollment_approval_id
		WHERE a.status='valid' AND e.revoked_ms IS NULL AND (g.expires_ms<=? OR EXISTS(
			SELECT 1 FROM alerts WHERE object_type=? AND object_id=a.profile_id||'/'||a.id AND condition=? AND state='open'))`,
		store.Ms(cutoff), validationAlertObject, grantExpiryCondition)
	if err != nil {
		return err
	}
	type accountGrant struct {
		profile, account string
		grant            approval.Approval
	}
	var accounts []accountGrant
	for rows.Next() {
		var a accountGrant
		var expires int64
		if err := rows.Scan(&a.profile, &a.account, &a.grant.ID, &a.grant.State, &expires, &a.grant.SupersededBy); err != nil {
			rows.Close()
			return err
		}
		a.grant.Expires = store.T(expires)
		accounts = append(accounts, a)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, a := range accounts {
		id := validationAlertID(a.profile, a.account)
		state := a.grant.Status(now)
		if (state == approval.StateActive || state == approval.StateExpired) && !a.grant.Expires.After(cutoff) {
			message := "Enrollment grant expires " + a.grant.Expires.UTC().Format(time.RFC3339)
			if state == approval.StateExpired {
				message = "Enrollment grant expired " + a.grant.Expires.UTC().Format(time.RFC3339)
			}
			// A sweep is not a new occurrence unless the operator-visible
			// message changes, for example when the deadline passes.
			var unchanged bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts
				WHERE object_type=? AND object_id=? AND condition=? AND state='open' AND message=?)`,
				validationAlertObject, id, grantExpiryCondition, message).Scan(&unchanged); err != nil {
				return err
			}
			if !unchanged {
				if err := s.ca.Audit.RaiseAlert(ctx, tx, validationAlertObject, id, grantExpiryCondition, message); err != nil {
					return err
				}
			}
		} else if err := s.ca.Audit.CloseAlert(ctx, tx, validationAlertObject, id, grantExpiryCondition); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) sweepValidationAlerts(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT object_type,object_id FROM alerts
		WHERE state='open' AND condition=? AND object_type IN ('acme_profile_account','acme_order')`, validationCondition)
	if err != nil {
		return err
	}
	type alert struct{ kind, id string }
	var open []alert
	for rows.Next() {
		var a alert
		if err := rows.Scan(&a.kind, &a.id); err != nil {
			rows.Close()
			return err
		}
		open = append(open, a)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, a := range open {
		profile, account, _ := strings.Cut(a.id, "/")
		var live bool
		if a.kind == validationAlertObject {
			err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acmes_orders o
				JOIN acmes_authorizations az ON az.order_id=o.id JOIN acmes_challenges c ON c.authorization_id=az.id
				JOIN jobs j ON j.id=c.job_id
				WHERE o.profile_id=? AND o.account_id=? AND o.expires_ms>? AND o.version_id IS NULL
				AND j.state IN ('failed','needs_attention') AND NOT EXISTS(SELECT 1 FROM acmes_orders later
					WHERE later.account_id=o.account_id AND later.rowid>o.rowid AND later.version_id IS NOT NULL))`,
				profile, account, store.Ms(s.now())).Scan(&live)
		}
		if err != nil {
			return err
		}
		if !live {
			if err := s.ca.Audit.CloseAlert(ctx, tx, a.kind, a.id, validationCondition); err != nil {
				return err
			}
		}
	}
	return nil
}

func deleteCSRDraft(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM csr_enrollments WHERE certificate_id=? AND source='csr' AND version_id IS NULL", id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "DELETE FROM certificates WHERE id=?", id)
	return err
}

func (s *Server) sweepCSRs(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT c.id FROM csr_enrollments e JOIN certificates c ON c.id=e.certificate_id
		WHERE e.source='csr' AND e.version_id IS NULL AND c.created_ms<=?
		AND NOT EXISTS(SELECT 1 FROM bindings WHERE certificate_id=c.id)`, store.Ms(s.now().Add(-csrDraftLifetime)))
	if err != nil {
		return err
	}
	var drafts []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		drafts = append(drafts, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, id := range drafts {
		if err := deleteCSRDraft(ctx, tx, id); err != nil {
			return err
		}
		if err := s.event(ctx, tx, "system", "csr.expired", "certificate", id, nil); err != nil {
			return err
		}
	}
	return nil
}
