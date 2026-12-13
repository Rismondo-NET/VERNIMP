package acmeserver

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type GrantView struct {
	GrantID        string     `json:"grantId,omitempty"`
	GrantState     string     `json:"grantState,omitempty"`
	GrantExpiresAt *time.Time `json:"grantExpiresAt,omitempty"`
}

const grantColumns = "COALESCE(g.id,''),COALESCE(g.state,''),COALESCE(g.expires_ms,0),COALESCE(g.superseded_by,'')"
const grantExpiryCondition = "acme_grant_expiring"

func grantView(a approval.Approval, now time.Time) GrantView {
	if a.ID == "" {
		return GrantView{}
	}
	return GrantView{GrantID: a.ID, GrantState: a.Status(now), GrantExpiresAt: &a.Expires}
}

func (s *Server) currentEnrollmentGrant(ctx context.Context, q store.Querier, eab string) (approval.Approval, error) {
	var id string
	if err := q.QueryRowContext(ctx, "SELECT COALESCE(enrollment_approval_id,'') FROM acmes_eab WHERE id=?", eab).Scan(&id); err != nil {
		return approval.Approval{}, notFound(err)
	}
	if id == "" {
		return approval.Approval{}, nil
	}
	return s.ca.Approvals.Get(ctx, q, id)
}

func saveEnrollmentGrant(ctx context.Context, tx *sql.Tx, eab, grant string) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO acmes_enrollment_grants(approval_id,eab_id) VALUES(?,?)", grant, eab)
	return err
}

func (s *Server) GrantRenewalScope(ctx context.Context, profile, account string) (approval.Scope, error) {
	p, err := s.getProfile(ctx, s.db(), profile)
	if err != nil {
		return approval.Scope{}, err
	}
	if _, err := getAccount(ctx, s.db(), profile, account); err != nil {
		return approval.Scope{}, err
	}
	return approval.Scope{Action: approval.ActionACMERenewGrant, ACMEProfile: profile, ACMEAccount: account, CAProfile: p.CAID}, nil
}

// RenewEnrollmentGrant replaces the grant under the existing EAB and account
// key. The transaction spends exactly one approval and records both grants.
func (s *Server) RenewEnrollmentGrant(ctx context.Context, actor, profile, account string, days int) (Account, error) {
	var out Account
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		p, err := s.getProfile(ctx, tx, profile)
		if err != nil {
			return err
		}
		if p.Environment != store.EnvProduction || p.ActivationPending {
			return input("only active production profiles use standing enrollment grants")
		}
		if err := s.checkEnvironment(ctx, tx, p); err != nil {
			return err
		}
		a, err := getAccount(ctx, tx, profile, account)
		if err != nil {
			return err
		}
		var revoked bool
		if err := tx.QueryRowContext(ctx, "SELECT revoked_ms IS NOT NULL FROM acmes_eab WHERE id=?", a.EABID).Scan(&revoked); err != nil {
			return err
		}
		if a.Status != "valid" || revoked {
			return input("the enrollment account or its EAB credential was deactivated")
		}
		previous, err := s.currentEnrollmentGrant(ctx, tx, a.EABID)
		if err != nil {
			return err
		}
		grant, err := s.ca.Approvals.RenewACMEEnrollment(ctx, tx, actor, p.ID, p.CAID, account, days)
		if err != nil {
			return err
		}
		if previous.Status(s.now()) == approval.StateActive {
			if err := s.ca.Approvals.RevokeACMEEnrollment(ctx, tx, actor, previous.ID); err != nil {
				return err
			}
		}
		if err := saveEnrollmentGrant(ctx, tx, a.EABID, grant); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE acmes_eab SET enrollment_approval_id=? WHERE id=?", grant, a.EABID); err != nil {
			return err
		}
		if err := s.ca.Audit.CloseAlert(ctx, tx, validationAlertObject, validationAlertID(p.ID, a.ID), grantExpiryCondition); err != nil {
			return err
		}
		current, err := s.ca.Approvals.Get(ctx, tx, grant)
		if err != nil {
			return err
		}
		a.GrantView = grantView(current, s.now())
		out = a
		return s.event(ctx, tx, actor, "acme.grant_renewed", "acme_account", a.ID, map[string]any{
			"profile": p.ID, "eab": a.EABID, "previous_approval": previous.ID, "approval": grant})
	})
	return out, err
}

func (s *Server) enrollmentGrant(ctx context.Context, q store.Querier, p Profile, eab string) (string, error) {
	if p.Environment != store.EnvProduction {
		return "", nil
	}
	denied := problem(403, "unauthorized", "the production enrollment grant is missing, expired or revoked")
	var id string
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(enrollment_approval_id,'') FROM acmes_eab
		WHERE id=? AND profile_id=? AND revoked_ms IS NULL`, eab, p.ID).Scan(&id); err != nil {
		if errors.Is(notFound(err), store.ErrNotFound) {
			return "", denied
		}
		return "", err
	}
	if err := s.ca.Approvals.CheckACMEEnrollment(ctx, q, id, p.ID, p.CAID); err != nil {
		if errors.Is(err, approval.ErrUnavailable) || errors.Is(err, store.ErrNotFound) {
			return "", denied
		}
		return "", err
	}
	return id, nil
}
