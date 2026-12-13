package approval

import (
	"context"
	"database/sql"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// StandingConfirmation binds a fresh sign-in to the exact approval, its scope
// and its current end date. Changes during confirmation require a fresh review.
type StandingConfirmation struct {
	ApprovalID    string
	RemoveEndDate bool
	EndMS         int64
	Approver      string
	Scope         string
}

func (s *Service) CheckStandingConfirmation(ctx context.Context, q store.Querier, id string, removeEndDate bool) (StandingConfirmation, error) {
	_, expected, err := s.standingConfirmation(ctx, q, id, removeEndDate)
	return expected, err
}

func (s *Service) standingConfirmation(ctx context.Context, q store.Querier, id string, removeEndDate bool) (Approval, StandingConfirmation, error) {
	var expected StandingConfirmation
	a, err := s.Get(ctx, q, id)
	if err != nil {
		return a, expected, err
	}
	if !a.renewalStanding() || a.Status(s.Clock.Now()) != StateActive {
		return a, expected, invalid("only an active standing certificate renewal approval can be re-confirmed")
	}
	if removeEndDate {
		if a.Expires.IsZero() {
			return a, expected, invalid("this approval already has no end date")
		}
	} else {
		giver, err := store.GetUser(ctx, q, a.approver())
		if err != nil {
			return a, expected, err
		}
		if !giver.Disabled {
			return a, expected, invalid("the administrator who confirmed this approval is still active")
		}
	}
	c, err := store.GetCertificate(ctx, q, a.CertificateID)
	if err != nil {
		return a, expected, err
	}
	digest, err := standingScope(ctx, q, c)
	if err != nil {
		return a, expected, err
	}
	if c.CAProfileID != a.CAProfileID || (!a.standing.legacy() && !a.standing.matches(digest)) {
		return a, expected, invalid("the scope has changed; review and give a new standing approval")
	}
	if a.standing.legacy() {
		if c.TemplateVersionID != a.templateVersion() {
			return a, expected, invalid("the template version changed; review and give a new standing approval")
		}
		// A legacy grant recorded the CA and allowed bindings. Check both
		// before taking the first scope snapshot from the current certificate.
		for _, binding := range a.BindingIDs {
			var present bool
			if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM bindings WHERE id=? AND certificate_id=?)`, binding, c.ID).Scan(&present); err != nil {
				return a, expected, err
			}
			if !present {
				return a, expected, invalid("a named binding is missing; review and give a new standing approval")
			}
		}
	}
	return a, StandingConfirmation{id, removeEndDate, a.expiryMS(), a.approver(), digest}, nil
}

// ConfirmStanding changes the confirmer and optionally removes the end date.
// The caller must have verified the administrator's interactive confirmation.
func (s *Service) ConfirmStanding(ctx context.Context, actor string, expected StandingConfirmation) (Approval, error) {
	var out Approval
	if IsMCP(ctx) {
		return out, authz.ErrRole
	}
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := CheckConfirmation(ctx, tx); err != nil {
			return err
		}
		user, err := store.GetUser(ctx, tx, actor)
		if err != nil {
			return err
		}
		if user.Disabled || !authz.Allow(authz.Role(user.Role), authz.Manage) {
			return authz.ErrRole
		}
		a, current, err := s.standingConfirmation(ctx, tx, expected.ApprovalID, expected.RemoveEndDate)
		if err != nil {
			return err
		}
		if current != expected {
			return invalid("the approval changed during confirmation; review it again")
		}
		oldEnd := a.auditExpiry()
		if expected.RemoveEndDate {
			a.Expires = time.Time{}
		}
		if a.standing.legacy() {
			a.standing.Scope = current.Scope
		}
		a.standing.ConfirmedBy = actor
		if _, err := tx.ExecContext(ctx, `UPDATE approvals SET expires_ms=?,objects=? WHERE id=?`, a.expiryMS(), a.encodedObjects(), a.ID); err != nil {
			return err
		}
		detail := map[string]any{"old_expires_ms": oldEnd, "new_expires_ms": a.auditExpiry(), "previous_approver": current.Approver, "certificate": a.CertificateID}
		ConfirmationDetail(ctx, detail)
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.reconfirmed", ObjectType: "approval", ObjectID: a.ID, Detail: detail}); err != nil {
			return err
		}
		out = a
		return s.checkApprovers(ctx, tx)
	})
	return out, err
}
