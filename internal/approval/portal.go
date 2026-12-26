package approval

import (
	"context"
	"database/sql"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Only this package can add the request reference. It is intentionally absent
// from objectTables, so a generic approval cannot impersonate a portal grant.
const portalRequestType = "certificate_request"

type portalGrantKey struct{}
type portalGrant struct{ requestID, approvalID string }

// WithPortalGrant narrows admission to one grant. Its request reference also
// prevents console, MCP and scheduled actions from spending that grant.
func WithPortalGrant(ctx context.Context, requestID, approvalID string) context.Context {
	return context.WithValue(ctx, portalGrantKey{}, portalGrant{requestID, approvalID})
}

func (g portalGrant) validate(ctx context.Context, tx *sql.Tx, actor string) error {
	if g.requestID == "" || g.approvalID == "" || IsMCP(ctx) {
		return authz.ErrRole
	}
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificate_requests
		WHERE id=? AND approval_id=? AND reviewer_id=? AND state='running' AND production=1)`,
		g.requestID, g.approvalID, actor).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return authz.ErrRole
	}
	return nil
}

// CreateSingleUseIn binds a portal decision to a confirmed, single-use grant.
// The request state and grant must commit or roll back together.
func (s *Service) CreateSingleUseIn(ctx context.Context, tx *sql.Tx, actor, requestID string, in CreateInput) (Approval, error) {
	if _, ok := ctx.Value(confirmationKey{}).(confirmation); !ok || IsMCP(ctx) || in.Kind != SingleUse || requestID == "" {
		return Approval{}, authz.ErrRole
	}
	if err := CheckConfirmation(ctx, tx); err != nil {
		return Approval{}, err
	}
	a, err := s.draft(ctx, tx, actor, in)
	if err != nil {
		return Approval{}, err
	}
	a.Objects = append(a.Objects, Ref{Type: portalRequestType, ID: requestID})
	return a, s.insert(ctx, tx, a, asReviewed(in.PolicyVersion))
}

// ClosePortalGrant revokes an unspent grant in the same transaction that
// closes the request. A spent grant stays attached to its original job.
func (s *Service) ClosePortalGrant(ctx context.Context, tx *sql.Tx, req store.CertificateRequest) error {
	a, err := s.Get(ctx, tx, req.ApprovalID)
	if err != nil {
		return err
	}
	if a.State != StateActive || !slices.Contains(a.Objects, Ref{Type: portalRequestType, ID: req.ID}) {
		return nil
	}
	return s.revoke(ctx, tx, "system", a.ID, false)
}
