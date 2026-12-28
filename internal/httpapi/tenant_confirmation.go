package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// console is the server that owns sessions and sign-in for this request: the
// edge when a tenant's server handles it, otherwise s itself.
func (s *Server) console(c *call) *Server {
	if c.edge != nil {
		return c.edge
	}
	return s
}

// startConfirmation sends a directory user to Microsoft to confirm request.
func (s *Server) startConfirmation(c *call, f *authn.Federation, purpose string, request any) (authn.Departure, error) {
	if s.CellID == "" {
		return f.StartConfirmation(c.r.Context(), purpose, c.user, c.token, request)
	}
	departure, err := f.StartTenantConfirmation(c.r.Context(), c.user, c.token, authn.TenantAction{TenantID: s.CellID, Purpose: purpose, Action: purpose, Request: request})
	return departure, sessionRefusal(err)
}

// standingConfirmation is the proof this session still holds. q reads the
// platform.
func (s *Server) standingConfirmation(ctx context.Context, q store.Querier, c *call) (authn.Confirmation, error) {
	again, err := s.tenantConfirmAgain(ctx)
	if err != nil {
		return authn.Confirmation{}, err
	}
	return s.Auth.StandingConfirmation(ctx, q, c.token, c.user, again)
}

// tenantConfirmAgain is the tenant's own setting, empty without tenants.
func (s *Server) tenantConfirmAgain(ctx context.Context) (string, error) {
	if s.CellID == "" {
		return "", nil
	}
	return store.ConfirmAgain(ctx, s.db())
}

// sameInDirectory asks an LDAP directory about the person before their proof
// counts again. The other sources answer only when the person signs in.
func (s *Server) sameInDirectory(c *call) bool {
	if authn.UserSource(c.user) != authn.SourceLDAP {
		return true
	}
	f, err := s.console(c).federation()
	return err == nil && f.LDAPUnchanged(c.r.Context(), c.user, s.CellID)
}

// spendConfirmation uses a proof of the person, once and on the platform, for
// exactly this request in this tenant: the password or Microsoft confirmation
// they gave for it, or the one that still stands. Nothing in the tenant has
// changed when it returns.
func (s *Server) spendConfirmation(c *call, password secretField, reauthID, purpose, action string, request any) (*authn.TenantProof, error) {
	defer password.value.Zero()
	ctx := c.r.Context()
	if c.edge == nil || c.token == "" || c.tenant.ActiveTenantID != s.CellID || approval.IsMCP(ctx) {
		return nil, errForbidden
	}
	a := authn.TenantAction{TenantID: s.CellID, Purpose: purpose, Action: action, Request: request, Personal: action == mcpTokenCreate}
	if reauthID == "" && password.value.IsZero() && !approval.RuleFor(action).Fresh {
		again, err := s.tenantConfirmAgain(ctx)
		if err != nil {
			return nil, err
		}
		// Ask the directory only when there is a proof that could count.
		if have, err := s.Auth.StandingConfirmation(ctx, s.platformDB(), c.token, c.user, again); err != nil {
			return nil, err
		} else if !have.At.IsZero() && s.sameInDirectory(c) {
			p, err := s.Auth.SpendStanding(ctx, c.token, c.user, a, source(c.r), again)
			if p != nil || err != nil {
				return p, sessionRefusal(err)
			}
		}
	}
	if !c.user.External() {
		if reauthID != "" {
			return nil, fmt.Errorf("%w: a local user confirms with the password, not with reauthId", errBadRequest)
		}
		if err := s.reauthenticate(c, password); err != nil {
			return nil, err
		}
		p, err := s.Auth.SpendPassword(ctx, c.token, c.user, a, source(c.r))
		return p, sessionRefusal(err)
	}
	if authn.UserSource(c.user) == authn.SourceLDAP {
		return s.spendLDAPPassword(c, a, password, reauthID)
	}
	if !password.value.IsZero() {
		return nil, fmt.Errorf("%w: you sign in with Microsoft: confirm with Microsoft, not with a password", errBadRequest)
	}
	if reauthID == "" {
		return nil, confirmationNeeded{"reauthId is required: confirm with Microsoft first"}
	}
	f, err := c.edge.federation()
	if err != nil {
		return nil, errForbidden
	}
	p, err := f.SpendTenantConfirmation(ctx, reauthID, c.token, c.user, a, source(c.r))
	return p, sessionRefusal(err)
}

// spendLDAPPassword asks the person's own directory for the password again.
func (s *Server) spendLDAPPassword(c *call, a authn.TenantAction, password secretField, reauthID string) (*authn.TenantProof, error) {
	if reauthID != "" || password.value.IsZero() {
		return nil, directoryPasswordMissing()
	}
	f, err := c.edge.federation()
	if err != nil {
		return nil, errForbidden
	}
	refund, err := c.edge.admitConfirmation(c)
	if err != nil {
		return nil, err
	}
	p, err := f.SpendLDAP(c.r.Context(), c.token, c.user, a, source(c.r), password.value)
	if errors.Is(err, authn.ErrCredentials) {
		return nil, errReauth
	}
	if err != nil {
		return nil, sessionRefusal(err)
	}
	refund()
	return p, nil
}

// tenantConfirmation is actionConfirmation in a tenant.
func (s *Server) tenantConfirmation(c *call, password secretField, reauthID, purpose, action string, request any) (context.Context, error) {
	ctx := c.r.Context()
	p, err := s.spendConfirmation(c, password, reauthID, purpose, action, request)
	if err != nil {
		return ctx, err
	}
	return approval.WithConfirmation(ctx, p.Confirmation, func(ctx context.Context, q store.Querier) error {
		return sessionRefusal(p.Check(ctx, q))
	}), nil
}

// sessionRefusal answers a session, role or tenant that changed since the
// request was admitted as a refusal, not as a failure of the server.
func sessionRefusal(err error) error {
	if errors.Is(err, authn.ErrSession) {
		return errForbidden
	}
	return err
}

// projectUser keeps the tenant's copy of the signed-in account current. Team
// grants, approver rules and names are read from it.
func (s *Server) projectUser(c *call) error {
	ctx := c.r.Context()
	state, err := store.CheckTenantUser(ctx, s.db(), c.user, c.user.Role)
	if err != nil || state == store.TenantUserCurrent {
		return err
	}
	return sessionRefusal(s.Auth.ProjectTenantUser(ctx, c.token, s.CellID, s.Service.DB, s.Audit, s.as(c).OwnAccessChanged))
}

// projectMembers makes the local accounts a team names known in the tenant.
func (s *Server) projectMembers(c *call, tx *sql.Tx, sources []store.TeamMemberSource) error {
	if s.CellID == "" {
		return nil
	}
	ctx := c.r.Context()
	for _, source := range sources {
		if source.Source != authn.SourceLocal {
			continue
		}
		id := strings.TrimSpace(source.Principal)
		if _, err := store.GetUser(ctx, tx, id); !errors.Is(err, store.ErrNotFound) {
			if err != nil {
				return err
			}
			continue
		}
		if err := s.Auth.ProjectTenantMemberTx(ctx, c.token, s.CellID, id, s.Service.DB, s.Audit, tx); err != nil {
			return sessionRefusal(err)
		}
	}
	return nil
}

// reauthTenantAdministration is reauthAdministration on the edge: it confirms
// an action on an object of the session's tenant.
func (s *Server) reauthTenantAdministration(c *call) (int, any, error) {
	var in administration
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	request, known := in.canonical()
	if !known || !tenantAdministration(request.Action) {
		return failed(fmt.Errorf("%w: unknown action", errBadRequest))
	}
	cell := s.boundCell(c)
	if cell == nil {
		return failed(errForbidden)
	}
	c.edge = s
	if err := cell.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	if err := cell.refused(c, request); err != nil {
		return failed(err)
	}
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	departure, err := cell.startConfirmation(c, f, authn.PurposeAdministration, request)
	return s.leaveToConfirm(c, departure, err)
}

// tenantAdministration says whether an action of POST /api/v1/auth/reauth acts
// on an object of the tenant, on an account with a role in it, on the LDAP
// sign-in or on the settings of the server.
func tenantAdministration(action string) bool {
	_, account := tenantAccountChange(administration{Action: action})
	switch action {
	case deleteTenantAction, approveCertificateRequest, changeAccess, configureLDAP, activateLDAP, deactivateLDAP, removeLDAP, changeServerSettings, approval.ConfirmAgainChange:
		return true
	}
	return account
}

// boundCell is the server of the session's own tenant, or nil.
func (s *Server) boundCell(c *call) *Server {
	if s.SessionCell == nil || c.token == "" || c.tenant.ActiveTenantID == "" {
		return nil
	}
	cell := s.SessionCell(c.r.Context(), c.tenant.ActiveTenantID)
	if cell == nil || cell.CellID == "" || cell.CellID != c.tenant.ActiveTenantID || cell.Auth != s.Auth {
		return nil
	}
	return cell
}
