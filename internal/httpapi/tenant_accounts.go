package httpapi

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The account routes belong to the platform. In tenant mode the edge serves
// them for the tenant of the session, under the rule in
// authn/tenant_accounts.go.

// tenantAccountChange translates a confirmed request, or says that it does not
// concern an account.
func tenantAccountChange(change administration) (authn.TenantAccountChange, bool) {
	out := authn.TenantAccountChange{UserID: change.UserID, Username: change.Username, Role: change.Role}
	switch change.Action {
	case createAccount:
		out.Action = authn.CreateAccount
	case disableAccount:
		out.Action = authn.DisableAccount
	case enableAccount:
		out.Action = authn.EnableAccount
	case authn.ResetPassword, authn.ChangeRole, authn.RetireAccount, authn.DeleteAccount:
		out.Action = change.Action
	default:
		return authn.TenantAccountChange{}, false
	}
	return out, true
}

// accountHere says whether the caller may ask about an account at all. In a
// tenant that is only one with a role there.
func (s *Server) accountHere(ctx context.Context, id string) error {
	if s.CellID != "" {
		_, err := s.Auth.TenantRole(ctx, s.CellID, id)
		return err
	}
	_, err := store.GetUser(ctx, s.platformDB(), id)
	return err
}

// shownPlatformEntries is how many entries of platform administrators the
// people of a tenant see at once. The platform history has all of them.
const shownPlatformEntries = 10

type platformEntryView struct {
	Name string  `json:"name"`
	At   *string `json:"at"`
}

func (s *Server) listTenantUsers(c *call) (int, any, error) {
	cell := s.boundCell(c)
	if cell == nil {
		return failed(errForbidden)
	}
	accounts, err := s.Auth.TenantAccounts(c.r.Context(), c.user, cell.CellID, c.tenant.PlatformAdmin, cell.db())
	if err != nil {
		return failed(err)
	}
	out := []userView{}
	for _, a := range accounts {
		view := viewUser(a.User)
		view.Shared, view.EnableHeld = a.Shared, a.EnableHeld
		view.ReadOnly = !a.Managed && !a.Retired && a.ID != c.user.ID
		out = append(out, view)
	}
	entries, err := store.PlatformEntries(c.r.Context(), s.platformDB(), cell.CellID, shownPlatformEntries)
	if err != nil {
		return failed(err)
	}
	entered := make([]platformEntryView, 0, len(entries))
	for _, e := range entries {
		entered = append(entered, platformEntryView{Name: e.Name, At: stamp(e.At)})
	}
	return ok(map[string]any{"users": out, "platformEntries": entered})
}

// accountTenant opens the tenants of one account change. The tenant of the
// session is already admitted; every other one is held until release.
func (s *Server) accountTenant(c *call, own *Server, given *approval.Given) (open func(context.Context, string) (authn.TenantDatabase, bool, error), release func()) {
	var held []func()
	open = func(ctx context.Context, id string) (authn.TenantDatabase, bool, error) {
		cell := own
		if id != own.CellID {
			if s.PeerCell == nil {
				return authn.TenantDatabase{}, false, authn.ErrTenantBusy
			}
			peer, leave, err := s.PeerCell(ctx, id)
			if err != nil || peer == nil {
				return authn.TenantDatabase{}, false, err
			}
			held = append(held, leave)
			cell = peer
		}
		return authn.TenantDatabase{ID: id, DB: cell.Service.DB, Audit: cell.Audit,
			// The platform has admitted the actor for this account already.
			ApproverChanged: func(ctx context.Context, tx *sql.Tx, _, user string, lost bool) error {
				g, err := cell.as(c).ApproverChanged(ctx, tx, user, lost)
				if err == nil && lost && cell == own {
					*given = g
				}
				return err
			}}, true, nil
	}
	return open, func() {
		for _, leave := range held {
			leave()
		}
	}
}

func (s *Server) changeTenantUser(c *call, by confirmation, change administration, password vault.Secret) (int, any, error) {
	defer by.OwnPassword.value.Zero()
	account, known := tenantAccountChange(change)
	cell := s.boundCell(c)
	if cell == nil || !known {
		return failed(errForbidden)
	}
	c.edge = s
	if err := cell.projectUser(c); err != nil {
		return failed(err)
	}
	ctx, err := cell.changeConfirmation(c, by, change)
	if err != nil {
		return failed(err)
	}
	account.Password = password
	var given approval.Given
	open, release := s.accountTenant(c, cell, &given)
	defer release()
	u, unfinished, err := s.Auth.ChangeTenantAccount(ctx, c.token, cell.CellID, c.user, account, authn.TenantAccountWrite{Tenant: open,
		Confirmed: func(ctx context.Context, q store.Querier) error {
			return approval.RequireConfirmation(ctx, q, s.Clock.Now(), change.Action)
		},
		Detail: func(detail map[string]any) { approval.ConfirmationDetail(ctx, detail) }})
	if err != nil {
		return failed(sessionRefusal(err))
	}
	if unfinished != nil {
		s.logAuditFailure("a tenant did not record the end of an account change", unfinished)
	}
	switch change.Action {
	case createAccount:
		return made(viewUser(u))
	case authn.DeleteAccount:
		return nothing()
	case disableAccount:
		names, err := cell.approvalNames(c, append(given.SingleUse, given.Standing...)...)
		if err != nil {
			return failed(err)
		}
		return ok(cell.viewDisabled(u, given, names))
	}
	return ok(viewUser(u))
}

func (s *Server) changeTenantPassword(c *call, password vault.Secret) (int, any, error) {
	cell := s.boundCell(c)
	if cell == nil {
		return failed(errForbidden)
	}
	open, release := s.accountTenant(c, cell, new(approval.Given))
	defer release()
	u, unfinished, err := s.Auth.ChangeTenantPassword(c.r.Context(), c.token, cell.CellID, c.user, password, open)
	if err != nil {
		return failed(sessionRefusal(err))
	}
	if unfinished != nil {
		s.logAuditFailure("a tenant did not end the tokens of an account with a new password", unfinished)
	}
	dropSessionCookie(c)
	return ok(viewUser(u))
}
