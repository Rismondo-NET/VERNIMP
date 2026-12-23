package authn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Who manages an account when one platform serves several customers:
//
//   - An account belongs to the installation, a role to one tenant.
//   - An administrator of a tenant sees every account with a role in that
//     tenant, and no other. An account of another tenant is not found.
//   - An account whose only roles are in this tenant is managed by the
//     administrators of this tenant: create, reset password, change role,
//     disable, enable, retire, delete.
//   - An account that also has a role in another tenant or on the platform is
//     managed by platform administrators only. Its password opens more than
//     this tenant, so a customer must not be able to replace it.
//   - A platform administrator acts in the tenant of the session like its
//     administrators do and needs the administrator role there.
//   - Nobody manages the own account here, so that every tenant keeps the
//     administrator who acts. The last platform administrator with a password
//     cannot be disabled, retired or reset.
//   - What a platform administrator disabled, only a platform administrator
//     enables again.
//   - A tenant administrator never grants a role on the platform or in another
//     tenant.
//   - Deletion takes an account that can no longer sign in. Its roles are gone
//     by then, so the copies in the tenants say who used it: if another tenant
//     has one, or cannot be asked, only a platform administrator deletes it.
//
// The change is made on the platform, which holds the write lock while every
// tenant the account can enter ends its tokens and approvals. A tenant that is
// not open catches up in ReconcileTenantUsers before it serves again.

const (
	CreateAccount  = "user.created"
	DisableAccount = "user.disabled"
	EnableAccount  = "user.enabled"
)

var errProviderAccount = fmt.Errorf("%w: this account also has a role outside this tenant. A platform administrator manages it", ErrSignInConflict)

// platformDisabledError is an ErrSignInConflict without the words about the
// sign-in configuration, which has nothing to do with it.
type platformDisabledError struct{}

func (platformDisabledError) Error() string {
	return "a platform administrator disabled this account. Only a platform administrator can enable it again"
}

func (platformDisabledError) Is(target error) bool { return target == ErrSignInConflict }

// ErrAccountPartly replaces the failure of an account change that was rolled
// back on the platform after a tenant had already ended the account's access.
// The failure itself is kept as text only, so that nothing answers with it.
var ErrAccountPartly = errors.New("the change was not completed, but access may already have ended in some tenants: MCP tokens and approvals of this account can be revoked there. Check the account, then make the change again")

var errAccountUsedElsewhere = fmt.Errorf("%w: this account may also have been used outside this tenant. A platform administrator deletes it", ErrSignInConflict)

// TenantAccount is an account as the administrators of one tenant see it.
type TenantAccount struct {
	store.User // Role is the role in this tenant
	// Shared accounts also have a role outside this tenant.
	Shared bool
	// Managed says whether the person who asks may change the account.
	Managed bool
	// EnableHeld: a platform administrator disabled the account, and the person
	// who asks is none.
	EnableHeld bool
}

// TenantAccountChange is one change. Password is only read for a new account
// and for a reset.
type TenantAccountChange struct {
	Action, UserID, Username, Role string
	Password                       vault.Secret
}

// TenantDatabase is one open tenant during an account change.
type TenantDatabase struct {
	ID    string
	DB    *store.DB
	Audit *audit.Writer
	// ApproverChanged runs the approval service of this tenant in its
	// transaction.
	ApproverChanged AccessChange
}

// TenantAccountWrite carries what the caller adds to a change.
type TenantAccountWrite struct {
	// Tenant returns an open tenant, or false for one that is not open and will
	// catch up at its start. An error stops the change.
	Tenant func(context.Context, string) (TenantDatabase, bool, error)
	// Confirmed checks the confirmation inside the transaction of the tenant in
	// which the person acts, and Detail names it in that tenant's event.
	Confirmed func(context.Context, store.Querier) error
	Detail    func(map[string]any)
}

func sharedAccess(access directory.Targets, tenant string) bool {
	for target, role := range access {
		if target != tenant && authz.ValidAccountRole(role) {
			return true
		}
	}
	return false
}

// TenantAccounts lists the accounts of one tenant for its administrator. cell
// adds the accounts that were retired there.
func (s *Service) TenantAccounts(ctx context.Context, actor store.User, tenant string, platformAdmin bool, cell store.Querier) ([]TenantAccount, error) {
	if !s.PlatformOnly() || tenant == "" || actor.Role != string(authz.Admin) {
		return nil, authz.ErrRole
	}
	users, err := store.ListUsers(ctx, s.DB.SQL())
	if err != nil {
		return nil, err
	}
	known, err := store.ListUsers(ctx, cell)
	if err != nil {
		return nil, err
	}
	var out []TenantAccount
	for _, u := range users {
		if u.Deleted() {
			continue
		}
		access, err := storedAccess(ctx, s.DB.SQL(), u)
		if err != nil {
			return nil, err
		}
		role := access.RoleFor(tenant)
		retired := u.Retired && slices.ContainsFunc(known, func(k store.User) bool { return k.ID == u.ID })
		if !authz.ValidAccountRole(role) && !retired {
			continue
		}
		a := TenantAccount{User: u, Shared: sharedAccess(access, tenant)}
		if !retired {
			a.Role = string(role)
		}
		a.Managed = !u.Retired && u.ID != actor.ID && !IsSplitSAMLUser(u) && (platformAdmin || !a.Shared)
		if a.Managed && u.Disabled && !platformAdmin {
			if a.EnableHeld, err = store.DisabledByPlatform(ctx, s.DB.SQL(), u.ID); err != nil {
				return nil, err
			}
		}
		out = append(out, a)
	}
	return out, nil
}

// CheckTenantAccount says why ChangeTenantAccount would refuse a change. An
// account without a role in the tenant is not found, whatever else it is. A
// retired one has no role left: for its deletion cell, the tenant's database,
// says whether it belongs here.
func (s *Service) CheckTenantAccount(ctx context.Context, q, cell store.Querier, actor store.User, tenant string, platformAdmin bool, change TenantAccountChange) (store.User, directory.Targets, error) {
	var none store.User
	if !s.PlatformOnly() || tenant == "" || actor.ID == "" || actor.Disabled || actor.Role != string(authz.Admin) {
		return none, nil, authz.ErrRole
	}
	if change.Action == CreateAccount {
		if err := validAccount(change.Username, authz.Role(change.Role)); err != nil {
			return none, nil, err
		}
		_, err := store.GetUserByName(ctx, q, change.Username)
		if err == nil {
			return none, nil, fmt.Errorf("%w: this user name is already in use in this installation. Choose another one", ErrSignInConflict)
		}
		if !errors.Is(err, store.ErrNotFound) {
			return none, nil, err
		}
		return none, nil, nil
	}
	u, err := store.GetUser(ctx, q, change.UserID)
	if err != nil {
		return none, nil, err
	}
	access, err := storedAccess(ctx, q, u)
	if err != nil {
		return none, nil, err
	}
	role := access.RoleFor(tenant)
	if !authz.ValidAccountRole(role) {
		if change.Action != DeleteAccount || !u.Retired {
			return none, nil, store.ErrNotFound
		}
		if _, err := store.GetUser(ctx, cell, u.ID); err != nil {
			return none, nil, err
		}
	}
	switch {
	case u.ID == actor.ID:
		return u, access, fmt.Errorf("%w: another administrator changes your account", ErrSignInConflict)
	case IsSplitSAMLUser(u):
		return u, access, fmt.Errorf("%w: manage this account through its directory", ErrSignInConflict)
	case sharedAccess(access, tenant) && !platformAdmin:
		return u, access, errProviderAccount
	}
	switch change.Action {
	case DisableAccount:
	case EnableAccount:
		if platformAdmin || !u.Disabled {
			return u, access, nil
		}
		held, err := store.DisabledByPlatform(ctx, q, u.ID)
		if err == nil && held {
			err = platformDisabledError{}
		}
		return u, access, err
	case DeleteAccount:
		return u, access, mayDelete(u)
	case ChangeRole, ResetPassword, RetireAccount:
		if u.External() {
			return u, access, fmt.Errorf("%w: manage this account's password and role through its directory", ErrSignInConflict)
		}
	default:
		return u, access, authz.ErrRole
	}
	if change.Action == ChangeRole {
		if !authz.ValidAccountRole(authz.Role(change.Role)) {
			return u, access, fmt.Errorf("%w: choose a valid account role", ErrSignInInvalid)
		}
		if change.Role == string(role) {
			return u, access, fmt.Errorf("%w: this account already has that role", ErrSignInConflict)
		}
		return u, access, nil // a role in one tenant never touches the platform's
	}
	last, err := store.LocalPlatformAdmin(ctx, q, u.ID)
	if err != nil || !last {
		return u, access, err
	}
	n, err := store.CountLocalPlatformAdmins(ctx, q)
	if err == nil && n <= 1 {
		err = ErrLastAdmin
	}
	return u, access, err
}

// ChangeTenantAccount makes one change to an account of the session's tenant.
// The second result is not nil when the change is made but a tenant has not
// recorded its end; the tenant catches up at its next start.
func (s *Service) ChangeTenantAccount(ctx context.Context, token, tenant string, actor store.User, change TenantAccountChange, w TenantAccountWrite) (out store.User, unfinished, err error) {
	hash, err := s.accountPassword(change)
	if err != nil {
		return out, nil, err
	}
	pair := store.NewID("pair")
	var open []TenantDatabase
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, _, err := s.tenantActor(ctx, tx, digest(token), actor.ID, tenant)
		if err != nil {
			return err
		}
		if id.user.Role != actor.Role || id.user.PasswordHash != actor.PasswordHash {
			return ErrSession
		}
		own, ok, err := w.Tenant(ctx, tenant)
		if err != nil {
			return err
		}
		if !ok || !s.Audit.MatchesTenant(ctx, tx, tenant, own.DB, own.Audit) {
			return store.ErrConflict
		}
		u, access, err := s.CheckTenantAccount(ctx, tx, own.DB.SQL(), id.user, tenant, id.PlatformAdmin, change)
		if err != nil {
			return err
		}
		before := access.RoleFor(tenant)
		if change.Action == CreateAccount {
			u = store.User{ID: store.NewID("usr"), Username: change.Username, PasswordHash: hash, Role: change.Role, Created: s.Clock.Now()}
			if err := store.CreateUser(ctx, tx, u); err != nil {
				return err
			}
			access = directory.Targets{tenant: authz.Role(change.Role)}
		}
		detail := map[string]any{"username": u.Username}
		targets := []string{tenant}
		switch change.Action {
		case ChangeRole:
			detail["previous_role"] = string(before)
		case DisableAccount:
			detail["platformAdmin"] = id.PlatformAdmin // see store.DisabledByPlatform
			if u.Disabled && !id.PlatformAdmin {
				// Disabling the account once more must not take the decision over,
				// least of all when this is its first event.
				held, err := store.DisabledByPlatform(ctx, tx, u.ID)
				if err != nil {
					return err
				}
				if held {
					detail["heldByPlatform"] = true
				}
			}
			targets = accountTenants(access)
		case DeleteAccount:
			detail["source"] = UserSource(u)
			if u.DisplayName != "" {
				detail["displayName"] = u.DisplayName
			}
			if targets, err = s.TenantsWithCopy(ctx, tx, u.ID, tenant, id.PlatformAdmin, w.Tenant); err != nil {
				return err
			}
		default:
			targets = accountTenants(access)
		}
		if err := s.applyAccountChange(ctx, tx, &u, access, tenant, hash, change); err != nil {
			return err
		}
		if change.Role != "" {
			detail["role"] = change.Role
		}
		if err := endAccountAccess(ctx, tx, u.ID); err != nil {
			return err
		}
		ctx := audit.WithoutActingTeam(ctx)
		e := audit.Event{Actor: actor.ID, Action: change.Action, ObjectType: "user", ObjectID: u.ID, Detail: withDetail(detail, "tenant", tenant, "correlationId", pair)}
		if err := s.Audit.AppendTx(ctx, tx, e); err != nil {
			return err
		}
		// Every tenant commits on its own, one after the other. The confirmation
		// is checked in the transaction of the tenant in which the person acts, so
		// that one goes first: a refusal then leaves no other tenant changed. No
		// two of these transactions are open together, so their order is free.
		targets = slices.Insert(slices.DeleteFunc(targets, func(id string) bool { return id == tenant }), 0, tenant)
		away := map[string]string{}
		for _, target := range targets {
			cell, ok, err := w.Tenant(ctx, target)
			if err != nil {
				return err
			}
			if !ok {
				if target == tenant {
					return store.ErrConflict
				}
				if change.Action == DisableAccount {
					// Enabled again before that tenant opens, the account would
					// otherwise find its unused approvals there still in force.
					away[target] = ""
				}
				continue
			}
			if !s.Audit.MatchesTenant(ctx, tx, target, cell.DB, cell.Audit) {
				return store.ErrConflict
			}
			lost := change.Action == DisableAccount || change.Action == RetireAccount || change.Action == DeleteAccount || change.Action == ChangeRole && change.Role != string(authz.Admin)
			err = cell.DB.Tx(ctx, func(ct *sql.Tx) error {
				d := withDetail(detail, "correlationId", pair)
				if target == tenant {
					if err := w.Confirmed(ctx, ct); err != nil {
						return err
					}
					w.Detail(d)
				}
				// Only what takes access away is written before the platform
				// commits. What gives access follows in finishAccountChange.
				if lost {
					if err := store.WithdrawTenantUser(ctx, ct, u.ID, change.Role, change.Action == RetireAccount || change.Action == DeleteAccount); err != nil {
						return err
					}
					if change.Action == DeleteAccount {
						if err := deleteTenantCopy(ctx, ct, u.ID); err != nil {
							return err
						}
					}
					if err := cell.ApproverChanged(ctx, ct, actor.ID, u.ID, true); err != nil {
						return err
					}
				}
				if err := store.RevokeUserMCPTokens(ctx, ct, u.ID, s.Clock.Now()); err != nil {
					return err
				}
				return cell.Audit.AppendTx(ctx, ct, audit.Event{Actor: actor.ID, Action: change.Action, ObjectType: "user", ObjectID: u.ID, Outcome: "intended", Detail: d})
			})
			if err != nil {
				return err
			}
			open = append(open, cell)
		}
		if err := s.appendWithdrawal(ctx, tx, actor.ID, "the account was disabled", u, away); err != nil {
			return err
		}
		out = u
		out.Role = string(before)
		if change.Role != "" {
			out.Role = change.Role
		}
		return nil
	})
	if err != nil {
		if len(open) > 0 {
			err = fmt.Errorf("%w: %v", ErrAccountPartly, err)
		}
		return store.User{}, nil, err
	}
	for _, cell := range open {
		e := audit.Event{Actor: actor.ID, Action: change.Action, ObjectType: "user", ObjectID: out.ID, Outcome: audit.OutcomeOK, Detail: map[string]any{"username": out.Username, "correlationId": pair}}
		if err := s.finishAccountChange(ctx, cell, actor.ID, out.ID, cell.ID == tenant, &e); err != nil {
			unfinished = errors.Join(unfinished, err)
		}
	}
	return out, unfinished, nil
}

// TenantsWithCopy lists the tenants that know a retired account, own always
// among them, or says why a tenant's administrator may not delete it. Nobody
// can sign in with the account any more, so no copy is added while the
// platform's write lock is held.
func (s *Service) TenantsWithCopy(ctx context.Context, q store.Querier, user, own string, platformAdmin bool, open func(context.Context, string) (TenantDatabase, bool, error)) ([]string, error) {
	rows, err := store.ListTenants(ctx, q) // by ID: one lock order for every writer
	if err != nil {
		return nil, err
	}
	var out []string
	for _, row := range rows {
		if row.State == "deleted" {
			continue // its copies are gone, and the row stays for good
		}
		if row.ID == own {
			out = append(out, own)
			continue
		}
		cell, ok, err := open(ctx, row.ID)
		if err != nil {
			return nil, err
		}
		if ok {
			_, err = store.GetUser(ctx, cell.DB.SQL(), user)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
		}
		if !platformAdmin {
			return nil, errAccountUsedElsewhere
		}
		if ok {
			out = append(out, row.ID)
		}
		// A tenant that is not open deletes its copy in ReconcileTenantUsers.
	}
	return out, nil
}

// deleteTenantCopy does in a tenant what store.DeleteUser does on the platform.
// A copy that is missing or already deleted needs nothing.
func deleteTenantCopy(ctx context.Context, ct *sql.Tx, id string) error {
	u, err := store.GetUser(ctx, ct, id)
	if errors.Is(err, store.ErrNotFound) || err == nil && u.Deleted() {
		return nil
	}
	if err != nil {
		return err
	}
	return store.DeleteUser(ctx, ct, u)
}

func withDetail(detail map[string]any, more ...string) map[string]any {
	out := make(map[string]any, len(detail)+len(more)/2)
	for k, v := range detail {
		out[k] = v
	}
	for i := 0; i < len(more); i += 2 {
		out[more[i]] = more[i+1]
	}
	return out
}

func accountTenants(access directory.Targets) []string {
	var out []string
	for target, role := range access {
		if target != store.PlatformTarget && authz.ValidAccountRole(role) {
			out = append(out, target)
		}
	}
	slices.Sort(out) // one lock order for every writer
	return out
}

func (s *Service) accountPassword(change TenantAccountChange) (string, error) {
	if change.Action != CreateAccount && change.Action != ResetPassword {
		return "", nil
	}
	if err := CheckPassword(change.Password); err != nil {
		return "", err
	}
	return s.hash(change.Password)
}

// applyAccountChange writes the platform's half. users.role follows the role
// only where nothing else depends on it: it stays "admin" for a platform
// administrator, whose recovery rules read it.
func (s *Service) applyAccountChange(ctx context.Context, tx *sql.Tx, u *store.User, access directory.Targets, tenant, hash string, change TenantAccountChange) error {
	member := func() error {
		return store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: u.ID, Target: tenant, Role: change.Role, Created: s.Clock.Now()})
	}
	switch change.Action {
	case CreateAccount:
		return member()
	case ResetPassword:
		_, err := tx.ExecContext(ctx, `UPDATE users SET password_hash=? WHERE id=?`, hash, u.ID)
		return err
	case ChangeRole:
		if err := errors.Join(store.RemoveTenantMember(ctx, tx, u.ID, tenant), member()); err != nil {
			return err
		}
		if sharedAccess(access, tenant) {
			return nil
		}
		return store.SetLocalRole(ctx, tx, u.ID, change.Role)
	case DisableAccount, EnableAccount:
		u.Disabled = change.Action == DisableAccount
		return store.SetUserDisabled(ctx, tx, u.ID, u.Disabled)
	case DeleteAccount:
		return store.DeleteUser(ctx, tx, *u)
	case RetireAccount:
		for target := range access {
			if err := store.RemoveTenantMember(ctx, tx, u.ID, target); err != nil {
				return err
			}
		}
		u.Disabled, u.Retired, u.PasswordHash = true, true, ""
		_, err := tx.ExecContext(ctx, `UPDATE users SET disabled=1,retired=1,password_hash='' WHERE id=?`, u.ID)
		return err
	}
	return authz.ErrRole
}

// endAccountAccess ends every session and every open confirmation.
func endAccountAccess(ctx context.Context, tx *sql.Tx, user string) error {
	if err := store.DeleteUserSessions(ctx, tx, user); err != nil {
		return err
	}
	return store.DeleteOpenConfirmations(ctx, tx, user)
}

// finishAccountChange brings the tenant's copy in line with what the platform
// has committed and records e. create also adds a missing copy.
func (s *Service) finishAccountChange(ctx context.Context, cell TenantDatabase, actor, user string, create bool, e *audit.Event) error {
	ctx = audit.WithoutActingTeam(ctx)
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if !s.Audit.MatchesTenant(ctx, tx, cell.ID, cell.DB, cell.Audit) {
			return store.ErrConflict
		}
		u, err := store.GetUser(ctx, tx, user)
		if err != nil {
			return err
		}
		access, err := storedAccess(ctx, tx, u)
		if err != nil {
			return err
		}
		role := string(access.RoleFor(cell.ID))
		return cell.DB.Tx(ctx, func(ct *sql.Tx) error {
			_, err := store.GetUser(ctx, ct, user)
			missing := errors.Is(err, store.ErrNotFound)
			if err != nil && !missing {
				return err
			}
			if authz.ValidAccountRole(authz.Role(role)) && (create || !missing) {
				if err := store.PutTenantUser(ctx, ct, u, role); err != nil {
					return err
				}
			}
			if err := cell.ApproverChanged(ctx, ct, actor, user, false); err != nil {
				return err
			}
			return cell.Audit.AppendTx(ctx, ct, *e)
		})
	})
}

// ErrTenantBusy stops an account change while one of its tenants is being
// suspended or restored.
var ErrTenantBusy = fmt.Errorf("%w: a tenant this account can enter is being changed. Try again in a moment", ErrSignInConflict)

// TenantRole is the role of an account in one tenant, or store.ErrNotFound.
func (s *Service) TenantRole(ctx context.Context, tenant, user string) (authz.Role, error) {
	u, err := store.GetUser(ctx, s.DB.SQL(), user)
	if err != nil {
		return "", err
	}
	access, err := storedAccess(ctx, s.DB.SQL(), u)
	if err != nil {
		return "", err
	}
	role := access.RoleFor(tenant)
	if !authz.ValidAccountRole(role) {
		return "", store.ErrNotFound
	}
	return role, nil
}

// ChangeTenantPassword changes the password of the signed-in local account in
// every tenant it can enter. The caller has just checked the old one.
func (s *Service) ChangeTenantPassword(ctx context.Context, token, tenant string, actor store.User, password vault.Secret, open func(context.Context, string) (TenantDatabase, bool, error)) (store.User, error) {
	if !s.PlatformOnly() || UserSource(actor) != SourceLocal {
		return store.User{}, authz.ErrRole
	}
	if err := CheckPassword(password); err != nil {
		return store.User{}, err
	}
	if s.verify(actor.PasswordHash, password) {
		return store.User{}, fmt.Errorf("%w: choose a different password", ErrSignInInvalid)
	}
	hash, err := s.hash(password)
	if err != nil {
		return store.User{}, err
	}
	ended := false
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, _, err := s.tenantActor(ctx, tx, digest(token), actor.ID, tenant)
		if err != nil {
			return err
		}
		if id.user.PasswordHash != actor.PasswordHash {
			return ErrSession
		}
		access, err := storedAccess(ctx, tx, id.user)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash=? WHERE id=?`, hash, actor.ID); err != nil {
			return err
		}
		if err := endAccountAccess(ctx, tx, actor.ID); err != nil {
			return err
		}
		ctx := audit.WithoutActingTeam(ctx)
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor.ID, Action: ChangePassword, ObjectType: "user", ObjectID: actor.ID, Detail: map[string]any{"username": actor.Username}}); err != nil {
			return err
		}
		for _, target := range accountTenants(access) {
			cell, ok, err := open(ctx, target)
			if err != nil {
				return err
			}
			if !ok {
				continue // ReconcileTenantUsers ends the tokens before it serves
			}
			if err := s.revokeTenantTokens(ctx, tx, cell, actor.ID); err != nil {
				return err
			}
			ended = true
		}
		return nil
	})
	if err != nil && ended {
		err = fmt.Errorf("%w: %v", ErrAccountPartly, err)
	}
	return actor, err
}

// ReconcileTenantUsers runs before a tenant serves. It applies the recorded
// withdrawals (settleTenant) and takes away what else the platform withdrew
// while the tenant was not open, or since the backup it was restored from: the
// copies of disabled, retired, deleted and removed accounts, and tokens from
// before the account's last change of credentials.
func (s *Service) ReconcileTenantUsers(ctx context.Context, cell TenantDatabase) error {
	const actor = "system"
	ctx = audit.WithoutActingTeam(ctx)
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.settleTenant(ctx, tx, cell); err != nil {
			return err
		}
		copies, err := store.ListUsers(ctx, cell.DB.SQL())
		if err != nil {
			return err
		}
		return cell.DB.Tx(ctx, func(ct *sql.Tx) error {
			for _, have := range copies {
				u, err := store.GetUser(ctx, tx, have.ID)
				if errors.Is(err, store.ErrNotFound) {
					continue
				}
				if err != nil {
					return err
				}
				if IsSplitSAMLUser(u) {
					continue // its withdrawals have their own replay
				}
				if u.Deleted() {
					if have.Deleted() {
						continue
					}
					if err := errors.Join(store.WithdrawTenantUser(ctx, ct, u.ID, "", true), deleteTenantCopy(ctx, ct, u.ID), cell.ApproverChanged(ctx, ct, actor, u.ID, true)); err != nil {
						return err
					}
					if err := cell.Audit.AppendTx(ctx, ct, audit.Event{Actor: actor, Action: DeleteAccount, ObjectType: "user", ObjectID: u.ID,
						Detail: map[string]any{"username": have.Username, "why": "deleted while this tenant was not available"}}); err != nil {
						return err
					}
					continue
				}
				changed, err := store.AccountChanged(ctx, tx, u.ID, cell.ID)
				if err != nil {
					return err
				}
				if changed > 0 {
					if err := store.RevokeOlderMCPTokens(ctx, ct, u.ID, changed, s.Clock.Now()); err != nil {
						return err
					}
				}
				access, err := storedAccess(ctx, tx, u)
				if err != nil {
					return err
				}
				role := access.RoleFor(cell.ID)
				// The roles of an LDAP account are as current as those of a local
				// one: a directory that was switched off has no mappings left.
				byLDAP := UserSource(u) == SourceLDAP
				gone := u.Disabled || u.Retired || (!u.External() || byLDAP) && !authz.ValidAccountRole(role)
				if have.Disabled && !gone && u.External() {
					// Enabled again while it had no role here. The copy must not
					// block a later sign-in; the role comes from the directory.
					again := have.Role
					if byLDAP {
						again = string(role)
					}
					if err := store.PutTenantUser(ctx, ct, u, again); err != nil {
						return err
					}
					continue
				}
				keep := u.External() || have.Role != string(authz.Admin) || role == authz.Admin
				if byLDAP {
					keep = !lowered(authz.Role(have.Role), role)
				}
				if have.Disabled || !gone && keep {
					continue
				}
				next := string(role)
				if gone {
					next = ""
				}
				if err := store.WithdrawTenantUser(ctx, ct, u.ID, next, u.Retired); err != nil {
					return err
				}
				if err := cell.ApproverChanged(ctx, ct, actor, u.ID, true); err != nil {
					return err
				}
				if err := cell.Audit.AppendTx(ctx, ct, audit.Event{Actor: actor, Action: "user.access_withdrawn", ObjectType: "user", ObjectID: u.ID,
					Detail: map[string]any{"username": u.Username, "why": "changed while this tenant was not available"}}); err != nil {
					return err
				}
			}
			return nil
		})
	})
}
