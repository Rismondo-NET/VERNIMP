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
// The tenant in which the person acts and the platform change together: the
// tenant's transaction is open while the platform decides and commits. Every
// other tenant the account can enter follows after that commit (Owed) and
// grants nothing until it has. One that is slow or damaged stops nobody else.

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
	// catch up at its start.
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
// unfinished is not nil when the change is made but a tenant has not followed.
// That tenant is owed and serves nobody until it has.
func (s *Service) ChangeTenantAccount(ctx context.Context, token, tenant string, actor store.User, change TenantAccountChange, w TenantAccountWrite) (out store.User, unfinished, err error) {
	hash, err := s.accountPassword(change)
	if err != nil {
		return out, nil, err
	}
	ctx = audit.WithoutActingTeam(context.WithoutCancel(ctx))
	own, ok, err := w.Tenant(ctx, tenant)
	if err != nil {
		return out, nil, err
	}
	if !ok {
		return out, nil, store.ErrConflict
	}
	admit := func(tx *sql.Tx) (tenantIdentity, store.User, directory.Targets, error) {
		id, _, err := s.tenantActor(ctx, tx, digest(token), actor.ID, tenant)
		if err != nil {
			return id, store.User{}, nil, err
		}
		if id.user.Role != actor.Role || id.user.PasswordHash != actor.PasswordHash {
			return id, store.User{}, nil, ErrSession
		}
		if !s.Audit.MatchesTenant(ctx, tx, tenant, own.DB, own.Audit) {
			return id, store.User{}, nil, store.ErrConflict
		}
		u, access, err := s.CheckTenantAccount(ctx, tx, own.DB.SQL(), id.user, tenant, id.PlatformAdmin, change)
		return id, u, access, err
	}
	var copies []string
	if change.Action == DeleteAccount {
		// Nobody can sign in with a retired account, so no copy is added between
		// this and the change.
		err := s.DB.Read(ctx, func(tx *sql.Tx) error {
			id, _, _, err := admit(tx)
			if err == nil {
				copies, err = s.TenantsWithCopy(ctx, tx, change.UserID, tenant, id.PlatformAdmin, w.Tenant)
			}
			return err
		})
		if err != nil {
			return out, nil, err
		}
	}
	var others []string
	var before authz.Role
	decided := false
	err = own.DB.Tx(ctx, func(ct *sql.Tx) error {
		err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
			id, u, access, err := admit(tx)
			if err != nil {
				return err
			}
			// A refusal leaves nothing changed anywhere.
			if err := w.Confirmed(ctx, ct); err != nil {
				return err
			}
			before = access.RoleFor(tenant)
			if change.Action == CreateAccount {
				u = store.User{ID: store.NewID("usr"), Username: change.Username, PasswordHash: hash, Role: change.Role, Created: s.Clock.Now()}
				if err := store.CreateUser(ctx, tx, u); err != nil {
					return err
				}
				access = directory.Targets{tenant: authz.Role(change.Role)}
			}
			detail := map[string]any{"username": u.Username}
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
				others = accountTenants(access)
			case DeleteAccount:
				detail["source"] = UserSource(u)
				if u.DisplayName != "" {
					detail["displayName"] = u.DisplayName
				}
				others = copies
			default:
				others = accountTenants(access)
			}
			others = slices.DeleteFunc(others, func(id string) bool { return id == tenant })
			if err := s.applyAccountChange(ctx, tx, &u, access, tenant, hash, change); err != nil {
				return err
			}
			if change.Role != "" {
				detail["role"] = change.Role
			}
			if err := endAccountAccess(ctx, tx, u.ID); err != nil {
				return err
			}
			detail["correlationId"] = store.NewID("pair")
			e := audit.Event{Actor: actor.ID, Action: change.Action, ObjectType: "user", ObjectID: u.ID, Detail: withDetail(detail, "tenant", tenant)}
			if err := s.Audit.AppendTx(ctx, tx, e); err != nil {
				return err
			}
			if change.Action == DisableAccount {
				// Enabled again before another tenant has followed, the account
				// would otherwise find its unused approvals there still in force.
				away := map[string]string{}
				for _, id := range others {
					away[id] = ""
				}
				if err := s.appendWithdrawal(ctx, tx, actor.ID, "the account was disabled", u, away); err != nil {
					return err
				}
			}
			for _, id := range others {
				s.owe(id, change.Action != DisableAccount)
			}
			left, err := storedAccess(ctx, tx, u)
			if err != nil {
				return err
			}
			role := string(left.RoleFor(tenant))
			if !authz.ValidAccountRole(authz.Role(role)) {
				role = ""
			}
			out = u
			w.Detail(detail)
			// This transaction is open already, so nothing here waits for a lock,
			// and a failure still leaves nothing changed anywhere.
			return s.ownAccountChange(ctx, ct, own, actor.ID, u, role, change, detail)
		})
		decided = err == nil
		return err
	})
	if !decided {
		return store.User{}, nil, err
	}
	if err != nil { // the tenant could not commit
		s.owe(tenant, true)
		unfinished = err
	}
	if out.Role = string(before); change.Role != "" {
		out.Role = change.Role
	}
	for _, id := range others {
		cell, ok, err := w.Tenant(ctx, id)
		if err == nil && ok {
			err = s.SettleTenant(ctx, cell)
		}
		unfinished = errors.Join(unfinished, err)
	}
	return out, unfinished, nil
}

// ownAccountChange writes a change in the tenant in which it is made. role is what the account has there now.
func (s *Service) ownAccountChange(ctx context.Context, ct *sql.Tx, cell TenantDatabase, actor string, u store.User, role string, change TenantAccountChange, detail map[string]any) error {
	gone := change.Action == RetireAccount || change.Action == DeleteAccount
	if gone || change.Action == DisableAccount || change.Action == ChangeRole && change.Role != string(authz.Admin) {
		if err := store.WithdrawTenantUser(ctx, ct, u.ID, change.Role, gone); err != nil {
			return err
		}
		if change.Action == DeleteAccount {
			if err := deleteTenantCopy(ctx, ct, u.ID); err != nil {
				return err
			}
		}
		if err := cell.ApproverChanged(ctx, ct, actor, u.ID, true); err != nil {
			return err
		}
	}
	if err := store.RevokeUserMCPTokens(ctx, ct, u.ID, s.Clock.Now()); err != nil {
		return err
	}
	if role != "" {
		if err := store.PutTenantUser(ctx, ct, u, role); err != nil {
			return err
		}
	}
	if err := cell.ApproverChanged(ctx, ct, actor, u.ID, false); err != nil {
		return err
	}
	return cell.Audit.AppendTx(ctx, ct, audit.Event{Actor: actor, Action: change.Action, ObjectType: "user", ObjectID: u.ID, Detail: detail})
}

// TenantsWithCopy lists the tenants that know a retired account, own always
// among them, or says why a tenant's administrator may not delete it.
func (s *Service) TenantsWithCopy(ctx context.Context, q store.Querier, user, own string, platformAdmin bool, open func(context.Context, string) (TenantDatabase, bool, error)) ([]string, error) {
	rows, err := store.ListTenants(ctx, q)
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
	slices.Sort(out)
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

// ErrTenantBusy stops an account change while a tenant it needs is being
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
// every tenant it can enter. The caller has just checked the old one. From the
// commit on, no older token works in any of them (fenceTokens). unfinished is
// as in RecoverAdmin.
func (s *Service) ChangeTenantPassword(ctx context.Context, token, tenant string, actor store.User, password vault.Secret, open func(context.Context, string) (TenantDatabase, bool, error)) (u store.User, unfinished, err error) {
	if !s.PlatformOnly() || UserSource(actor) != SourceLocal {
		return store.User{}, nil, authz.ErrRole
	}
	if err := CheckPassword(password); err != nil {
		return store.User{}, nil, err
	}
	if s.verify(actor.PasswordHash, password) {
		return store.User{}, nil, fmt.Errorf("%w: choose a different password", ErrSignInInvalid)
	}
	hash, err := s.hash(password)
	if err != nil {
		return store.User{}, nil, err
	}
	var seq int64
	undo := func() {}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, _, err := s.tenantActor(ctx, tx, digest(token), actor.ID, tenant)
		if err != nil {
			return err
		}
		if id.user.PasswordHash != actor.PasswordHash {
			return ErrSession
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
		if seq, err = store.LastAudit(ctx, tx); err != nil {
			return err
		}
		undo = s.fenceTokens(actor.ID, seq)
		return nil
	})
	if err != nil {
		undo()
		return actor, nil, err
	}
	return actor, s.endTenantTokens(context.WithoutCancel(ctx), actor.ID, seq, open), nil
}

// ReconcileTenantUsers runs before a tenant serves. It applies the recorded
// withdrawals (settleTenant) and takes away what else the platform withdrew
// while the tenant was not open, or since the backup it was restored from: the
// copies of disabled, retired, deleted and removed accounts, and tokens from
// before the account's last change of credentials.
func (s *Service) ReconcileTenantUsers(ctx context.Context, cell TenantDatabase) error {
	return s.reconcileUsers(audit.WithoutActingTeam(ctx), cell, cell.DB.Tx)
}

func (s *Service) reconcileUsers(ctx context.Context, cell TenantDatabase, write tenantWrite) error {
	const actor = "system"
	if _, err := s.settleTenant(ctx, cell, write); err != nil {
		return err
	}
	return write(ctx, func(ct *sql.Tx) error {
		copies, err := store.ListUsers(ctx, ct)
		if err != nil {
			return err
		}
		// Read after the tenant's transaction has begun: see SettleTenant.
		tx := s.DB.SQL()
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
					Detail: map[string]any{"username": have.Username, "why": "deleted on the platform"}}); err != nil {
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
			if have.Disabled && !gone {
				// Enabled again. The copy must not block a later sign-in; the
				// role of an OIDC account comes from its directory.
				again := string(role)
				if u.External() && !byLDAP {
					again = have.Role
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
				Detail: map[string]any{"username": u.Username, "why": "changed on the platform"}}); err != nil {
				return err
			}
		}
		return nil
	})
}
