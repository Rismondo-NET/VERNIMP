package authn

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	ChangePassword = "user.change_password"
	ResetPassword  = "user.reset_password"
	ChangeRole     = "user.change_role"
	RetireAccount  = "user.retire"
	DeleteAccount  = "user.delete"
)

var errRetired = fmt.Errorf("%w: this account is retired. Create a new account with a different name", ErrSignInConflict)

// CheckLocalChange is also used before starting a directory confirmation.
// Check again with the same transaction that changes the account.
func CheckLocalChange(ctx context.Context, q store.Querier, actor store.User, action, id, role string) (store.User, error) {
	if actor.Disabled || actor.ID == "" || (action == ChangePassword && actor.ID != id) ||
		(action != ChangePassword && (actor.ID == id || actor.Role != string(authz.Admin))) {
		return store.User{}, authz.ErrRole
	}
	u, err := store.GetUser(ctx, q, id)
	if err != nil {
		return u, err
	}
	if action == DeleteAccount {
		if err := mayDelete(u); err != nil {
			return u, err
		}
		return u, requirePlatformAdmin(ctx, q, actor.ID)
	}
	if u.External() {
		return u, fmt.Errorf("%w: manage this account's password and role through its directory", ErrSignInConflict)
	}
	if u.Retired {
		return u, errRetired
	}
	switch action {
	case ChangePassword:
		if u.Disabled {
			return u, authz.ErrRole
		}
		return u, nil
	case ChangeRole:
		if !authz.ValidAccountRole(authz.Role(role)) {
			return u, fmt.Errorf("%w: choose a valid account role", ErrSignInInvalid)
		}
		if role == u.Role {
			return u, fmt.Errorf("%w: this account already has that role", ErrSignInConflict)
		}
	case ResetPassword, RetireAccount:
	default:
		return u, authz.ErrRole
	}
	// A directory administrator cannot take away the last recovery password.
	if err := mayDisable(ctx, q, u, true); err != nil {
		return u, err
	}
	return u, requirePlatformAdmin(ctx, q, actor.ID)
}

// mayDelete allows deletion only when nobody can sign in with the account any
// more. A usable local administrator is neither retired nor disabled, so the
// last one can never be deleted.
func mayDelete(u store.User) error {
	switch {
	case u.Deleted():
		return store.ErrNotFound
	case u.External() && !u.Disabled:
		return fmt.Errorf("%w: disable this account before you delete it", ErrSignInConflict)
	case !u.External() && !u.Retired:
		return fmt.Errorf("%w: retire this account before you delete it", ErrSignInConflict)
	}
	return nil
}

// CheckAccountSession binds confirmation to the still-enabled actor inside
// the transaction. Use the effective role, including team and requester flags.
func (s *Service) CheckAccountSession(ctx context.Context, q store.Querier, actor store.User, token string) error {
	if token == "" {
		return authz.ErrRole
	}
	session, err := store.GetSession(ctx, q, digest(token))
	if err != nil || session.UserID != actor.ID {
		return authz.ErrRole
	}
	current, err := store.GetUser(ctx, q, actor.ID)
	if err != nil {
		return err
	}
	valid, err := sessionAllowed(ctx, q, session, current, s.Clock.Now())
	if err != nil {
		return err
	}
	if !valid || current.Role != actor.Role || current.PasswordHash != actor.PasswordHash || current.IDPTenant != actor.IDPTenant || current.IDPSubject != actor.IDPSubject {
		return authz.ErrRole
	}
	return nil
}

// Confirmed is how a person confirmed the change of an account. Check runs
// first in its transaction, while they still have the session that the change
// may end. Detail says it in the audit entry.
type Confirmed struct {
	Check  func(*sql.Tx) error
	Detail func(map[string]any)
}

func confirmed(tx *sql.Tx, detail map[string]any, by []Confirmed) error {
	for _, c := range by {
		if err := c.Check(tx); err != nil {
			return err
		}
		c.Detail(detail)
	}
	return nil
}

// ChangeLocal changes one local account, or deletes one of either kind, after
// fresh confirmation. Hash outside
// the writer transaction. The target's sessions, tokens, approvals and audit
// entry commit together, or all remain as they were.
func (s *Service) ChangeLocal(ctx context.Context, actor store.User, token, action, id, role string, password vault.Secret, approvals func(*sql.Tx, bool) error, by ...Confirmed) (store.User, error) {
	var out store.User
	before, err := CheckLocalChange(ctx, s.DB.SQL(), actor, action, id, role)
	if err != nil {
		return out, err
	}
	var hash string
	if action == ChangePassword || action == ResetPassword {
		if err := CheckPassword(password); err != nil {
			return out, err
		}
		if action == ChangePassword && s.verify(before.PasswordHash, password) {
			return out, fmt.Errorf("%w: choose a different password", ErrSignInInvalid)
		}
		hash, err = s.hash(password)
		if err != nil {
			return out, err
		}
	}
	err = s.combinedTx(ctx, func(tx *sql.Tx) error {
		if err := s.CheckAccountSession(ctx, tx, actor, token); err != nil {
			return err
		}
		u, err := CheckLocalChange(ctx, tx, actor, action, id, role)
		if err != nil {
			return err
		}
		if u.PasswordHash != before.PasswordHash || u.Role != before.Role || u.Disabled != before.Disabled {
			return fmt.Errorf("%w: this account changed. Reload Users and try again", ErrSignInConflict)
		}
		detail := map[string]any{"username": u.Username}
		if err := confirmed(tx, detail, by); err != nil {
			return err
		}
		switch action {
		case ChangePassword, ResetPassword:
			_, err = tx.ExecContext(ctx, `UPDATE users SET password_hash=? WHERE id=?`, hash, id)
		case ChangeRole:
			detail["previous_role"], detail["role"] = u.Role, role
			err = store.SetLocalRole(ctx, tx, id, role)
		case RetireAccount:
			_, err = tx.ExecContext(ctx, `UPDATE users SET disabled=1,retired=1,password_hash='' WHERE id=?`, id)
		case DeleteAccount:
			detail["source"] = UserSource(u)
			if u.DisplayName != "" {
				detail["displayName"] = u.DisplayName
			}
			err = store.DeleteUser(ctx, tx, u)
		}
		if err != nil {
			return err
		}
		if err = store.DeleteUserSessions(ctx, tx, id); err != nil {
			return err
		}
		if err = store.RevokeUserMCPTokens(ctx, tx, id, s.Clock.Now()); err != nil {
			return err
		}
		if action == ChangeRole || action == RetireAccount || action == DeleteAccount {
			if action != ChangeRole {
				role = ""
			}
			if err := s.localRole(ctx, tx, id, role); err != nil {
				return err
			}
			if approvals == nil {
				return authz.ErrRole
			}
			if err = approvals(tx, action != ChangeRole || u.Role == string(authz.Admin)); err != nil {
				return err
			}
		}
		out, err = store.GetUser(ctx, tx, id)
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor.ID, Action: action, ObjectType: "user", ObjectID: id, Detail: detail})
	})
	return out, err
}
