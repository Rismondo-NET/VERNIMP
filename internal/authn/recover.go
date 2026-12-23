package authn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// RecoverAccount is the audit action of an administrator's recovery with a
// one-use code from the server.
const RecoverAccount = "user.recover"

// ErrRecovery says nothing about which part was wrong.
var ErrRecovery = errors.New("the recovery code is not valid or has expired")

// recoverable reports whether u is a local administrator who may sign in with
// a password. At least one always exists: the last one cannot be disabled,
// retired or demoted.
func (s *Service) recoverable(ctx context.Context, q store.Querier, u store.User) (bool, error) {
	if u.Disabled || u.Retired || u.External() || u.PasswordHash == "" {
		return false, nil
	}
	return recoveryAdmin(ctx, q, u)
}

func (s *Service) recoverableNames(ctx context.Context) ([]string, error) {
	users, err := store.ListUsers(ctx, s.DB.SQL())
	if err != nil {
		return nil, err
	}
	var names []string
	for _, u := range users {
		ok, err := s.recoverable(ctx, s.DB.SQL(), u)
		if err != nil {
			return nil, err
		}
		if ok {
			names = append(names, u.Username)
		}
	}
	return names, nil
}

// RecoverAdmin sets a new password for one local administrator and ends the
// account's sessions. The caller has verified the one-use code; spend makes it
// unusable for good and is called before the change, so that no failure can
// leave a used code valid. actor names who issued the code on the server.
//
// Where tenants hold the MCP tokens, open returns an open tenant as in
// TenantAccountWrite, otherwise it is nil. unfinished is not nil when the
// password is changed but an open tenant did not end the account's tokens. That
// tenant ends them at its next start, like one that is not open.
func (s *Service) RecoverAdmin(ctx context.Context, actor, username string, password vault.Secret, spend func() error, open func(context.Context, string) (TenantDatabase, bool, error)) (unfinished, err error) {
	if err := CheckPassword(password); err != nil {
		return nil, fmt.Errorf("%w: use a password of at least 12 characters", ErrSignInInvalid)
	}
	before, err := store.GetUserByName(ctx, s.DB.SQL(), username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	ok := false
	if err == nil {
		if ok, err = s.recoverable(ctx, s.DB.SQL(), before); err != nil {
			return nil, err
		}
	}
	if !ok {
		// Who holds a valid code controls the server, so the names are no secret.
		names, err := s.recoverableNames(ctx)
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: this is not an enabled local administrator. Enabled local administrators: %s", ErrSignInInvalid, strings.Join(names, ", "))
	}
	hash, err := s.hash(password)
	if err != nil {
		return nil, err
	}
	if err := spend(); err != nil {
		return nil, err
	}
	var seq int64
	undo := func() {}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		u, err := store.GetUser(ctx, tx, before.ID)
		if err != nil {
			return err
		}
		ok, err := s.recoverable(ctx, tx, u)
		if err != nil {
			return err
		}
		if !ok || u.PasswordHash != before.PasswordHash {
			return fmt.Errorf("%w: this account changed. Create a new recovery code", ErrSignInConflict)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash=? WHERE id=?`, hash, u.ID); err != nil {
			return err
		}
		if err := store.DeleteUserSessions(ctx, tx, u.ID); err != nil {
			return err
		}
		if err := store.RevokeUserMCPTokens(ctx, tx, u.ID, s.Clock.Now()); err != nil {
			return err
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: RecoverAccount, ObjectType: "user", ObjectID: u.ID,
			Detail: map[string]any{"username": u.Username}}); err != nil {
			return err
		}
		if seq, err = store.LastAudit(ctx, tx); err != nil {
			return err
		}
		undo = s.fenceTokens(u.ID, seq)
		return nil
	})
	if err != nil {
		undo()
		return nil, err
	}
	// Earlier failures must not slow down the first sign-in.
	s.count(true, "user:"+username)
	if open == nil {
		return nil, nil
	}
	// The recovery stands whatever a tenant does, and a caller who hangs up must
	// not keep the old tokens alive.
	return s.endTenantTokens(context.WithoutCancel(ctx), before.ID, seq, open), nil
}

// fenceTokens refuses the MCP tokens that an account had in any tenant when
// the platform wrote entry seq of its audit log, even where a tenant fails to
// revoke them. The caller holds the platform's write transaction, in which
// RestrictMCPRead looks, and calls undo if it does not commit. The fence only
// has to last until the next start: a tenant revokes them before it serves.
func (s *Service) fenceTokens(user string, seq int64) (undo func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.recovered[user]
	s.recovered[user] = seq
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.recovered[user] = previous
	}
}

// fenced reports whether fenceTokens refuses this token of a tenant.
func (s *Service) fenced(ctx context.Context, cell store.Querier, p *store.MCPIdentity) (bool, error) {
	s.mu.Lock()
	seq := s.recovered[p.User.ID]
	s.mu.Unlock()
	if seq == 0 {
		return false, nil
	}
	since, err := store.MCPTokenSince(ctx, cell, p.TokenID, seq)
	return !since, err
}

// endTenantTokens revokes the MCP tokens that an account had at the platform's
// entry seq, in every open tenant it can enter. The recovery has committed, so
// a newer token can exist already and stays. One tenant that fails does not
// stop the others.
func (s *Service) endTenantTokens(ctx context.Context, user string, seq int64, open func(context.Context, string) (TenantDatabase, bool, error)) error {
	u, err := store.GetUser(ctx, s.DB.SQL(), user)
	if err != nil {
		return err
	}
	access, err := storedAccess(ctx, s.DB.SQL(), u)
	if err != nil {
		return err
	}
	var failed error
	for _, target := range accountTenants(access) {
		// The platform's write lock keeps a token from being created meanwhile.
		failed = errors.Join(failed, s.DB.Tx(ctx, func(tx *sql.Tx) error {
			cell, ok, err := open(ctx, target)
			if err != nil || !ok {
				return err
			}
			if !s.Audit.MatchesTenant(ctx, tx, cell.ID, cell.DB, cell.Audit) {
				return store.ErrConflict
			}
			return cell.DB.Tx(ctx, func(ct *sql.Tx) error {
				return store.RevokeOlderMCPTokens(ctx, ct, user, seq, s.Clock.Now())
			})
		}))
	}
	return failed
}

// revokeTenantTokens ends all of the account's tokens in one tenant. The caller holds
// the platform's write transaction tx.
func (s *Service) revokeTenantTokens(ctx context.Context, tx *sql.Tx, cell TenantDatabase, user string) error {
	if !s.Audit.MatchesTenant(ctx, tx, cell.ID, cell.DB, cell.Audit) {
		return store.ErrConflict
	}
	return cell.DB.Tx(ctx, func(ct *sql.Tx) error {
		return store.RevokeUserMCPTokens(ctx, ct, user, s.Clock.Now())
	})
}
