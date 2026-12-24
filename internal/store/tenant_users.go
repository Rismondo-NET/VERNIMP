package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// A tenant database keeps a copy of each platform account that acts in it, so
// that approvals, requests and tokens can name the person and the approver
// rules can read the person's current role. The copy never holds a credential
// and grants nothing: sessions and roles are decided on the platform.

// TenantUserState says how the copy of an account compares with the platform.
type TenantUserState uint8

const (
	TenantUserMissing TenantUserState = iota
	TenantUserCurrent
	TenantUserStale
)

// CheckTenantUser compares the copy with the account and its role in this
// tenant. A copy of a different identity under the same ID is a conflict. The
// name a directory account signs in with can change; its object ID cannot.
func CheckTenantUser(ctx context.Context, q Querier, u User, role string) (TenantUserState, error) {
	have, err := GetUser(ctx, q, u.ID)
	if errors.Is(err, ErrNotFound) {
		return TenantUserMissing, nil
	}
	if err != nil {
		return TenantUserMissing, err
	}
	if have.Username != u.Username || have.IDPTenant != u.IDPTenant || have.IDPSubject != u.IDPSubject || u.IDPSubject == "" && have.IDPLogin != u.IDPLogin {
		return TenantUserMissing, ErrConflict
	}
	if have.Role != role || have.Disabled != u.Disabled || have.Retired != u.Retired || have.DisplayName != u.DisplayName || have.IDPLogin != u.IDPLogin {
		return TenantUserStale, nil
	}
	return TenantUserCurrent, nil
}

// PutTenantUser writes the copy of an account with its role in this tenant.
// The caller read u inside tx, so that the latest writer has the latest state.
func PutTenantUser(ctx context.Context, tx *sql.Tx, u User, role string) error {
	state, err := CheckTenantUser(ctx, tx, u, role)
	if err != nil {
		return err
	}
	switch state {
	case TenantUserCurrent:
		return nil
	case TenantUserMissing:
		u.PasswordHash, u.Role = "", role
		if err := CreateUser(ctx, tx, u); err != nil {
			return err
		}
	}
	stored, teamOnly, requestOnly := storedUserRole(role)
	_, err = tx.ExecContext(ctx, `UPDATE users SET role=?,team_only=?,request_only=?,disabled=?,retired=?,display_name=?,idp_login=? WHERE id=?`,
		stored, teamOnly, requestOnly, b2i(u.Disabled), b2i(u.Retired), u.DisplayName, u.IDPLogin, u.ID)
	return err
}

// WithdrawTenantUser takes access away from the copy of an account without
// asking whether the rest of the copy is current. An empty role disables it,
// another role replaces the current one.
func WithdrawTenantUser(ctx context.Context, tx *sql.Tx, id, role string, retire bool) error {
	if role != "" {
		stored, teamOnly, requestOnly := storedUserRole(role)
		_, err := tx.ExecContext(ctx, `UPDATE users SET role=?,team_only=?,request_only=? WHERE id=?`, stored, teamOnly, requestOnly, id)
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE users SET disabled=1,retired=max(retired,?) WHERE id=?`, b2i(retire), id)
	return err
}

// AccountChanged is the platform's audit entry with which it last ended the
// tokens of an account in this tenant, or zero.
func AccountChanged(ctx context.Context, platform Querier, id, tenant string) (seq int64, err error) {
	err = platform.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM audit_log WHERE object_type='user' AND object_id=? AND outcome='ok'
		AND (action IN ('user.change_password','user.reset_password','user.recover','user.disabled','user.enabled','user.retire')
			OR action='user.change_role' AND json_extract(detail,'$.tenant')=?)`, id, tenant).Scan(&seq)
	return seq, err
}

// LastAudit is the newest entry of an audit log. A tenant's token records the
// platform's at its creation, so that the order of a token and a change of its
// account never depends on the server's clock.
func LastAudit(ctx context.Context, q Querier) (seq int64, err error) {
	err = q.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM audit_log`).Scan(&seq)
	return seq, err
}

const tokenSince = `action='mcp.token_created' AND object_type='mcp_token' AND outcome='ok' AND json_extract(detail,'$.platformSeq')>=?`

// MCPTokenSince reports whether a tenant's token was created after the
// platform wrote entry seq. A token that does not say so is older.
func MCPTokenSince(ctx context.Context, cell Querier, id string, seq int64) (since bool, err error) {
	err = cell.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE `+tokenSince+` AND object_id=?)`, seq, id).Scan(&since)
	return since, err
}

// DisabledByPlatform reports whether only a platform administrator may enable
// a disabled account again. It looks at every disable since the account was
// last enabled, so that a tenant administrator cannot take over the decision by
// disabling the account once more. A tenant administrator's own disable says so
// in its event, and also when the account was already held at that time.
// Without such an event the account was disabled before the installation had
// tenants, by an administrator of the whole installation.
func DisabledByPlatform(ctx context.Context, platform Querier, id string) (bool, error) {
	var disables, own int
	err := platform.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE json_extract(detail,'$.platformAdmin') IS 0 AND json_extract(detail,'$.heldByPlatform') IS NOT 1)
		FROM audit_log WHERE object_type='user' AND object_id=?1 AND outcome='ok' AND action='user.disabled'
		AND seq>coalesce((SELECT max(seq) FROM audit_log WHERE object_type='user' AND object_id=?1 AND outcome='ok' AND action='user.enabled'),0)`, id).Scan(&disables, &own)
	return disables == 0 || own != disables, err
}

// RevokeOlderMCPTokens ends the tokens of an account in a tenant that were not
// created after the platform wrote entry seq.
func RevokeOlderMCPTokens(ctx context.Context, tx *sql.Tx, id string, seq int64, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=?,revoked_reason='account' WHERE revoked_ms IS NULL AND user_id=?
		AND id NOT IN (SELECT object_id FROM audit_log WHERE `+tokenSince+`)`, Ms(now), id, seq)
	return err
}
