package store

import (
	"context"
	"database/sql"
	"time"
)

// LDAPIdentityTenant is outside the GUID namespace used by Microsoft.
const LDAPIdentityTenant = "ldap"

type LDAPSignIn struct {
	Version              int64
	Config, BindSecretID string
	Active               bool
	SessionMinutes       int
	Tested               time.Time
}

func GetLDAPSignIn(ctx context.Context, q Querier) (LDAPSignIn, error) {
	var s LDAPSignIn
	var tested sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT version,config,bind_secret_id,active,session_minutes,tested_ms FROM ldap_sign_in WHERE id=1`).
		Scan(&s.Version, &s.Config, &s.BindSecretID, &s.Active, &s.SessionMinutes, &tested)
	if tested.Valid {
		s.Tested = T(tested.Int64)
	}
	return s, notFound(err)
}

func GetLDAPSessionPolicy(ctx context.Context, q Querier) (bool, int, error) {
	var active bool
	var minutes int
	err := q.QueryRowContext(ctx, `SELECT active,session_minutes FROM ldap_sign_in WHERE id=1`).Scan(&active, &minutes)
	if err == sql.ErrNoRows {
		return false, DefaultSessionMinutes, nil
	}
	return active, minutes, err
}

func PutLDAPSignIn(ctx context.Context, q Querier, s LDAPSignIn) error {
	_, err := q.ExecContext(ctx, `INSERT INTO ldap_sign_in(id,version,config,bind_secret_id,active,session_minutes,tested_ms)
		VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version,config=excluded.config,bind_secret_id=excluded.bind_secret_id,
			active=excluded.active,session_minutes=excluded.session_minutes,tested_ms=excluded.tested_ms`,
		s.Version, s.Config, s.BindSecretID, s.Active, s.SessionMinutes, NullMs(s.Tested))
	return err
}

// DeleteLDAPSignIn removes the configuration and its bind credential.
func DeleteLDAPSignIn(ctx context.Context, q Querier) error {
	s, err := GetLDAPSignIn(ctx, q)
	if err != nil {
		return err
	}
	if s.BindSecretID != "" {
		if err := DeleteSecret(ctx, q, s.BindSecretID); err != nil {
			return err
		}
	}
	_, err = q.ExecContext(ctx, `DELETE FROM ldap_sign_in WHERE id=1`)
	return err
}

func SetUserDirectoryLogin(ctx context.Context, q Querier, userID, login string) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET idp_login=? WHERE id=? AND idp_subject<>''`, login, userID)
	return err
}

func DeleteLDAPSessions(ctx context.Context, q Querier) error {
	_, err := q.ExecContext(ctx, `DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE idp_tenant=?)`, LDAPIdentityTenant)
	return err
}

func RevokeLDAPMCPTokens(ctx context.Context, q Querier, now time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE mcp_tokens SET revoked_ms=?,revoked_reason='account' WHERE revoked_ms IS NULL
		AND user_id IN (SELECT id FROM users WHERE idp_tenant=?)`, Ms(now), LDAPIdentityTenant)
	return err
}
