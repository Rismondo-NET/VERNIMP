package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"strings"
	"time"
)

// LDAPIdentityTenant is outside the GUID namespace used by Microsoft. It is
// the realm of the installation's directory.
const LDAPIdentityTenant = "ldap"

// tenantRealm starts the realm of every directory that belongs to a tenant.
const tenantRealm = LDAPIdentityTenant + ":"

// LDAPSignIn is the installation's directory or, with a TenantID, the
// directory of that tenant only.
type LDAPSignIn struct {
	// TenantID and DirectoryID are empty for the installation's directory.
	TenantID, DirectoryID string
	Version               int64
	Config, BindSecretID  string
	Active                bool
	SessionMinutes        int
	Tested                time.Time
}

// Realm is the idp_tenant of the accounts of this directory. Equal names or
// object IDs in two directories are two accounts, because the realms differ.
func (s LDAPSignIn) Realm() string {
	if s.TenantID == "" {
		return LDAPIdentityTenant
	}
	return tenantRealm + s.DirectoryID
}

// IsLDAPRealm reports whether an idp_tenant is a directory of either kind.
func IsLDAPRealm(realm string) bool {
	return realm == LDAPIdentityTenant || strings.HasPrefix(realm, tenantRealm)
}

// TenantDirectoryID returns the directory of a tenant that a realm names, or
// false for the installation's directory and every other provider.
func TenantDirectoryID(realm string) (string, bool) { return strings.CutPrefix(realm, tenantRealm) }

// NewDirectoryID is short enough to type. It selects a directory at sign-in
// and proves nothing. 60 random bits cannot be found by trying.
func NewDirectoryID() string {
	const letters = "23456789abcdefghjkmnpqrstuvwxyz0" // 32, without 1, i, l and o
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("store: no randomness: " + err.Error())
	}
	out := make([]byte, 0, len(b)+2)
	for i, v := range b {
		if i > 0 && i%4 == 0 {
			out = append(out, '-')
		}
		out = append(out, letters[v&31])
	}
	return string(out)
}

const ldapColumns = `version,config,bind_secret_id,active,session_minutes,tested_ms`

func getLDAP(ctx context.Context, q Querier, query string, args ...any) (LDAPSignIn, error) {
	var s LDAPSignIn
	var tested sql.NullInt64
	err := q.QueryRowContext(ctx, query, args...).
		Scan(&s.TenantID, &s.DirectoryID, &s.Version, &s.Config, &s.BindSecretID, &s.Active, &s.SessionMinutes, &tested)
	if tested.Valid {
		s.Tested = T(tested.Int64)
	}
	return s, notFound(err)
}

func GetLDAPSignIn(ctx context.Context, q Querier) (LDAPSignIn, error) {
	return getLDAP(ctx, q, `SELECT '','',`+ldapColumns+` FROM ldap_sign_in WHERE id=1`)
}

// GetTenantLDAPSignIn reads the directory of one tenant.
func GetTenantLDAPSignIn(ctx context.Context, q Querier, tenant string) (LDAPSignIn, error) {
	return getLDAP(ctx, q, `SELECT tenant_id,directory_id,`+ldapColumns+` FROM tenant_ldap_sign_in WHERE tenant_id=?`, tenant)
}

// LDAPSignInOf reads the directory that a realm names.
func LDAPSignInOf(ctx context.Context, q Querier, realm string) (LDAPSignIn, error) {
	id, own := TenantDirectoryID(realm)
	if own {
		return getLDAP(ctx, q, `SELECT tenant_id,directory_id,`+ldapColumns+` FROM tenant_ldap_sign_in WHERE directory_id=?`, id)
	}
	if realm != LDAPIdentityTenant {
		return LDAPSignIn{}, ErrNotFound
	}
	return GetLDAPSignIn(ctx, q)
}

// GetLDAPSessionPolicy says whether sessions of the directory of realm are
// valid at all, and for how long.
func GetLDAPSessionPolicy(ctx context.Context, q Querier, realm string) (bool, int, error) {
	s, err := LDAPSignInOf(ctx, q, realm)
	if err == ErrNotFound {
		return false, DefaultSessionMinutes, nil
	}
	return s.Active, s.SessionMinutes, err
}

func PutLDAPSignIn(ctx context.Context, q Querier, s LDAPSignIn) error {
	if s.TenantID != "" {
		return platformChange(q.ExecContext(ctx, `INSERT INTO tenant_ldap_sign_in(tenant_id,directory_id,`+ldapColumns+`)
			SELECT id,?,?,?,?,?,?,? FROM tenants WHERE id=? AND state<>'deleted' ON CONFLICT(tenant_id) DO UPDATE SET version=excluded.version,config=excluded.config,bind_secret_id=excluded.bind_secret_id,
				active=excluded.active,session_minutes=excluded.session_minutes,tested_ms=excluded.tested_ms WHERE directory_id=excluded.directory_id`,
			s.DirectoryID, s.Version, s.Config, s.BindSecretID, s.Active, s.SessionMinutes, NullMs(s.Tested), s.TenantID))
	}
	_, err := q.ExecContext(ctx, `INSERT INTO ldap_sign_in(id,`+ldapColumns+`)
		VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version,config=excluded.config,bind_secret_id=excluded.bind_secret_id,
			active=excluded.active,session_minutes=excluded.session_minutes,tested_ms=excluded.tested_ms`,
		s.Version, s.Config, s.BindSecretID, s.Active, s.SessionMinutes, NullMs(s.Tested))
	return err
}

// DeleteLDAPSignIn removes the configuration and its bind credential. Tenant
// is empty for the installation's directory.
func DeleteLDAPSignIn(ctx context.Context, q Querier, tenant string) error {
	s, err := GetLDAPSignIn(ctx, q)
	if tenant != "" {
		s, err = GetTenantLDAPSignIn(ctx, q, tenant)
	}
	if err != nil {
		return err
	}
	if s.BindSecretID != "" {
		if err := DeleteSecret(ctx, q, s.BindSecretID); err != nil {
			return err
		}
	}
	if tenant != "" {
		return platformChange(q.ExecContext(ctx, `DELETE FROM tenant_ldap_sign_in WHERE tenant_id=?`, tenant))
	}
	_, err = q.ExecContext(ctx, `DELETE FROM ldap_sign_in WHERE id=1`)
	return err
}

// ldapClaimPrefix starts the claims of a tenant's directory, in mappings and
// in verified groups, so that its groups never match those of another one.
func ldapClaimPrefix(realm string) string {
	if id, own := TenantDirectoryID(realm); own {
		return id + "/"
	}
	return ""
}

// LDAPGroupClaim names a group of the directory of realm by its object ID.
func LDAPGroupClaim(realm, id string) DirectoryClaim {
	return DirectoryClaim{Source: LDAPIdentityTenant, Kind: "group", Value: ldapClaimPrefix(realm) + id}
}

// RemoveLDAPMappings removes every role mapping of the directory of realm.
func RemoveLDAPMappings(ctx context.Context, tx *sql.Tx, realm string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM tenant_role_mappings WHERE source=? AND substr(value,1,instr(value,'/'))=?`, LDAPIdentityTenant, ldapClaimPrefix(realm))
	return err
}

// LDAPUsers lists the accounts of the directory of realm.
func LDAPUsers(ctx context.Context, q Querier, realm string) ([]string, error) {
	return platformList(ctx, q, func(r platformRow) (string, error) {
		var id string
		err := r.Scan(&id)
		return id, err
	}, `SELECT id FROM users WHERE idp_tenant=? AND idp_subject<>'' ORDER BY id`, realm)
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

// notLDAP selects the accounts of the Microsoft provider among all external ones.
const notLDAP = `idp_subject<>'' AND idp_tenant<>'` + LDAPIdentityTenant + `' AND substr(idp_tenant,1,5)<>'` + tenantRealm + `'`

// ClearMicrosoftVerification forgets when Microsoft last confirmed an account.
func ClearMicrosoftVerification(ctx context.Context, q Querier) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET directory_verified_ms=NULL WHERE `+notLDAP)
	return err
}
