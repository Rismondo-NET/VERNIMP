package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const platformSAMLRegistered = "directory.saml_platform_registered"

func platformSAMLName(tenant, subject string) string {
	return "platform-saml:" + tenant + ":" + subject
}

// IsSplitSAMLUser identifies a restricted dispatch class only. It never
// grants rights. The authenticated registration and current assignment must
// have been checked inside the platform transaction.
func IsSplitSAMLUser(u store.User) bool {
	return samlInternalID(u.ID, "usr_") && entraid.ValidID(u.IDPTenant) && entraid.ValidID(u.IDPSubject) &&
		u.Username == platformSAMLName(u.IDPTenant, u.IDPSubject) && u.PasswordHash == "" && u.IDPLogin == "" && !u.Disabled && !u.Retired
}

type platformSAMLGrant struct {
	target      string
	role        authz.Role
	fingerprint string
}

// Persist only a commitment in the journal. In particular do not put names,
// subject, group identifiers or a copy of the assertion into audit detail.
func platformSAMLIdentity(instance string, u store.User) string {
	return digest(instance + ":" + u.Username)
}

func platformSAMLEvent(instance string, u store.User, g platformSAMLGrant) audit.Event {
	return audit.Event{Actor: "system", Action: platformSAMLRegistered, ObjectType: "user", ObjectID: u.ID, Outcome: audit.OutcomeOK,
		Detail: map[string]any{"identityHash": platformSAMLIdentity(instance, u), "createdMs": store.Ms(u.Created), "grantHash": g.fingerprint}}
}

// Require one direct match. In particular never collapse two matching rows
// to the same effective role or infer a platform grant from a tenant admin.
func platformSAMLAssignment(ctx context.Context, q store.Querier, cfg store.SignInSettings, claims []store.DirectoryClaim) (platformSAMLGrant, error) {
	var none platformSAMLGrant
	if len(claims) == 0 || len(claims) > 150 || !cfg.Active || cfg.Protocol != store.SignInProtocolSAML {
		return none, store.ErrConflict
	}
	groups := make([]string, 0, len(claims))
	for _, c := range claims {
		if !validSAMLFact(c) || c.Kind != "group" || c.Value != strings.ToLower(c.Value) {
			return none, store.ErrConflict
		}
		groups = append(groups, c.Value)
	}
	slices.Sort(groups)
	if len(slices.Compact(groups)) != len(claims) {
		return none, store.ErrConflict
	}
	if cfg.Roles == nil || cfg.Roles.AppRoles || !cfg.Roles.GroupMapping {
		return none, store.ErrConflict
	}
	policy := make(map[string]string, len(cfg.Roles.Groups))
	for _, g := range cfg.Roles.Groups {
		if policy[g.Group] != "" || g.Role == "" {
			return none, store.ErrConflict
		}
		policy[g.Group] = g.Role
	}
	const clean = `SELECT NOT EXISTS(SELECT 1 FROM main.tenant_role_mappings WHERE tenant_id IS NOT nullif(target,'platform')
	 OR typeof(target)<>'text' OR typeof(source)<>'text' OR typeof(kind)<>'text' OR typeof(value)<>'text'
	 OR typeof(role)<>'text' OR typeof(created_ms)<>'integer')`
	var ok bool
	if q.QueryRowContext(ctx, clean).Scan(&ok) != nil || !ok {
		return none, store.ErrConflict
	}
	rows, err := store.AllRoleMappings(ctx, q)
	if err != nil || len(rows) != len(policy) {
		return none, store.ErrConflict
	}
	var match store.TenantRoleMapping
	for _, m := range rows {
		if !validSAMLFact(m.DirectoryClaim) || m.Kind != "group" || m.Value != strings.ToLower(m.Value) || policy[m.Value] != m.Role ||
			(m.Target == store.PlatformTarget && m.Role != string(authz.Admin)) || (m.Target != store.PlatformTarget && m.Role != string(authz.Viewer)) {
			return none, store.ErrConflict
		}
		delete(policy, m.Value)
		if !slices.Contains(groups, m.Value) {
			continue
		}
		if match.Target != "" || m.Target == "" {
			return none, store.ErrConflict
		}
		match = m
	}
	var generation int
	if match.Target == "" {
		return none, store.ErrConflict
	}
	if match.Target != store.PlatformTarget {
		tenant, err := store.GetTenant(ctx, q, match.Target)
		if err != nil || tenant.Generation < 1 || (tenant.State != "active" && tenant.State != "suspended") {
			return none, store.ErrConflict
		}
		generation = tenant.Generation
	}
	// The entire group set is frozen, even if an extra group does not yet
	// have a mapping. A newly added mapping must not elevate an old session.
	// A replacement signing certificate may establish the same authority
	// after the administrator has invalidated all sessions and snapshots.
	// The exchange itself pins the complete current credential and version.
	body, err := json.Marshal([]any{cfg.TenantID, cfg.SAMLEntityID, groups, match.Value, match.Target, match.Role, generation})
	if err != nil {
		return none, store.ErrConflict
	}
	return platformSAMLGrant{match.Target, authz.Role(match.Role), digest(string(body))}, nil
}

// Anchor authentication is done by the writer before this lookup. Count
// competing identity keys even when SQLite would hide them behind a BLOB.
func platformSAMLRegistration(ctx context.Context, q store.Querier, instance string, u store.User, newUser bool) (string, error) {
	const lookup = `SELECT count(*),coalesce(max(object_id),''),coalesce(max(json_extract(detail,'$.grantHash')),''),
 coalesce(max(detail),'') FROM main.audit_log WHERE CAST(action AS TEXT)=?1
 AND (CAST(object_id AS TEXT)=?2 OR json_extract(detail,'$.identityHash')=?3)
 HAVING count(*)=0 OR min(action=?1 AND actor='system' AND object_type='user' AND outcome='ok' AND typeof(detail)='text')=1`
	var n int
	var owner, grant, detail string
	if q.QueryRowContext(ctx, lookup, platformSAMLRegistered, u.ID, platformSAMLIdentity(instance, u)).Scan(&n, &owner, &grant, &detail) != nil {
		return "", store.ErrConflict
	}
	if newUser && n == 0 {
		return "", nil
	}
	expected, err := json.Marshal(platformSAMLEvent(instance, u, platformSAMLGrant{fingerprint: grant}).Detail)
	if err != nil || newUser || n != 1 || owner != u.ID || len(grant) != 64 || strings.Trim(grant, "0123456789abcdef") != "" || string(expected) != detail {
		return "", store.ErrConflict
	}
	return grant, nil
}

func (e *verifiedSplitEntry) platformAccount(ctx context.Context, tx *sql.Tx) (store.User, string, error) {
	who := e.x.who
	u, err := store.GetUserByIdentity(ctx, tx, who.Tenant, who.Subject)
	fresh := err == store.ErrNotFound
	if fresh {
		u = samlGuestUser(who, store.NewID("usr"), string(authz.Viewer))
		u.Username = platformSAMLName(who.Tenant, who.Subject)
	} else if err != nil {
		return store.User{}, "", store.ErrConflict
	}
	const query = `SELECT count(*) FROM main.users WHERE CAST(id AS TEXT)=?1 OR CAST(username AS TEXT) COLLATE NOCASE IN (?2,?3)
 OR (CAST(idp_tenant AS TEXT) COLLATE NOCASE=?4 AND CAST(idp_subject AS TEXT) COLLATE NOCASE=?5)`
	var n int
	if !samlInternalID(u.ID, "usr_") || u.Username != platformSAMLName(who.Tenant, who.Subject) || u.IDPTenant != who.Tenant || u.IDPSubject != who.Subject ||
		tx.QueryRowContext(ctx, query, u.ID, u.Username, SourceDirectory+":"+who.Tenant+":"+who.Subject, who.Tenant, who.Subject).Scan(&n) != nil ||
		(fresh && n != 0) || (!fresh && n != 1) {
		return store.User{}, "", store.ErrConflict
	}
	pin, err := platformSAMLRegistration(ctx, tx, e.instance, u, fresh)
	return u, pin, err
}

func cleanPlatformSAMLAccount(ctx context.Context, q store.Querier, u store.User) bool {
	const query = `SELECT EXISTS(SELECT 1 FROM main.users WHERE id=?1 AND username=?2 AND role='viewer'
 AND disabled=0 AND retired=0 AND team_only=0 AND request_only=0 AND password_hash='' AND idp_login=''
 AND directory_verified_ms IS NULL AND typeof(created_ms)='integer' AND typeof(display_name)='text'
 AND typeof(idp_tenant)='text' AND typeof(idp_subject)='text')
 AND (SELECT count(*) FROM main.users WHERE CAST(id AS TEXT)=?1 OR CAST(username AS TEXT) COLLATE NOCASE IN (?2,?3)
 OR (CAST(idp_tenant AS TEXT) COLLATE NOCASE=?4 AND CAST(idp_subject AS TEXT) COLLATE NOCASE=?5))=1
 AND NOT EXISTS(SELECT 1 FROM main.tenant_members WHERE CAST(user_id AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM main.audit_log WHERE CAST(object_id AS TEXT)=?1
  AND action='session.sign_in' AND object_type='user' AND outcome='denied')
 AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups WHERE CAST(user_id AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM main.team_member_sources WHERE CAST(principal AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM main.approvals WHERE CAST(created_by AS TEXT)=?1 OR CAST(used_by AS TEXT)=?1
 OR CAST(revoked_by AS TEXT)=?1 OR instr(CAST(objects AS TEXT),?1)<>0)
 AND NOT EXISTS(SELECT 1 FROM main.mcp_tokens WHERE CAST(user_id AS TEXT)=?1 OR CAST(created_by AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows WHERE CAST(user_id AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM main.platform_verified_groups WHERE CAST(user_id AS TEXT)=?1 AND
 (typeof(user_id)<>'text' OR typeof(source)<>'text' OR typeof(kind)<>'text' OR typeof(value)<>'text' OR typeof(verified_ms)<>'integer'))`
	var ok bool
	return IsSplitSAMLUser(u) && u.Role == string(authz.Viewer) && store.Ms(u.Created) > 0 &&
		q.QueryRowContext(ctx, query, u.ID, u.Username, SourceDirectory+":"+u.IDPTenant+":"+u.IDPSubject, u.IDPTenant, u.IDPSubject).Scan(&ok) == nil && ok
}

// A changed username must not let a registered platform account fall back
// to handling for an unrelated directory identity.
func platformSAMLSessionAllowed(ctx context.Context, q store.Querier, u store.User) bool {
	if strings.HasPrefix(u.Username, "platform-saml:") {
		return currentPlatformSAML(ctx, q, u)
	}
	if !u.External() {
		return true
	}
	var known bool
	return q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log WHERE action=? AND object_id=?)`,
		platformSAMLRegistered, u.ID).Scan(&known) == nil && !known
}

// Recheck on authentication, switch and registry writes. The platform role
// column is always the minimal viewer placeholder, including for an admin.
func currentPlatformSAML(ctx context.Context, q store.Querier, u store.User) bool {
	if !cleanPlatformSAMLAccount(ctx, q, u) {
		return false
	}
	id, _, err := store.GetInstance(ctx, q)
	if err != nil {
		return false
	}
	pin, err := platformSAMLRegistration(ctx, q, id, u, false)
	if err != nil {
		return false
	}
	cfg, err := signInSettings(ctx, q)
	if err != nil || cfg.TenantID != u.IDPTenant {
		return false
	}
	rows, err := store.ListPlatformVerifiedGroups(ctx, q, u.ID)
	if err != nil {
		return false
	}
	claims := make([]store.DirectoryClaim, len(rows))
	for i, r := range rows {
		if !r.Verified.Equal(rows[0].Verified) || r.Verified.Before(u.Created) || r.Verified.Before(cfg.Updated) {
			return false
		}
		claims[i] = r.DirectoryClaim
	}
	grant, err := platformSAMLAssignment(ctx, q, cfg, claims)
	return err == nil && grant.fingerprint == pin
}

// Only a fresh signed callback matching the exact immutable registration
// may rebuild an erased snapshot. Never use this for authentication from
// an existing cookie, a denied account or overlapping retained authority.
func (e *verifiedSplitEntry) afterPlatformRotation(ctx context.Context, tx *sql.Tx, u store.User) bool {
	var clean bool
	const empty = `SELECT NOT EXISTS(SELECT 1 FROM main.platform_verified_groups WHERE CAST(user_id AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM main.sessions WHERE CAST(user_id AS TEXT)=?1)
 AND EXISTS(SELECT 1 FROM main.audit_log WHERE action='session.sign_in' AND outcome='ok' AND object_id=?1)
 AND EXISTS(SELECT 1 FROM main.audit_log WHERE action='directory.saml_platform_configured' AND object_type='platform' AND outcome='ok'
 AND json_extract(detail,'$.version')=?2 AND json_extract(detail,'$.active')=1
 AND seq>(SELECT max(seq) FROM main.audit_log WHERE action='session.sign_in' AND outcome='ok' AND object_id=?1))`
	return !e.x.flow.Created.Before(e.x.cfg.Updated) && cleanPlatformSAMLAccount(ctx, tx, u) &&
		tx.QueryRowContext(ctx, empty, u.ID, e.x.cfg.Version).Scan(&clean) == nil && clean
}
