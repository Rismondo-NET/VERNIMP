package store

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
)

// Validate all identities in the same snapshot as the policy. Only a
// configured, active Entra tenant can supply external identities. A saved
// role is historical data, never a substitute for verified claims.
func migrationAccounts(ctx context.Context, tx *sql.Tx) bool {
	if !inactiveCheck(ctx, tx, splitLocalInput+splitSAMLLocalPart+splitLocalRules, splitLocalVerifierPrefix) {
		return false
	}
	if inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.sign_in_settings) AND NOT EXISTS(SELECT 1 FROM main.ldap_sign_in)`) {
		return inactiveCheck(ctx, tx, splitLocalUsers, splitLocalVerifierPrefix)
	}
	var d SplitDirectoryInventory
	if !d.readDirectorySettings(ctx, tx) || !d.readDirectoryAccounts(ctx, tx, identitysource.Directory) ||
		d.Unresolved.LDAPSettings || d.LDAPUsers != 0 || d.OtherEntraUsers != 0 || d.LDAPTeamSources != 0 || d.VerifiedLDAPGroups != 0 ||
		d.Unresolved.PendingKeyRefs != 0 || d.Unresolved.PendingOIDCCertificate {
		return false
	}
	switch d.Mode {
	case SplitDirectoryAbsent:
		return d.MatchingEntraUsers == 0 && d.EntraTeamSources == 0 && d.VerifiedEntraGroups == 0
	case SplitDirectorySAMLActive:
		if d.Unresolved.IncompleteSAML || d.Unresolved.CurrentKeyRefs != 0 || d.Unresolved.OIDCCertificate || d.Unresolved.OIDCClient {
			return false
		}
	case SplitDirectoryOIDCActive:
		if !d.TenantConfigured || !d.Unresolved.OIDCClient || !d.Unresolved.OIDCCertificate || d.Unresolved.CurrentKeyRefs != 1 ||
			d.SAMLEntityPresent || d.SAMLSigningCertPresent {
			return false
		}
	default:
		return false
	}
	return inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.users WHERE idp_subject<>'' AND
 (username IS NOT '`+identitysource.Directory+`:'||idp_tenant||':'||idp_subject OR typeof(display_name)<>'text' OR instr(display_name,char(0))<>0
 OR typeof(created_ms)<>'integer')) AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows WHERE state NOT IN ('used','failed') AND NOT (state='confirmed' AND purpose='test'))
 AND NOT EXISTS(SELECT 1 FROM main.platform_verified_groups g LEFT JOIN main.users u ON u.id=g.user_id
 WHERE g.source<>'`+identitysource.Directory+`' OR u.id IS NULL OR u.idp_subject='')`)
}

// StageMigrationUsers copies identities but never cached authorization.
func StageMigrationUsers(ctx context.Context, source, target *sql.Tx) error {
	if err := stageSplitUsers(ctx, source, target, true); err != nil {
		return err
	}
	rows, err := source.QueryContext(ctx, `SELECT id,username,role,disabled,created_ms,display_name,team_only,request_only,idp_tenant,idp_subject
 FROM main.users WHERE idp_subject<>'' ORDER BY id`)
	if err != nil {
		return ErrConflict
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, role, display, tenant, subject string
		var disabled, team, request int
		var created int64
		if rows.Scan(&id, &name, &role, &disabled, &created, &display, &team, &request, &tenant, &subject) != nil ||
			platformChange(target.ExecContext(ctx, `INSERT OR ABORT INTO main.users(id,username,password_hash,role,disabled,created_ms,display_name,team_only,request_only,idp_tenant,idp_subject)
 VALUES(?,?,'',?,?,?,?,?,?,?,?)`, id, name, role, disabled, created, display, team, request, tenant, subject)) != nil {
			return ErrConflict
		}
	}
	if rows.Err() != nil || !sameSplitUsers(ctx, source, target, false) {
		return ErrConflict
	}
	return nil
}

// CheckAccountMigrationPlatform proves the exact grants again after staging
// and after activation. External users receive no static grants.
func CheckAccountMigrationPlatform(ctx context.Context, tx *sql.Tx, tenantID, adminID string) error {
	if ctx == nil || tx == nil || ctx.Err() != nil || !splitAdminID(tenantID, "tenant_") || !splitAdminID(adminID, "usr_") ||
		!migrationAccounts(ctx, tx) || !inactiveCheck(ctx, tx, accountProjection, tenantID, adminID) {
		return ErrConflict
	}
	cfg, err := GetSignInSettings(ctx, tx)
	if err == ErrNotFound && inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.tenant_role_mappings)`) {
		return nil
	}
	if err != nil || !inactiveCheck(ctx, tx, `SELECT EXISTS(SELECT 1 FROM main.audit_log WHERE seq=2 AND actor=? AND action='access.prepared'
 AND object_type='tenant' AND object_id=? AND outcome='ok' AND detail='{"directoryMigration":true}')`, adminID, tenantID) ||
		!splitEntraMappings(ctx, tx, tenantID, identitysource.Directory, cfg.Roles, true) {
		return ErrConflict
	}
	return nil
}

// The policy, accounts and grants have already been checked in this snapshot.
// Verification caches are discarded with sessions, never copied as grants.
func migrationCounts(ctx context.Context, tx *sql.Tx, counts map[string]int, platform bool) bool {
	var settings, credentials, flows, verified, teams, mappings int
	if tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM main.sign_in_settings),
 (SELECT count(*) FROM main.sign_in_settings WHERE secret_id<>''),(SELECT count(*) FROM main.sign_in_flows),
 (SELECT count(*) FROM main.platform_verified_groups),(SELECT count(*) FROM main.verified_team_groups),
 (SELECT count(*) FROM main.tenant_role_mappings)`).Scan(&settings, &credentials, &flows, &verified, &teams, &mappings) != nil {
		return false
	}
	counts["secrets"] = 3 + credentials
	counts["sign_in_settings"] = settings
	if platform {
		counts["tenant_role_mappings"] = mappings
	} else if settings == 1 {
		counts["sign_in_flows"], counts["platform_verified_groups"], counts["verified_team_groups"] = flows, verified, teams
	}
	return true
}

const accountProjection = `WITH expected(user_id,target,tenant_id,role) AS (
 SELECT id,?1,?1,CASE WHEN request_only=1 THEN 'requester' WHEN team_only=1 THEN 'scoped' ELSE role END
 FROM main.users WHERE retired=0 AND idp_subject=''
 UNION ALL SELECT id,'platform',NULL,'admin' FROM main.users WHERE idp_subject='' AND retired=0 AND disabled=0 AND role='admin'
)
SELECT EXISTS(SELECT 1 FROM expected WHERE target='platform')
 AND (EXISTS(SELECT 1 FROM expected WHERE user_id=?2 AND target='platform')
 OR EXISTS(SELECT 1 FROM main.users u JOIN main.sign_in_settings s ON s.active=1 AND s.tenant_id=u.idp_tenant
 WHERE u.id=?2 AND u.idp_subject<>'' AND u.role='admin' AND u.disabled=0 AND u.retired=0 AND u.team_only=0 AND u.request_only=0))
 AND NOT EXISTS(SELECT 1 FROM main.users WHERE directory_verified_ms IS NOT NULL)
 AND ` + splitGrantChecks
