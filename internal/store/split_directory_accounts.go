package store

import (
	"context"
	"database/sql"
)

func (d *SplitDirectoryInventory) readDirectoryAccounts(ctx context.Context, tx *sql.Tx, directorySource string) bool {
	if !inactiveCheck(ctx, tx, splitDirectoryIdentifiers, LDAPIdentityTenant, directorySource) {
		return false
	}
	admins, err := CountLocalAdmins(ctx, tx)
	if err != nil {
		return false
	}
	d.EnabledLocalAdmins = int64(admins)
	r := &d.EntraRoles
	if tx.QueryRowContext(ctx, splitDirectoryUsers, LDAPIdentityTenant).Scan(&d.LocalUsers, &d.RetiredUsers,
		&d.MatchingEntraUsers, &d.OtherEntraUsers, &d.LDAPUsers, &d.DisabledExternalUsers, &d.DirectoryVerifications,
		&r.Admin, &r.Operator, &r.Viewer, &r.Scoped, &r.Requester) != nil {
		return false
	}
	return tx.QueryRowContext(ctx, splitDirectoryTeams, LDAPIdentityTenant, directorySource).Scan(
		&d.LocalTeamSources, &d.EntraTeamSources, &d.LDAPTeamSources, &d.Unresolved.UnboundEntraTeamSources,
		&d.VerifiedEntraGroups, &d.VerifiedLDAPGroups, &d.Unresolved.UnmappedVerifiedGroups) == nil
}

// Check identity shapes in SQLite. Do not materialize a user, login, verifier,
// team principal or cached group in Go to decide whether it can be counted.
const splitDirectoryIdentifiers = `WITH ids(v) AS (
	SELECT tenant_id FROM main.sign_in_settings WHERE tenant_id<>''
	UNION ALL SELECT idp_tenant FROM main.users WHERE idp_subject<>'' AND idp_tenant<>?1
	UNION ALL SELECT idp_subject FROM main.users WHERE idp_subject<>'' AND idp_tenant<>?1
	UNION ALL SELECT principal FROM main.team_member_sources WHERE source=?2
	UNION ALL SELECT principal FROM main.verified_team_groups WHERE source=?2
)
SELECT count(*)=count(*) FILTER (WHERE typeof(v)='text' AND instr(v,char(0))=0
	AND v GLOB '????????-????-????-????-????????????' AND length(replace(v,'-',''))=32
	AND replace(v,'-','') NOT GLOB '*[^0-9a-f]*' AND trim(replace(v,'-',''),'0')<>'') FROM ids`

// Count stored Entra roles across all tenants (including disabled accounts),
// not just the currently configured tenant. They are not static memberships.
const splitDirectoryUsers = `WITH accounts AS (SELECT id,idp_tenant,idp_subject,idp_login,password_hash,
	role,disabled,retired,team_only,request_only,directory_verified_ms,
	idp_subject<>'' AND idp_tenant<>?1 AS federated,
	EXISTS(SELECT 1 FROM main.sign_in_settings s WHERE s.tenant_id=u.idp_tenant COLLATE BINARY) AS matched
	FROM main.users u)
SELECT count(*) FILTER (WHERE idp_subject=''), count(*) FILTER (WHERE retired=1),
	count(*) FILTER (WHERE federated AND matched), count(*) FILTER (WHERE federated AND NOT matched),
	count(*) FILTER (WHERE idp_tenant=?1), count(*) FILTER (WHERE idp_subject<>'' AND disabled=1),
	count(*) FILTER (WHERE directory_verified_ms IS NOT NULL),
	count(*) FILTER (WHERE federated AND role='admin'), count(*) FILTER (WHERE federated AND role='operator'),
	count(*) FILTER (WHERE federated AND role='viewer' AND team_only=0 AND request_only=0),
	count(*) FILTER (WHERE federated AND team_only=1), count(*) FILTER (WHERE federated AND request_only=1)
FROM accounts HAVING count(*)=count(DISTINCT id COLLATE BINARY)
	AND NOT EXISTS(SELECT 1 FROM main.users WHERE idp_subject<>'' GROUP BY idp_tenant,idp_subject HAVING count(*)>1)
	AND count(*)=count(*) FILTER (WHERE typeof(id)='text' AND id<>'' AND id=trim(id) AND instr(id,char(0))=0
	AND typeof(idp_subject)='text' AND typeof(idp_tenant)='text' AND typeof(idp_login)='text'
	AND instr(idp_subject,char(0))=0 AND instr(idp_login,char(0))=0 AND typeof(password_hash)='text'
	AND role COLLATE BINARY IN ('viewer','operator','admin') AND typeof(disabled)='integer' AND disabled IN (0,1)
	AND typeof(retired)='integer' AND retired IN (0,1) AND typeof(team_only)='integer' AND team_only IN (0,1)
	AND typeof(request_only)='integer' AND request_only IN (0,1)
	AND (team_only+request_only=0 OR (team_only+request_only=1 AND role='viewer'))
	AND ((idp_subject='' AND idp_tenant='' AND idp_login='' AND directory_verified_ms IS NULL
		AND ((retired=1 AND disabled=1 AND password_hash='') OR (retired=0 AND password_hash<>'')))
	OR (idp_subject<>'' AND idp_tenant<>'' AND retired=0 AND password_hash=''
		AND (directory_verified_ms IS NULL OR typeof(directory_verified_ms)='integer')
		AND (idp_tenant=?1 OR idp_login=''))))`

// A cached verification can outlive its team mapping. Count it once even if
// several teams reference the group. A local principal is a user ID, not a DN.
const splitDirectoryTeams = `WITH sources AS (SELECT * FROM main.team_member_sources),
verified AS (SELECT * FROM main.verified_team_groups)
SELECT count(*) FILTER (WHERE source='local'), count(*) FILTER (WHERE source=?2),
	count(*) FILTER (WHERE source=?1), count(*) FILTER (WHERE source=?2 AND NOT EXISTS(
		SELECT 1 FROM main.sign_in_settings WHERE tenant_id<>'')),
	(SELECT count(*) FROM verified WHERE source=?2), (SELECT count(*) FROM verified WHERE source=?1),
	(SELECT count(*) FROM verified v WHERE NOT EXISTS(SELECT 1 FROM sources s WHERE s.source=v.source AND s.principal=v.principal))
FROM sources m HAVING count(*)=count(*) FILTER (WHERE source COLLATE BINARY IN ('local',?2,?1)
	AND typeof(principal)='text' AND principal<>'' AND instr(principal,char(0))=0 AND principal=trim(principal)
	AND access COLLATE BINARY IN ('read','manage') AND EXISTS(SELECT 1 FROM main.teams t WHERE t.id=m.team_id COLLATE BINARY)
	AND (source<>'local' OR EXISTS(SELECT 1 FROM main.users u WHERE u.id=m.principal COLLATE BINARY AND u.idp_subject='')))
	AND NOT EXISTS(SELECT 1 FROM sources GROUP BY team_id,source,principal HAVING count(*)>1)
	AND NOT EXISTS(SELECT 1 FROM verified GROUP BY user_id,source,principal HAVING count(*)>1)
	AND (SELECT count(*) FROM verified)=(SELECT count(*) FROM verified v WHERE v.source COLLATE BINARY IN (?2,?1)
		AND typeof(v.principal)='text' AND v.principal<>'' AND instr(v.principal,char(0))=0 AND v.principal=trim(v.principal)
		AND EXISTS(SELECT 1 FROM main.users u WHERE u.id=v.user_id COLLATE BINARY AND u.idp_subject<>''
			AND (u.idp_tenant=?1)=(v.source=?1)))`
