package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
)

// CheckSplitAccess verifies a local-only PrepareMigrationAccess projection in
// two caller-owned read-only snapshots. The caller binds the IDs to the approved
// action and verifies files, schemas and audit chains. This grants no access.
func CheckSplitAccess(ctx context.Context, source, target *sql.Tx, tenantID, administratorID string) error {
	installation, err := splitUsersSource(ctx, source)
	if err != nil {
		return ErrConflict
	}
	return checkSplitAccessTarget(ctx, source, target, installation, tenantID, administratorID)
}

// Both callers validate the combined source in its own transaction mode first.
// Only a read-only platform snapshot may supply the reference for the writer.
func checkSplitAccessTarget(ctx context.Context, source, target *sql.Tx, installation, tenantID, administratorID string) error {
	if source == target || tenantID == "" || administratorID == "" ||
		!splitSourceReady(ctx, target, "tenant_members", SplitNewPlatform) {
		return ErrConflict
	}
	if id, ok := splitUsersInstance(ctx, target, "platform", 1); !ok || id != installation {
		return ErrConflict
	}
	if !sameSplitUsers(ctx, source, target, false) {
		return ErrConflict
	}
	if inactiveCheck(ctx, target, `SELECT EXISTS(SELECT 1 FROM main.audit_log WHERE seq=2 AND actor=? AND action='access.prepared' AND object_id=?)`, administratorID, tenantID) {
		var current splitMigrationDirectory
		defer current.clear()
		if !current.read(ctx, source) || !sameMigrationDirectory(ctx, &current, target) {
			return ErrConflict
		}
		return CheckAccountMigrationPlatform(ctx, target, tenantID, administratorID)
	}
	var exact bool
	if err := target.QueryRowContext(ctx, splitAccessProjection, tenantID, administratorID).Scan(&exact); err != nil || !exact || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Stream the same ordered projection from each main database. Do not filter
// unexpected identities out of either result or materialize a list of verifiers.
func sameSplitUsers(ctx context.Context, source, target *sql.Tx, projected bool) bool {
	const full = splitUserComparison + ` ORDER BY id COLLATE BINARY`
	reference := full
	if projected {
		// After projection compare the source bytes against an empty value,
		// without fetching the already matched platform verifier a second time.
		reference = splitUserFields + `zeroblob(0) FROM main.users ORDER BY id COLLATE BINARY`
	}
	return inactiveCheck(ctx, target, `SELECT NOT EXISTS(SELECT 1 FROM main.users WHERE directory_verified_ms IS NOT NULL)`) && compareSplitUserRows(ctx, source, target, full, reference)
}

const splitUserFields = `SELECT id,username,role,disabled,created_ms,display_name,team_only,request_only,retired,
	typeof(id)='text' AND typeof(username)='text' AND typeof(display_name)='text'
	AND typeof(role)='text' AND typeof(created_ms)='integer' AND typeof(password_hash)='text'
	AND typeof(disabled)='integer' AND typeof(retired)='integer'
	AND typeof(team_only)='integer' AND typeof(request_only)='integer'
	AND typeof(idp_tenant)='text' AND typeof(idp_subject)='text' AND typeof(idp_login)='text' AND (idp_login='' OR idp_tenant='` + LDAPIdentityTenant + `') AND (directory_verified_ms IS NULL OR idp_subject<>''),
 idp_tenant,idp_subject,idp_login, `
const splitUserComparison = splitUserFields + `CAST(password_hash AS BLOB) FROM main.users`

func compareSplitUserRows(ctx context.Context, source, target *sql.Tx, full, reference string) bool {
	from, err := source.QueryContext(ctx, full)
	if err != nil {
		return false
	}
	defer from.Close()
	to, err := target.QueryContext(ctx, reference)
	if err != nil {
		return false
	}
	defer to.Close()
	for from.Next() {
		if !to.Next() || !sameSplitUser(from, to) {
			return false
		}
	}
	return from.Err() == nil && !to.Next() && to.Err() == nil
}

func sameSplitUser(from, to *sql.Rows) bool {
	type identity struct {
		id, username, role, display      string
		disabled, team, request, retired int
		created                          int64
		valid                            bool
		tenant, subject, login           string
	}
	scan := func(rows *sql.Rows, u *identity, verifier *[]byte) error {
		return rows.Scan(&u.id, &u.username, &u.role, &u.disabled, &u.created, &u.display,
			&u.team, &u.request, &u.retired, &u.valid, &u.tenant, &u.subject, &u.login, verifier)
	}
	var a, b identity
	var left, right []byte
	defer func() {
		clear(left)
		clear(right)
	}()
	return scan(from, &a, &left) == nil && scan(to, &b, &right) == nil && a.valid && a == b &&
		subtle.ConstantTimeCompare(left, right) == 1
}

// The target users have already been matched exactly to the combined snapshot.
// Disabled users retain their default role, retired users get none. Require all
// expected grants AND equal cardinality so extras (including orphans) fail too.
// Directory mappings need their own proof; none are part of a local projection.
const splitAccessProjection = `WITH expected(user_id,target,tenant_id,role) AS (
	SELECT id,?1,?1,CASE WHEN request_only=1 THEN 'requester' WHEN team_only=1 THEN 'scoped' ELSE role END
	FROM main.users WHERE retired=0
	UNION ALL SELECT ?2,'platform',NULL,'admin'
)
SELECT NOT EXISTS(SELECT 1 FROM main.tenant_role_mappings)
 AND NOT EXISTS(SELECT 1 FROM main.users WHERE idp_subject<>'') AND ` + splitGrantChecks
const splitGrantChecks = `(SELECT count(*) FROM main.tenants)=1
	AND EXISTS(SELECT 1 FROM main.tenants WHERE id=?1 AND instr(id,char(0))=0 AND lower(id)<>'platform'
		AND is_default=1 AND state='active' AND generation=1)
	AND EXISTS(SELECT 1 FROM main.users WHERE id=?2 AND role='admin' AND disabled=0 AND retired=0
		AND team_only=0 AND request_only=0)
	AND (SELECT count(*) FROM main.tenant_members)=(SELECT count(*) FROM expected)
	AND NOT EXISTS(SELECT user_id,target,tenant_id,role FROM expected
		EXCEPT SELECT user_id,target,tenant_id,role FROM main.tenant_members)
	AND NOT EXISTS(SELECT 1 FROM main.platform_verified_groups)
	AND NOT EXISTS(SELECT 1 FROM main.team_member_sources)
	AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups)
	AND NOT EXISTS(SELECT 1 FROM main.sessions)
	AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows)
	AND NOT EXISTS(SELECT 1 FROM main.bootstrap)
	AND NOT EXISTS(SELECT 1 FROM main.approvals)
	AND NOT EXISTS(SELECT 1 FROM main.split_attempts)
	AND NOT EXISTS(SELECT 1 FROM main.mcp_tokens)`
