package store

import (
	"context"
	"database/sql"
)

func splitSourceReady(ctx context.Context, source *sql.Tx, table string, want SplitDisposition) bool {
	if source == nil || ctx.Err() != nil {
		return false
	}
	if plan, ok := SplitTablePlan(table); !ok || plan != want {
		return false
	}
	var readOnly int
	return source.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) == nil && readOnly == 1
}

// CheckSplitUsers checks the read-only combined snapshot before reserving a
// destination. It returns no account data and does not authorize staging.
func CheckSplitUsers(ctx context.Context, source *sql.Tx) error {
	if CheckMigrationUsers(ctx, source) != nil || !inactiveCheck(ctx, source, splitLocalUsers, splitLocalVerifierPrefix) {
		return ErrConflict
	}
	return nil
}

// CheckMigrationUsers validates both local and configured Entra identities.
func CheckMigrationUsers(ctx context.Context, source *sql.Tx) error {
	_, err := splitUsersSource(ctx, source)
	return err
}

func splitUsersSource(ctx context.Context, source *sql.Tx) (string, error) {
	if !splitSourceReady(ctx, source, "users", SplitUsers) {
		return "", ErrConflict
	}
	installation, ok := splitUsersInstance(ctx, source, "combined", 0)
	if !ok || CheckSplitInventory(ctx, source) != nil {
		return "", ErrConflict
	}
	// Reject the entire snapshot rather than filtering unsupported identities
	// or normalizing ambiguous flags. Only the aggregate leaves SQLite.
	if !migrationAccounts(ctx, source) || ctx.Err() != nil {
		return "", ErrConflict
	}
	return installation, nil
}

// StageSplitUsers stages local identities only. The caller verifies and locks
// the combined snapshot, creates the private platform with the current schema,
// and must roll back the target transaction on any error. This neither commits
// nor grants access. Do not expose driver errors or account data on refusal.
func StageSplitUsers(ctx context.Context, source, target *sql.Tx) error {
	return stageSplitUsers(ctx, source, target, false)
}
func stageSplitUsers(ctx context.Context, source, target *sql.Tx, migration bool) error {
	if target == nil || source == target {
		return ErrConflict
	}
	installation, err := splitUsersSource(ctx, source)
	if err != nil {
		return err
	}
	if !migration && !inactiveCheck(ctx, source, splitLocalUsers, splitLocalVerifierPrefix) {
		return ErrConflict
	}
	if id, ok := splitUsersInstance(ctx, target, "platform", 1); !ok || id != installation {
		return ErrConflict
	}
	if CheckSplitInventory(ctx, target) != nil {
		return ErrConflict
	}
	var occupied bool
	if err := target.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.users)
		OR EXISTS(SELECT 1 FROM main.sessions) OR EXISTS(SELECT 1 FROM main.sign_in_flows)
		OR EXISTS(SELECT 1 FROM main.bootstrap) OR EXISTS(SELECT 1 FROM main.approvals)
		OR EXISTS(SELECT 1 FROM main.split_attempts)
		OR EXISTS(SELECT 1 FROM main.mcp_tokens) OR EXISTS(SELECT 1 FROM main.team_member_sources)
		OR EXISTS(SELECT 1 FROM main.verified_team_groups)
		OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')`).Scan(&occupied); err != nil || occupied {
		return ErrConflict
	}

	rows, err := source.QueryContext(ctx, splitLocalCopyFields+splitSAMLLocalOrder)
	if err != nil {
		return ErrConflict
	}
	return insertSplitLocalUsers(ctx, rows, target)
}

const splitLocalCopyFields = `SELECT id,username,CAST(password_hash AS BLOB),role,disabled,created_ms,
	display_name,team_only,request_only,retired FROM main.users`

// The caller has checked every selected row against the local rules in this
// same source snapshot. Keep verifier handling identical across both stages.
func insertSplitLocalUsers(ctx context.Context, rows *sql.Rows, target *sql.Tx) error {
	defer rows.Close()
	for rows.Next() {
		var id, username, role, display string
		var verifier []byte
		var created int64
		var disabled, team, request, retired int
		if err := rows.Scan(&id, &username, &verifier, &role, &disabled, &created, &display, &team, &request, &retired); err != nil {
			clear(verifier)
			return ErrConflict
		}
		// An empty BLOB can bind as NULL. Retired identities must instead
		// keep their explicit empty TEXT marker; never substitute it for a live verifier.
		if (len(verifier) == 0) != (retired == 1) {
			clear(verifier)
			return ErrConflict
		}
		result, err := target.ExecContext(ctx, `INSERT OR ABORT INTO main.users(
			id,username,password_hash,role,disabled,created_ms,display_name,team_only,request_only,retired,
			idp_tenant,idp_subject,idp_login,directory_verified_ms)
			VALUES(?,?,coalesce(CAST(? AS TEXT),''),?,?,?,?,?,?,?,'','','',NULL)`,
			id, username, verifier, role, disabled, created, display, team, request, retired)
		clear(verifier)
		if platformChange(result, err) != nil {
			return ErrConflict
		}
	}
	if rows.Err() != nil || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Installation identity, not the time the new file was created, binds the
// two roles. A new users column needs an explicit migration decision.
func splitUsersInstance(ctx context.Context, tx *sql.Tx, role string, preparing int) (string, bool) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT i.instance_id FROM main.instance i, main.database_role r
		WHERE i.id=1 AND typeof(i.instance_id)='text' AND i.instance_id=trim(i.instance_id)
		AND instr(i.instance_id,char(0))=0 AND r.singleton=1 AND r.role=? AND r.preparing=?
		AND r.tenant_id IS NULL AND r.platform_instance_id IS NULL
		AND (SELECT count(*) FROM pragma_table_xinfo('users','main'))=14`, role, preparing).Scan(&id)
	return id, err == nil && id != ""
}

// Match the local username and current verifier shape accepted by split
// preflight. A retired account has no verifier and must remain disabled.
// Scoped and requester roles are stored as viewer plus exactly one flag.
const splitLocalVerifierPrefix = "$argon2id$v=19$m=65536,t=2,p=4$"

// The ordinary gates always check every row, without a directory exception.
const splitLocalUsers = splitLocalInput + splitLocalRules
const splitLocalInput = `WITH local AS (
	SELECT id,username,password_hash,role,disabled,created_ms,display_name,team_only,request_only,retired,
		idp_tenant,idp_subject,idp_login,directory_verified_ms,substr(password_hash,length(?1)+1) AS body
	FROM main.users`
const splitLocalRules = `)
SELECT count(*)=count(*) FILTER (WHERE ` + splitLocalRule + `)
	AND count(*) FILTER (WHERE role='admin' AND disabled=0)>0 FROM local`
const splitLocalRule = `typeof(id)='text' AND id<>'' AND id=trim(id) AND instr(id,char(0))=0
	AND typeof(username)='text' AND length(username) BETWEEN 1 AND 64 AND instr(username,char(0))=0
	AND username GLOB '[a-z0-9]*' AND username NOT GLOB '*[^a-z0-9._-]*'
	AND typeof(display_name)='text' AND instr(display_name,char(0))=0 AND typeof(created_ms)='integer'
	AND idp_tenant='' AND idp_subject='' AND idp_login='' AND directory_verified_ms IS NULL
	AND role IN ('admin','operator','viewer') AND disabled IN (0,1) AND retired IN (0,1)
	AND team_only IN (0,1) AND request_only IN (0,1)
	AND (team_only+request_only=0 OR (role='viewer' AND team_only+request_only=1))
	AND typeof(password_hash)='text' AND ((retired=1 AND disabled=1 AND password_hash='') OR
		(retired=0 AND substr(password_hash,1,length(?1))=?1
		AND instr(password_hash,char(0))=0 AND length(body)=66
		AND substr(body,1,22) NOT GLOB '*[^A-Za-z0-9+/]*' AND substr(body,23,1)='$'
		AND substr(body,24) NOT GLOB '*[^A-Za-z0-9+/]*'))`

// UnassignableUsers lists the accounts that the conversion cannot carry over
// as they are stored, with their ID and name.
func UnassignableUsers(ctx context.Context, tx *sql.Tx) ([]User, error) {
	rows, err := tx.QueryContext(ctx, splitLocalInput+`)
		SELECT id,username,display_name FROM local WHERE CASE WHEN idp_subject='' THEN (`+splitLocalRule+`) IS NOT 1
			ELSE username IS NOT `+directoryAccountName+` OR typeof(display_name)<>'text' OR instr(display_name,char(0))<>0
				OR typeof(created_ms)<>'integer' END ORDER BY username`, splitLocalVerifierPrefix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
