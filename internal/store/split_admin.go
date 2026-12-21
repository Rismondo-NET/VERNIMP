package store

import (
	"context"
	"database/sql"
	"strings"
)

// CheckSplitAdministrator checks the named administrator in the caller's
// combined snapshot, including a writer before it changes identities or role.
// This neither authenticates the actor nor authorizes a migration. The caller
// binds both IDs to the approved intent and verifies the file and schema.
func CheckSplitAdministrator(ctx context.Context, tx *sql.Tx, installationID, adminID string) error {
	if tx == nil || ctx.Err() != nil || !splitAdminID(installationID, "inst_") || !splitAdminID(adminID, "usr_") {
		return ErrConflict
	}
	if action, ok := SplitTablePlan("users"); !ok || action != SplitUsers {
		return ErrConflict
	}
	id, ok := splitUsersInstance(ctx, tx, "combined", 0)
	if !ok || id != installationID || CheckSplitInventory(ctx, tx) != nil {
		return ErrConflict
	}

	// splitUsersSource requires query_only. Use its same aggregate directly in
	// both modes, then require the particular ID, not just some recovery admin.
	// Only the eligibility boolean leaves this query. Keep the prefix aligned with
	// splitUsersSource; the verifier shape itself has one definition.
	const prefix = "$argon2id$v=19$m=65536,t=2,p=4$"
	const query = `SELECT (` + splitLocalInput + splitSAMLLocalPart + splitLocalRules + `)
		AND (NOT EXISTS(SELECT 1 FROM main.sign_in_settings) OR EXISTS(SELECT 1 FROM main.audit_log
			WHERE action='sign_in.credential_activated' AND object_type='sign_in' AND object_id='sign-in' AND outcome='ok'))
		AND (SELECT count(*) FROM main.database_role)=1
		AND EXISTS(SELECT 1 FROM main.database_role WHERE role COLLATE BINARY='combined'
			AND typeof(preparing)='integer' AND preparing=0)
		AND (SELECT count(*) FROM main.instance)=1
		AND (SELECT count(*) FROM main.users WHERE id COLLATE BINARY=?2)=1
		AND EXISTS(SELECT 1 FROM main.users u WHERE u.id COLLATE BINARY=?2
			AND u.role COLLATE BINARY='admin'
			AND typeof(u.disabled)='integer' AND u.disabled=0
			AND typeof(u.retired)='integer' AND u.retired=0
			AND typeof(u.team_only)='integer' AND u.team_only=0
			AND typeof(u.request_only)='integer' AND u.request_only=0
			AND ((u.idp_subject='' AND length(CAST(u.password_hash AS BLOB))=length(?1)+66)
           OR (u.idp_subject<>'' AND u.password_hash='' AND EXISTS(SELECT 1 FROM main.sign_in_settings WHERE active=1 AND tenant_id=u.idp_tenant)))
			AND (SELECT count(*) FROM main.users WHERE username COLLATE BINARY=u.username)=1)`
	var eligible bool
	if tx.QueryRowContext(ctx, query, prefix, adminID).Scan(&eligible) != nil || !eligible || !migrationAccounts(ctx, tx) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Match the opaque identifiers accepted by splitrecovery.Intent without
// importing the recovery layer or interpreting a username as a user ID.
func splitAdminID(id, prefix string) bool {
	return len(id) == len(prefix)+24 && strings.HasPrefix(id, prefix) && strings.Trim(id[len(prefix):], "0123456789abcdef") == ""
}
