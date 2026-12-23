package store

import (
	"context"
	"database/sql"
)

// StageSplitSAMLAccounts is only for an empty, private preparing platform after
// committing and freshly checking StageSplitSAMLSettings, before registry or
// audit. Use a new OpenExisting writer and a fresh query-only Combined source.
// The caller locks and verifies both files and schemas, supplies authn.SourceDirectory
// and independently binds the source, settings and nonempty ordered account list.
// Roll back the entire writer on any error. Never replay an uncertain commit.
func StageSplitSAMLAccounts(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings, accounts []SplitSAMLAccount) error {
	if len(accounts) == 0 {
		return ErrConflict
	}
	rows, ok := splitSAMLAccountPair(ctx, source, target, installationID, directorySource, expected, accounts, false)
	if !ok || !inactiveCheck(ctx, target, `PRAGMA foreign_keys`) || !inactiveCheck(ctx, target, `SELECT NOT EXISTS(SELECT 1 FROM main.users)`) {
		return ErrConflict
	}
	// The legacy role is mandatory. Use authn.signInRole's placeholder, not
	// the source role. On the platform only verified facts and mappings can
	// grant external access; both are absent. Not a role for a cell or Combined.
	role, team, request := storedUserRole(RequestOnlyRole)
	for _, a := range rows {
		result, err := target.ExecContext(ctx, `INSERT OR ABORT INTO main.users(
			id,username,password_hash,role,disabled,created_ms,idp_tenant,idp_subject,display_name,
			directory_verified_ms,idp_login,team_only,request_only,retired)
			VALUES(?,?,'',?,?,?,?,?,'',NULL,'',?,?,0)`, a.UserID, directorySource+":"+a.IDPTenant+":"+a.IDPSubject,
			role, a.State == SplitSAMLAccountDisabled, a.created, a.IDPTenant, a.IDPSubject, team, request)
		if platformChange(result, err) != nil {
			return ErrConflict
		}
	}
	if !inactiveCheck(ctx, target, `SELECT total_changes()=?`, len(rows)) || !splitSAMLAccountsMatch(ctx, target, directorySource, rows) {
		return ErrConflict
	}
	return nil
}

// CheckStagedSplitSAMLAccounts compares the entire projection with the same
// independent inputs in fresh query-only snapshots after commit. For a non-nil
// empty list, skip the external write and check directly after settings commit:
// the source must have no external accounts and the target no users at all.
// The caller ensures freshness. A match neither admits migration nor enables sign-in.
func CheckStagedSplitSAMLAccounts(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings, accounts []SplitSAMLAccount) error {
	rows, ok := splitSAMLAccountPair(ctx, source, target, installationID, directorySource, expected, accounts, true)
	if !ok || !splitSAMLAccountsMatch(ctx, target, directorySource, rows) {
		return ErrConflict
	}
	return nil
}

func splitSAMLAccountPair(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings, accounts []SplitSAMLAccount, reader bool) ([]splitSAMLAccountRow, bool) {
	rows, ok := splitSAMLAccountEvidence(ctx, source, target, installationID, directorySource, expected, accounts, reader)
	return rows, ok && splitBeforeRegistryReady(ctx, source, target)
}

// Shared identity evidence only. The caller must prove either the empty
// pre-registry boundary or the exact prepared access projection separately.
func splitSAMLAccountEvidence(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings, accounts []SplitSAMLAccount, reader bool) ([]splitSAMLAccountRow, bool) {
	// Nil is unknown. Even an explicit zero must match the full inventory below.
	// Reject even the settings writer: uncommitted settings are insufficient.
	if ctx == nil || ctx.Err() != nil || target == nil || source == target || accounts == nil ||
		!splitSAMLMode(ctx, target, reader) || !inactiveCheck(ctx, target, `SELECT total_changes()=0`) {
		return nil, false
	}
	settings, ok := splitSAMLSettingsEvidence(ctx, source, target, installationID, directorySource, expected)
	if !ok || !settings.matches(ctx, target) || !splitUserTriggers(ctx, target) ||
		!inactiveCheck(ctx, source, splitSAMLAccountIndex, splitSAMLIdentityIndex) ||
		!inactiveCheck(ctx, target, splitSAMLAccountIndex, splitSAMLIdentityIndex) ||
		!inactiveCheck(ctx, target, splitSAMLAccountTarget) || !inactiveCheck(ctx, target, splitProjectionPlatform) ||
		!inactiveCheck(ctx, target, cellDisableSchema) {
		return nil, false
	}
	rows, err := splitSAMLAccountInventory(ctx, source, directorySource, expected.TenantID)
	if err != nil || len(rows) != len(accounts) {
		return nil, false
	}
	for i := range rows {
		if rows[i].SplitSAMLAccount != accounts[i] {
			return nil, false
		}
	}
	return rows, ctx.Err() == nil
}

// Require the shipped pair constraint on both files, even if all pairs happen
// to be unique in the observed snapshot.
const splitSAMLIdentityIndex = `CREATE UNIQUE INDEX users_identity ON users(idp_tenant, idp_subject) WHERE idp_subject <> ''`
const splitSAMLAccountIndex = `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
	WHERE type='index' AND tbl_name='users' AND name='users_identity' AND sql=?)`

// In addition to splitBeforeRegistryUnused and the registry inventory, exclude
// pre-existing actors (including non-FK references) before binding any user ID.
const splitSAMLAccountTarget = `SELECT NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name COLLATE NOCASE='pragma_foreign_key_check')
	AND NOT EXISTS(SELECT 1 FROM main.notification_outbox) AND NOT EXISTS(SELECT 1 FROM main.setup_guide WHERE updated_by IS NOT NULL)
	AND NOT EXISTS(SELECT 1 FROM main.device_requests) AND NOT EXISTS(SELECT 1 FROM main.csr_enrollments)
	AND NOT EXISTS(SELECT 1 FROM main.acmes_profiles) AND NOT EXISTS(SELECT 1 FROM main.scep_profiles)`

// No WHERE filter: extra rows, including local ones, are a conflict. Compare
// generated names and empty slots in SQL without retrieving login data.
func splitSAMLAccountsMatch(ctx context.Context, target *sql.Tx, directorySource string, want []splitSAMLAccountRow) bool {
	return matchSplitSAMLRows(ctx, target, directorySource, want, splitSAMLComparison+` ORDER BY id COLLATE BINARY`)
}

const splitSAMLComparison = `SELECT id,idp_tenant,idp_subject,disabled,created_ms,
		typeof(id)='text' AND typeof(idp_tenant)='text' AND typeof(idp_subject)='text'
		AND typeof(username)='text' AND username COLLATE BINARY=(?||':'||idp_tenant||':'||idp_subject)
		AND password_hash COLLATE BINARY='' AND display_name COLLATE BINARY='' AND idp_login COLLATE BINARY=''
		AND directory_verified_ms IS NULL AND typeof(role)='text' AND role COLLATE BINARY=?
		AND typeof(team_only)='integer' AND team_only=? AND typeof(request_only)='integer' AND request_only=?
		AND typeof(retired)='integer' AND retired=0 AND typeof(disabled)='integer' AND disabled IN (0,1)
		AND typeof(created_ms)='integer' FROM main.users`

func matchSplitSAMLRows(ctx context.Context, target *sql.Tx, directorySource string, want []splitSAMLAccountRow, query string) bool {
	role, team, request := storedUserRole(RequestOnlyRole)
	rows, err := target.QueryContext(ctx, query, directorySource, role, team, request)
	if err != nil {
		return false
	}
	defer rows.Close()
	for _, a := range want {
		var id, tenant, subject string
		var disabled, valid bool
		var created int64
		if !rows.Next() || rows.Scan(&id, &tenant, &subject, &disabled, &created, &valid) != nil || !valid ||
			id != a.UserID || tenant != a.IDPTenant || subject != a.IDPSubject || created != a.created || disabled != (a.State == SplitSAMLAccountDisabled) {
			return false
		}
	}
	return !rows.Next() && rows.Err() == nil && ctx.Err() == nil
}
