package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
)

// ProjectSplitUsers removes only local password verifiers from the combined
// writer after DiscardSplitTransient. The caller locks and verifies both files,
// schemas and approved intent, and keeps the preparing platform snapshot pinned.
// Roll back the entire transaction on error. Never commit this step by itself.
func ProjectSplitUsers(ctx context.Context, tx, platform *sql.Tx, installationID, tenantID, adminID string) error {
	if tx == nil || platform == nil || tx == platform || ctx.Err() != nil || !splitAdminID(tenantID, "tenant_") {
		return ErrConflict
	}
	var readOnly, foreignKeys int
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 {
		return ErrConflict
	}
	// Revalidate all local identities and the named administrator in this
	// writer. The digest alone cannot detect a changed verifier or grant.
	if _, err := SplitAccessProjectionSHA256(ctx, tx, installationID, adminID); err != nil ||
		checkSplitAccessTarget(ctx, tx, platform, installationID, tenantID, adminID) != nil {
		return ErrConflict
	}
	var clean bool
	if platform.QueryRowContext(ctx, splitProjectionPlatform).Scan(&clean) != nil || !clean || !splitUserTriggers(ctx, tx) {
		return ErrConflict
	}
	return projectSplitUserRows(ctx, tx, platform)
}

const splitProjectionPlatform = `SELECT (SELECT count(*) FROM main.instance)=1
	AND (SELECT count(*) FROM main.database_role)=1
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))
	AND NOT EXISTS(SELECT 1 FROM main.idempotent_answers)
	AND NOT EXISTS(SELECT 1 FROM main.teams)
	AND NOT EXISTS(SELECT 1 FROM main.team_ca_profiles)
	AND NOT EXISTS(SELECT 1 FROM main.team_dns_profiles)
	AND NOT EXISTS(SELECT 1 FROM main.team_connection_profiles)
	AND NOT EXISTS(SELECT 1 FROM main.certificate_requests)
	AND NOT EXISTS(SELECT 1 FROM main.alert_clearances)`

// These five migrations each contain one users trigger. Compare the definitions,
// not just their names. The three password-change triggers only update sessions,
// which must already be empty. TEMP triggers may target main too.
func splitUserTriggers(ctx context.Context, tx *sql.Tx) bool {
	const prefix = "CREATE TRIGGER "
	expected := make(map[string]bool)
	for _, file := range [...]string{
		"0041_recent_confirmation.sql", "0059_order_install_confirmation.sql", "0062_renewal_confirmation.sql",
		"0063_signin_test_subject.sql", "0071_session_host_adoption_confirm.sql",
	} {
		body, err := migrationFS.ReadFile("migrations/" + file)
		_, definition, found := strings.Cut(strings.ReplaceAll(string(body), "\r\n", "\n"), prefix)
		trigger, _, ended := strings.Cut(definition, "END;")
		if err != nil || !found || !ended {
			return false
		}
		expected[prefix+trigger+"END"] = true
	}
	rows, err := tx.QueryContext(ctx, `SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='users' COLLATE NOCASE`)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var sqlText string
		if rows.Scan(&sqlText) != nil {
			return false
		}
		sqlText = strings.ReplaceAll(sqlText, "\r\n", "\n")
		if !expected[sqlText] {
			return false
		}
		delete(expected, sqlText)
	}
	return rows.Err() == nil && len(expected) == 0
}

// A directory group in a team is a rule, not a grant: only a fresh sign-in can
// match it. Local principals are not FKs, unlike requester, reviewer and token
// owners, so check them here.
const splitTeamSourceInvalid = `SELECT 1 FROM main.team_member_sources m
		WHERE m.access NOT IN ('read','manage') OR typeof(m.principal)<>'text' OR trim(m.principal)=''
		OR m.source NOT IN ('local','` + identitysource.Directory + `','` + LDAPIdentityTenant + `')
		OR (m.source='local' AND NOT EXISTS(SELECT 1 FROM main.users u WHERE u.id=m.principal COLLATE BINARY))`

// Only called after the exact platform comparison.
const splitProjectionState = `SELECT total_changes(),(SELECT count(*) FROM main.users WHERE password_hash<>'' OR directory_verified_ms IS NOT NULL)
	WHERE NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')
	AND NOT EXISTS(SELECT 1 FROM main.sessions)
	AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows)
	AND NOT EXISTS(SELECT 1 FROM main.bootstrap)
	AND NOT EXISTS(SELECT 1 FROM main.idempotent_answers)
	AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups)
	AND NOT EXISTS(` + splitTeamSourceInvalid + `)
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))`

func projectSplitUserRows(ctx context.Context, tx, platform *sql.Tx) error {
	var before, want, after, remaining int64
	if tx.QueryRowContext(ctx, splitProjectionState).Scan(&before, &want) != nil || want < 1 {
		return ErrConflict
	}
	refs, ok := splitUserReferences(ctx, tx)
	if !ok {
		return ErrConflict
	}
	result, err := tx.ExecContext(ctx, `UPDATE main.users SET password_hash='',directory_verified_ms=NULL WHERE password_hash<>'' OR directory_verified_ms IS NOT NULL`)
	if err != nil {
		return ErrConflict
	}
	// RowsAffected covers the direct update; total_changes also counts side
	// effects, even if a trigger restores the old values or removes a child.
	if n, err := result.RowsAffected(); err != nil || n != want ||
		tx.QueryRowContext(ctx, splitProjectionState).Scan(&after, &remaining) != nil ||
		after-before != want || remaining != 0 || !sameSplitUsers(ctx, tx, platform, true) {
		return ErrConflict
	}
	actual, ok := splitUserReferences(ctx, tx)
	if !ok || actual != refs || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Transaction-local comparison only. Key-ordered JSON arrays distinguish NULL,
// empty strings and field boundaries. A blank line separates relations, even
// empty ones. Never include verifier, token, key or signed order bytes. This
// detects lost or reassigned references, not the validity of any approval.
func splitUserReferences(ctx context.Context, tx *sql.Tx) ([sha256.Size]byte, bool) {
	var sum [sha256.Size]byte
	h := sha256.New()
	for _, query := range [...]string{
		`SELECT json_array(id,name,allowed_name_patterns) FROM main.teams ORDER BY id`,
		`SELECT json_array(team_id,source,principal,access) FROM main.team_member_sources ORDER BY team_id,source,principal`,
		`SELECT json_array(team_id,ca_profile_id) FROM main.team_ca_profiles ORDER BY team_id,ca_profile_id`,
		`SELECT json_array(team_id,dns_profile_id) FROM main.team_dns_profiles ORDER BY team_id,dns_profile_id`,
		`SELECT json_array(team_id,connection_profile_id) FROM main.team_connection_profiles ORDER BY team_id,connection_profile_id`,
		`SELECT json_array(id,owner_team_id) FROM main.certificates ORDER BY id`,
		`SELECT json_array(id,owner_team_id) FROM main.consumers ORDER BY id`,
		`SELECT json_array(id,requester_id,reviewer_id,team_id,acting_team_id,approval_id,state) FROM main.certificate_requests ORDER BY id`,
		`SELECT json_array(user_id,alert_id,revision) FROM main.alert_clearances ORDER BY user_id,alert_id`,
		`SELECT json_array(id,user_id,created_by,global_role,team_grants,scopes,expires_ms,revoked_ms) FROM main.mcp_tokens ORDER BY id`,
		`SELECT json_array(id,state,created_by,json_extract(objects,'$.confirmedBy'),used_by,revoked_by,superseded_by) FROM main.approvals ORDER BY id`,
		`SELECT json_array(attempt_id,installation_id,approval_id,phase,revision) FROM main.split_attempts ORDER BY attempt_id`,
		`SELECT json_array(id,activation_approval_id) FROM main.acmes_profiles ORDER BY id`,
		`SELECT json_array(id,enrollment_approval_id) FROM main.acmes_eab ORDER BY id`,
		`SELECT json_array(approval_id,eab_id) FROM main.acmes_enrollment_grants ORDER BY approval_id`,
		`SELECT json_array(id,created_by,grant_id) FROM main.scep_profiles ORDER BY id`,
		`SELECT json_array(id,created_by) FROM main.scep_challenges ORDER BY id`,
		`SELECT json_array(id,decided_by) FROM main.scep_requests ORDER BY id`,
		`SELECT json_array(id,approval_id) FROM main.jobs WHERE approval_id<>'' ORDER BY id`,
		`SELECT json_array(id,approval_id) FROM main.worker_agent_updates WHERE approval_id<>'' ORDER BY id`,
		`SELECT json_array(job_id,resubmit_approval_id) FROM main.adcs_requests WHERE resubmit_approval_id<>'' ORDER BY job_id`,
	} {
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return sum, false
		}
		for rows.Next() {
			var record []byte
			if rows.Scan(&record) != nil {
				rows.Close()
				return sum, false
			}
			h.Write(record)
			h.Write([]byte{'\n'})
		}
		if rows.Err() != nil {
			return sum, false
		}
		h.Write([]byte{'\n'})
	}
	h.Sum(sum[:0])
	return sum, true
}
