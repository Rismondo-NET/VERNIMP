package store

import (
	"context"
	"testing"
)

func TestSplitCellReferencesMACTenantDrift(t *testing.T) {
	db, attempt := cellReferenceGraph(t)
	v := transferVault(t, 1)
	want := cellReferencesMAC(t, splitUsersReader(t, db), v, attempt)
	migrationFixtures(t, db, cellReferenceProjection)
	tx := inventoryTx(t, db.SQL())
	for _, tc := range []struct{ name, change string }{
		{"team-name", `UPDATE teams SET name='Changed' WHERE id='a'`},
		{"team-pattern", `UPDATE teams SET allowed_name_patterns='["fixture.invalid"]' WHERE id='a'`},
		{"membership", `UPDATE team_member_sources SET team_id='b' WHERE access='manage'`},
		{"profile", `UPDATE team_ca_profiles SET team_id='b'`},
		{"owner", `UPDATE certificates SET owner_team_id='b'`},
		{"requester", `UPDATE certificate_requests SET requester_id=reviewer_id WHERE id='closed'`},
		{"reviewer", `UPDATE certificate_requests SET reviewer_id=NULL WHERE id='closed'`},
		{"acting-team", `UPDATE certificate_requests SET acting_team_id='a' WHERE id='closed'`},
		{"request-approval", `UPDATE certificate_requests SET approval_id=(SELECT approval_id FROM split_attempts WHERE phase='aborted') WHERE id='closed'`},
		{"clearance", `DELETE FROM alert_clearances`},
		{"token-creator", `UPDATE mcp_tokens SET created_by=user_id`},
		{"token-grants", `UPDATE mcp_tokens SET team_grants='["a"]'`},
		{"approval-creator", `UPDATE approvals SET created_by='changed' WHERE id=(SELECT approval_id FROM split_attempts WHERE phase='staging_started')`},
		{"prior-attempt", `UPDATE split_attempts SET revision=2 WHERE phase='aborted'`},
		{"prior-removed", `DELETE FROM split_attempts WHERE phase='aborted'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cellReferenceChange(t, tx, tc.change)
			if cellReferencesMAC(t, tx, v, attempt) == want {
				t.Fatal("reference change not bound")
			}
		})
	}
	if cellReferencesMAC(t, tx, v, attempt) != want {
		t.Fatal("savepoint rollback changed references")
	}
}

func TestSplitCellReferencesMACRefusals(t *testing.T) {
	ctx := t.Context()
	db, attempt := cellReferenceGraph(t)
	v := transferVault(t, 1)
	source := splitUsersReader(t, db)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuseCellReferences(t, cancelled, source, v, attempt)
	refuseCellReferences(t, ctx, nil, v, attempt)
	refuseCellReferences(t, ctx, source, nil, attempt)
	refuseCellReferences(t, ctx, source, transferVault(t, 0), attempt)
	closed := transferVault(t, 1)
	closed.Zero()
	refuseCellReferences(t, ctx, source, closed, attempt)
	var prior string
	platformOK(t, source.QueryRowContext(ctx, `SELECT attempt_id FROM main.split_attempts WHERE phase='aborted'`).Scan(&prior))
	for _, id := range []string{"", "split_invalid", attempt + "\x00", NewID("split"), prior} {
		refuseCellReferences(t, ctx, source, v, id)
	}
	platformOK(t, source.Rollback())
	refuseCellReferences(t, ctx, source, v, attempt)
	migrationFixtures(t, db, cellReferenceProjection)
	tx := inventoryTx(t, db.SQL())
	want := cellReferencesMAC(t, tx, v, attempt)
	for _, tc := range []struct{ name, change string }{
		{"missing", `DELETE FROM split_attempts WHERE phase='staging_started'`},
		{"earlier", `UPDATE split_attempts SET phase='backup_started',revision=2 WHERE phase='staging_started'`},
		{"later-revision", `UPDATE split_attempts SET revision=4 WHERE phase='staging_started'`},
		{"aborted", `UPDATE split_attempts SET phase='aborted',revision=4 WHERE phase='staging_started'`},
		{"completed", `UPDATE split_attempts SET phase='completed',revision=4 WHERE phase='staging_started'`},
		{"completed-same-revision", `UPDATE split_attempts SET phase='completed' WHERE phase='staging_started'`},
		{"two-open", `DROP INDEX split_attempts_one_open; UPDATE split_attempts SET phase='publishing_intent' WHERE phase='aborted'`},
		{"different-installation", `UPDATE split_attempts SET installation_id='inst_aaaaaaaaaaaaaaaaaaaaaaaa' WHERE phase='staging_started'`},
		{"missing-approval", `PRAGMA defer_foreign_keys=ON; DELETE FROM approvals WHERE id=(SELECT approval_id FROM split_attempts WHERE phase='staging_started')`},
		{"different-spend", `UPDATE approvals SET used_by='other'`},
		{"duplicate-spend", `UPDATE approvals SET used_by=(SELECT attempt_id FROM split_attempts WHERE phase='staging_started')`},
		{"not-used", `UPDATE approvals SET state='active'`},
		{"ambiguous-confirmation", `UPDATE approvals SET objects='{"confirmedBy":"one","confirmedBy":"two"}'`},
		{"non-text-confirmation", `UPDATE approvals SET objects='{"confirmedBy":{}}'`},
		{"malformed", `UPDATE approvals SET objects='['`},
		{"missing-principal", `UPDATE team_member_sources SET principal='missing' WHERE access='manage'`},
		{"unknown-source", `PRAGMA ignore_check_constraints=ON; UPDATE team_member_sources SET source='' WHERE access='manage'; PRAGMA ignore_check_constraints=OFF`},
		{"broken-fk", `PRAGMA defer_foreign_keys=ON; UPDATE certificates SET owner_team_id='unknown'`},
		{"missing-table", `DROP TABLE alert_clearances; CREATE TEMP TABLE alert_clearances(user_id,alert_id,revision)`},
		{"missing-field", `ALTER TABLE adcs_requests RENAME COLUMN resubmit_approval_id TO future`},
		{"platform", `UPDATE database_role SET role='platform',tenant_id=NULL,platform_instance_id=NULL`},
		{"wrong-link", `UPDATE database_role SET platform_instance_id='inst_aaaaaaaaaaaaaaaaaaaaaaaa'`},
		{"same-instance", `UPDATE instance SET instance_id=(SELECT platform_instance_id FROM database_role)`},
		{"no-role", `DELETE FROM database_role`},
		{"platform-remaining", `INSERT INTO agent_console_address(singleton) VALUES(1)`},
		{"cache-remaining", projectAnswer},
		{"credential-remaining", `UPDATE users SET password_hash=hex(randomblob(16)) WHERE username='admin'`},
		{"directory-remaining", `UPDATE users SET idp_login='fixture' WHERE username='admin'`},
		{"no-enabled-admin", `UPDATE users SET disabled=1 WHERE role='admin'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cellReferenceChange(t, tx, tc.change)
			before := transientChanges(t, tx)
			refuseCellReferences(t, ctx, tx, v, attempt)
			if transientChanges(t, tx) != before {
				t.Fatal("refusal modified the caller's transaction")
			}
		})
	}
	if cellReferencesMAC(t, tx, v, attempt) != want {
		t.Fatal("refusal left changed state")
	}
}

func TestSplitCellReferencesMACCombinedPhase(t *testing.T) {
	ctx := t.Context()
	db, attempt := cellReferenceGraph(t)
	v := transferVault(t, 1)
	pinned := splitUsersReader(t, db)
	want := cellReferencesMAC(t, pinned, v, attempt)
	migrationFixtures(t, db, `UPDATE instance SET instance_id='inst_aaaaaaaaaaaaaaaaaaaaaaaa'`)
	refuseCellReferences(t, ctx, splitUsersReader(t, db), v, attempt)
	migrationFixtures(t, db, `UPDATE instance SET instance_id='`+splitAdminInstallation+`';
		UPDATE split_attempts SET phase='backup_started',revision=2 WHERE phase='staging_started'`)
	refuseCellReferences(t, ctx, splitUsersReader(t, db), v, attempt)
	if cellReferencesMAC(t, pinned, v, attempt) != want {
		t.Fatal("comparison escaped the caller's source snapshot")
	}
}

func TestSplitCellReferencesMACMainOnly(t *testing.T) {
	ctx := t.Context()
	db, attempt := cellReferenceGraph(t)
	v := transferVault(t, 1)
	want := cellReferencesMAC(t, splitUsersReader(t, db), v, attempt)
	migrationFixtures(t, db, cellReferenceProjection)
	tx := inventoryTx(t, db.SQL())
	_, err := tx.ExecContext(ctx, `CREATE TEMP TABLE split_attempts AS SELECT * FROM main.split_attempts;
		CREATE TEMP TABLE teams(x); CREATE TEMP TABLE approvals(x); CREATE TEMP TABLE database_role(x);
		ATTACH ':memory:' AS other; CREATE TABLE other.jobs(x); PRAGMA reverse_unordered_selects=ON`)
	platformOK(t, err)
	if cellReferencesMAC(t, tx, v, attempt) != want {
		t.Fatal("shadow or row order changed commitment")
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM main.split_attempts WHERE phase='staging_started'`)
	platformOK(t, err)
	refuseCellReferences(t, ctx, tx, v, attempt)
}
