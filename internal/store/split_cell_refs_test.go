package store

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func cellReferencesMAC(t *testing.T, tx *sql.Tx, v *vault.Vault, attempt string) [32]byte {
	t.Helper()
	before := transientChanges(t, tx)
	mac, err := SplitCellReferencesMAC(t.Context(), tx, v, attempt)
	if err != nil || mac == ([32]byte{}) || transientChanges(t, tx) != before {
		t.Fatal("missing reference MAC or changed transaction")
	}
	return mac
}

func refuseCellReferences(t *testing.T, ctx context.Context, tx *sql.Tx, v *vault.Vault, attempt string) {
	t.Helper()
	if got, err := SplitCellReferencesMAC(ctx, tx, v, attempt); err != ErrConflict || got != ([32]byte{}) {
		t.Fatal("accepted invalid comparison or returned partial result")
	}
}

func TestSplitCellReferencesMACAcrossFlip(t *testing.T) {
	ctx := t.Context()
	f := newClearFixture(t, true)
	v := f.transferFixture.source
	attempt := NewID("split")
	approval := splitAttemptApproval(t, f.db, attempt)
	_, err := f.db.SQL().ExecContext(ctx, insertSplitAttemptFixture, attempt, f.installation, approval,
		[]byte{1}, "staging_started", 2, 3, 3)
	platformOK(t, err)
	migrationFixtures(t, f.db, `INSERT INTO teams(id,name) VALUES('a','Owners'),('b','Review');
		INSERT INTO team_member_sources SELECT 'a','local',id,'manage' FROM users WHERE username='scoped';
		INSERT INTO team_ca_profiles VALUES('a','ca'); INSERT INTO team_dns_profiles VALUES('a','dns');
		INSERT INTO team_connection_profiles VALUES('b','conn');
		UPDATE consumers SET owner_team_id='a'; UPDATE certificates SET owner_team_id='b';
		INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms,objects)
		VALUES('first','standing','active','fixture',1,4,'{"confirmedBy":"one"}'),('second','standing','active','fixture',1,4,'{}');
		UPDATE jobs SET approval_id='first' WHERE id='job'; UPDATE adcs_requests SET resubmit_approval_id='first';
		UPDATE acmes_profiles SET activation_approval_id='first'; UPDATE acmes_eab SET enrollment_approval_id='first';
		INSERT INTO acmes_enrollment_grants VALUES('first','eab');
		INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,approval_id,state,created_ms,updated_ms)
		VALUES('update','host','fixture','2','fixture','1',0,'first','succeeded',1,2)`)
	// A stale reader does not see the attempt. Pin a fresh source for the real
	// synthetic rewrap, user projection and platform cleanup in one writer.
	refuseCellReferences(t, ctx, f.source, v, attempt)
	platformOK(t, f.source.Rollback())
	f.source = splitUsersReader(t, f.db)
	want := cellReferencesMAC(t, f.source, v, attempt)
	platform := splitUsersReader(t, f.staged)
	refuseCellReferences(t, ctx, platform, v, attempt)
	tx := inventoryTx(t, f.db.SQL())
	refuseCellReferences(t, ctx, tx, v, attempt)
	f.prepare(t, tx, platform)
	platformOK(t, ClearSplitPlatform(ctx, tx, f.source, platform, f.installation))
	refuseCellReferences(t, ctx, tx, v, attempt)
	_, err = tx.ExecContext(ctx, retainedLink)
	platformOK(t, err)
	if cellReferencesMAC(t, tx, v, attempt) != want || cellReferencesMAC(t, f.source, v, attempt) != want {
		t.Fatal("unchanged references did not survive cleanup and relinking")
	}
	for _, tc := range []struct{ name, change string }{
		{"dns-team", `UPDATE team_dns_profiles SET team_id='b'`},
		{"connection-team", `UPDATE team_connection_profiles SET team_id='a'`},
		{"consumer", `UPDATE consumers SET owner_team_id='b'`},
		{"confirmation", `UPDATE approvals SET objects='{"confirmedBy":"two"}' WHERE id='first'`},
		{"job", `UPDATE jobs SET approval_id='second' WHERE id='job'`},
		{"job-removed", `UPDATE jobs SET approval_id='' WHERE id='job'`},
		{"worker", `UPDATE worker_agent_updates SET approval_id='second'`},
		{"resubmit", `UPDATE adcs_requests SET resubmit_approval_id='second'`},
		{"activation", `UPDATE acmes_profiles SET activation_approval_id='second'`},
		{"enrollment", `UPDATE acmes_eab SET enrollment_approval_id='second'`},
		{"grant", `UPDATE acmes_enrollment_grants SET approval_id='second'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cellReferenceChange(t, tx, tc.change)
			if cellReferencesMAC(t, tx, v, attempt) == want {
				t.Fatal("missed reassigned approval or team link")
			}
		})
	}
	platformOK(t, tx.Rollback())
	if cellReferencesMAC(t, splitUsersReader(t, f.db), v, attempt) != want {
		t.Fatal("caller rollback did not restore references")
	}
}

func cellReferenceChange(t *testing.T, tx *sql.Tx, change string) {
	t.Helper()
	_, err := tx.ExecContext(t.Context(), `SAVEPOINT cell_refs; `+change)
	platformOK(t, err)
	t.Cleanup(func() {
		_, err := tx.ExecContext(context.Background(), `ROLLBACK TO cell_refs; RELEASE cell_refs`)
		platformOK(t, err)
	})
}

// Independent reader fixture. Simulate the final projection directly in a
// throwaway database; never commit an intermediate migration transaction.
func cellReferenceGraph(t *testing.T) (*DB, string) {
	t.Helper()
	db := splitAdminDB(t)
	projectGraph(t, db)
	var attempt string
	platformOK(t, db.SQL().QueryRowContext(t.Context(), `SELECT attempt_id FROM main.split_attempts`).Scan(&attempt))
	prior := NewID("split")
	grant := splitAttemptApproval(t, db, prior)
	_, err := db.SQL().ExecContext(t.Context(), insertSplitAttemptFixture, prior, splitAdminInstallation, grant,
		[]byte{2}, "aborted", 2, 3, 1)
	platformOK(t, err)
	return db, attempt
}

const cellReferenceProjection = `UPDATE users SET password_hash=''; DELETE FROM agent_console_address; DELETE FROM server_settings;
	DELETE FROM platform_updates; ` + retainedLink

func TestSplitCellReferencesMACSnapshots(t *testing.T) {
	ctx := t.Context()
	db, attempt := cellReferenceGraph(t)
	v := transferVault(t, 2)
	source := splitUsersReader(t, db)
	want := cellReferencesMAC(t, source, v, attempt)
	if cellReferencesMAC(t, source, transferVault(t, 2), attempt) == want {
		t.Fatal("installation key did not bind reference MAC")
	}
	refs, ok := splitUserReferences(ctx, source)
	defer clear(refs[:])
	if !ok || refs == want {
		t.Fatal("returned an unkeyed comparison")
	}
	// Check framing independently, including the attempt outside the graph.
	body := append([]byte{0, 0, 0, 2}, attempt...)
	body = append(body, refs[:]...)
	defer clear(body)
	expected, err := v.MAC("offline split projected cell references v1", body)
	defer clear(expected)
	platformOK(t, err)
	other, err := v.MAC("offline split projected cell users v1", body)
	defer clear(other)
	platformOK(t, err)
	if !hmac.Equal(expected, want[:]) || hmac.Equal(other, want[:]) {
		t.Fatal("wrong purpose or attempt framing")
	}
	migrationFixtures(t, db, cellReferenceProjection+`UPDATE mcp_tokens SET token_hash=randomblob(32);
		UPDATE split_attempts SET order_body=x'03',order_tag=randomblob(32),phase_tag=randomblob(32);
		UPDATE users SET display_name='different';`)
	reader := splitUsersReader(t, db)
	if cellReferencesMAC(t, reader, v, attempt) != want {
		t.Fatal("independently verified payloads entered the reference-only projection")
	}
	migrationFixtures(t, db, `UPDATE team_member_sources SET access='read' WHERE access='manage'`)
	if cellReferencesMAC(t, reader, v, attempt) != want || cellReferencesMAC(t, splitUsersReader(t, db), v, attempt) == want {
		t.Fatal("snapshot isolation or fresh readback failed")
	}
}
