package store

import "testing"

// Synthetic shape only: neither the body nor the zero-filled tags are evidence.
const insertSplitAttemptFixture = `INSERT INTO main.split_attempts(
	attempt_id,installation_id,approval_id,order_body,order_tag,phase,phase_tag,admitted_ms,changed_ms,revision)
	VALUES (?,?,?,?,zeroblob(32),?,zeroblob(32),?,?,?)`

func splitAttemptApproval(t *testing.T, db *DB, attempt string) string {
	t.Helper()
	id := NewID("apv")
	_, err := db.SQL().ExecContext(t.Context(), `INSERT INTO main.approvals
		(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
		VALUES(?,'single_use','used','fixture',1,3,2,?)`, id, attempt)
	platformOK(t, err)
	return id
}

func TestSplitAttemptConstraints(t *testing.T) {
	db := open(t)
	ctx := t.Context()
	insert := func(id, installation, grant, phase string, body any, valid bool) {
		t.Helper()
		revision := 0
		if phase != "admitted" {
			revision = 1
		}
		_, err := db.SQL().ExecContext(ctx, insertSplitAttemptFixture, id, installation, grant, body, phase, 2, 2, revision)
		if (err == nil) != valid {
			t.Fatalf("unexpected register constraint result: %v", err)
		}
	}
	id, installation := NewID("split"), NewID("inst")
	grant := splitAttemptApproval(t, db, id)
	body := []byte{1}
	insert(id, installation, grant, "aborted", body, true)
	insert(id, installation, splitAttemptApproval(t, db, id), "admitted", body, false)
	insert(NewID("split"), installation, grant, "admitted", body, false)
	insert(NewID("split"), installation, NewID("apv"), "admitted", body, false)
	_, err := db.SQL().ExecContext(ctx, `DELETE FROM main.approvals WHERE id=?`, grant)
	platformRefused(t, err)
	var restrict bool
	platformOK(t, db.SQL().QueryRowContext(ctx, `SELECT count(*)=1 FROM main.pragma_foreign_key_list('split_attempts','main')
		WHERE "from"='approval_id' AND "table"='approvals' AND "to"='id' AND on_delete='RESTRICT'`).Scan(&restrict))
	if !restrict {
		t.Fatal("missing restrictive approval reference")
	}

	// Keep a real, unused FK parent for every refusal, and the open slot free.
	next := NewID("split")
	other := splitAttemptApproval(t, db, next)
	for _, bad := range []any{nil, []byte{}, make([]byte, 16385), "text"} {
		insert(next, installation, other, "admitted", bad, false)
	}
	insert(next, installation, other, "unknown", body, false)
	insert(next+"\x00x", installation, other, "admitted", body, false)
	insert(next, installation, other, "completed", make([]byte, 16384), true)
	fresh := NewID("split")
	insert(fresh, installation, splitAttemptApproval(t, db, fresh), "admitted", body, true)
}

func TestSplitAttemptOneOpenPerFile(t *testing.T) {
	for _, phase := range []string{"admitted", "publishing_intent", "backup_started", "staging_started"} {
		t.Run(phase, func(t *testing.T) {
			db := open(t)
			ctx := t.Context()
			first, second, installation := NewID("split"), NewID("split"), NewID("inst")
			grant, other := splitAttemptApproval(t, db, first), splitAttemptApproval(t, db, second)
			revision := 0
			if phase != "admitted" {
				revision = 1
			}
			_, err := db.SQL().ExecContext(ctx, insertSplitAttemptFixture, first, installation, grant, []byte{1}, phase, 2, 2, revision)
			platformOK(t, err)
			for _, instance := range []string{installation, NewID("inst")} {
				_, err = db.SQL().ExecContext(ctx, insertSplitAttemptFixture, second, instance, other, []byte{1}, "admitted", 2, 2, 0)
				platformRefused(t, err)
			}
			_, err = db.SQL().ExecContext(ctx, `UPDATE main.split_attempts SET phase='aborted',changed_ms=3,revision=revision+1 WHERE attempt_id=?`, first)
			platformOK(t, err)
			_, err = db.SQL().ExecContext(ctx, insertSplitAttemptFixture, second, installation, other, []byte{1}, "admitted", 3, 3, 0)
			platformOK(t, err)
		})
	}
}

func TestSplitAttemptProgress(t *testing.T) {
	db := open(t)
	id, installation := NewID("split"), NewID("inst")
	grant := splitAttemptApproval(t, db, id)
	for _, tc := range []struct {
		name, phase                 string
		admitted, changed, revision any
	}{
		{"missing-admission", "admitted", nil, 2, 0},
		{"zero-admission", "admitted", 0, 0, 0},
		{"fractional-admission", "aborted", 2.5, 3, 1},
		{"missing-change", "aborted", 2, nil, 1},
		{"fractional-change", "aborted", 2, 2.5, 1},
		{"backdated", "backup_started", 2, 1, 2},
		{"missing-revision", "aborted", 2, 2, nil},
		{"fractional-revision", "aborted", 2, 2, 1.5},
		{"negative-revision", "aborted", 2, 2, -1},
		{"advanced-at-zero", "publishing_intent", 2, 2, 0},
		{"admitted-at-one", "admitted", 2, 2, 1},
		{"admission-time-drift", "admitted", 2, 3, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := db.SQL().BeginTx(t.Context(), nil)
			platformOK(t, err)
			t.Cleanup(func() { _ = tx.Rollback() })
			_, err = tx.ExecContext(t.Context(), insertSplitAttemptFixture, id, installation, grant, []byte{1}, tc.phase, tc.admitted, tc.changed, tc.revision)
			platformRefused(t, err)
		})
	}
}
