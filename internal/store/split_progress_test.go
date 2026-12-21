package store

import (
	"bytes"
	"context"
	"database/sql"
	"testing"
)

type progressStep struct {
	attempt, installation, approval    string
	from, to                           string
	revision, admitted, previous, next int64
	oldTag, newTag                     []byte
}

func (s progressStep) advance(ctx context.Context, tx *sql.Tx) error {
	return AdvanceSplitPhase(ctx, tx, s.attempt, s.installation, s.approval, s.from, s.to,
		s.revision, s.admitted, s.previous, s.next, s.oldTag, s.newTag)
}

func progressFixture(t *testing.T) (*DB, progressStep) {
	t.Helper()
	db := open(t)
	s := progressStep{
		attempt: NewID("split"), installation: NewID("inst"), from: "admitted", to: "publishing_intent",
		admitted: 5, previous: 5, next: 5, oldTag: make([]byte, 32), newTag: bytes.Repeat([]byte{1}, 32),
	}
	s.approval = splitAttemptApproval(t, db, s.attempt)
	_, err := db.SQL().ExecContext(t.Context(), `INSERT INTO main.instance VALUES(1,?,1)`, s.installation)
	platformOK(t, err)
	_, err = db.SQL().ExecContext(t.Context(), insertSplitAttemptFixture, s.attempt, s.installation, s.approval,
		[]byte{1}, s.from, s.admitted, s.previous, s.revision)
	platformOK(t, err)
	return db, s
}

func (s progressStep) check(t *testing.T, q Querier) {
	t.Helper()
	var ok bool
	platformOK(t, q.QueryRowContext(t.Context(), `SELECT count(*)=1 FROM main.split_attempts
		WHERE attempt_id=? AND installation_id=? AND approval_id=? AND phase=? AND revision=?
		AND admitted_ms=? AND changed_ms=? AND phase_tag=? AND order_body=x'01' AND order_tag=zeroblob(32)`,
		s.attempt, s.installation, s.approval, s.from, s.revision, s.admitted, s.previous, s.oldTag).Scan(&ok))
	if !ok {
		t.Fatal("unexpected register state")
	}
}

func TestAdvanceSplitPhase(t *testing.T) {
	ctx := t.Context()
	db, s := progressFixture(t)
	history := NewID("split")
	grant := splitAttemptApproval(t, db, history)
	_, err := db.SQL().ExecContext(ctx, insertSplitAttemptFixture, history, s.installation, grant, []byte{2}, "aborted", 2, 3, 1)
	platformOK(t, err)
	writer, err := OpenExisting(ctx, db.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = writer.Close() })

	// The first reservation shares its admission millisecond. Each later
	// writer must match the nonzero tag left by its predecessor.
	for i, to := range []string{"publishing_intent", "backup_started", "staging_started"} {
		s.to, s.next = to, int64(5+2*i)
		s.newTag = bytes.Repeat([]byte{byte(i + 1)}, 32)
		tx := inventoryTx(t, writer.SQL())
		before := transientChanges(t, tx)
		platformOK(t, s.advance(ctx, tx))
		if transientChanges(t, tx)-before != 1 || !bytes.Equal(s.oldTag, bytes.Repeat([]byte{byte(i)}, 32)) ||
			!bytes.Equal(s.newTag, bytes.Repeat([]byte{byte(i + 1)}, 32)) {
			t.Fatal("unexpected side effects or borrowed buffer mutation")
		}
		s.check(t, db.SQL())
		old := s
		s.from, s.revision, s.previous, s.oldTag = to, int64(i+1), s.next, s.newTag
		s.check(t, tx)
		platformOK(t, tx.Commit())
		s.check(t, db.SQL())

		// A stale writer cannot claim the same step even with the same result.
		stale := inventoryTx(t, writer.SQL())
		before = transientChanges(t, stale)
		if old.advance(ctx, stale) != ErrConflict || transientChanges(t, stale) != before {
			t.Fatal("accepted or rewrote a stale reservation")
		}
		s.check(t, stale)
		platformOK(t, stale.Rollback())
	}
	var intact bool
	platformOK(t, db.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.split_attempts
		WHERE attempt_id=? AND approval_id=? AND phase='aborted' AND revision=1 AND changed_ms=3 AND order_body=x'02')
		AND EXISTS(SELECT 1 FROM main.approvals WHERE id=? AND state='used' AND used_by=?)
		AND NOT EXISTS(SELECT 1 FROM main.audit_log)`, history, grant, s.approval, s.attempt).Scan(&intact))
	if !intact {
		t.Fatal("changed unrelated history, approval or audit")
	}
}

func TestAdvanceSplitPhaseRollback(t *testing.T) {
	db, s := progressFixture(t)
	var reached bool
	err := db.Tx(t.Context(), func(tx *sql.Tx) error {
		if err := s.advance(t.Context(), tx); err != nil {
			return err
		}
		reached = true
		return ErrConflict // Later caller-side check failed.
	})
	if !reached || err != ErrConflict {
		t.Fatal("expected caller failure after reservation")
	}
	s.check(t, db.SQL())
}

func TestAdvanceSplitPhaseTransactions(t *testing.T) {
	db, s := progressFixture(t)
	ctx := t.Context()
	ended := inventoryTx(t, db.SQL())
	platformOK(t, ended.Rollback())
	reader := splitUsersReader(t, db)
	tx := inventoryTx(t, db.SQL())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	before := transientChanges(t, tx)
	if s.advance(ctx, nil) != ErrConflict || s.advance(ctx, ended) != ErrConflict ||
		s.advance(ctx, reader) != ErrConflict || s.advance(canceled, tx) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected a live writable transaction and context")
	}
	s.check(t, tx)
}

func TestAdvanceSplitPhaseSource(t *testing.T) {
	db, s := progressFixture(t)
	for _, tc := range []struct{ name, setup string }{
		{"platform", `UPDATE main.database_role SET role='platform'`},
		{"preparing", `UPDATE main.database_role SET role='platform', preparing=1`},
		{"tenant", `UPDATE main.database_role SET role='tenant', tenant_id='t', platform_instance_id='p'`},
		{"missing-role", `DELETE FROM main.database_role`},
		{"other-instance", `UPDATE main.instance SET instance_id='inst_000000000000000000000000'`},
		{"missing-instance", `DELETE FROM main.instance`},
		{"other-register-installation", `UPDATE main.split_attempts SET installation_id='inst_000000000000000000000000'`},
		{"missing-attempt", `DELETE FROM main.split_attempts`},
		{"missing-table", `DROP TABLE main.split_attempts`},
		{"main-trigger", `CREATE TRIGGER change_phase AFTER UPDATE ON split_attempts BEGIN UPDATE instance SET instance_id='other'; END`},
		{"temp-trigger", `CREATE TEMP TRIGGER change_phase AFTER UPDATE ON main.split_attempts BEGIN UPDATE instance SET instance_id='other'; END`},
		{"extra-open", `DROP INDEX main.split_attempts_one_open;
			INSERT INTO main.approvals(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
			VALUES('apv_000000000000000000000000','single_use','used','fixture',1,3,2,'other');
			INSERT INTO main.split_attempts(attempt_id, installation_id, approval_id, order_body, order_tag, phase, phase_tag, admitted_ms, changed_ms, revision)
			VALUES('split_000000000000000000000000','inst_000000000000000000000000','apv_000000000000000000000000',x'02',zeroblob(32),'admitted',zeroblob(32),1,1,0)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(t.Context(), tc.setup)
			platformOK(t, err)
			before := transientChanges(t, tx)
			if s.advance(t.Context(), tx) != ErrConflict || transientChanges(t, tx) != before {
				t.Fatal("unexpected change on an unsuitable source")
			}
		})
	}
	s.check(t, db.SQL())
}

func TestAdvanceSplitPhaseMain(t *testing.T) {
	db, s := progressFixture(t)
	tx := inventoryTx(t, db.SQL())
	_, err := tx.ExecContext(t.Context(), `CREATE TEMP TABLE instance(dummy);
		CREATE TEMP TABLE database_role(dummy);
		CREATE TEMP TABLE split_attempts AS SELECT * FROM main.split_attempts`)
	platformOK(t, err)
	platformOK(t, s.advance(t.Context(), tx))
	var untouched bool
	platformOK(t, tx.QueryRowContext(t.Context(), `SELECT phase='admitted' FROM temp.split_attempts`).Scan(&untouched))
	if !untouched {
		t.Fatal("changed the shadow register")
	}
	s.from, s.revision, s.oldTag = s.to, 1, s.newTag
	s.check(t, tx)
}

func TestAdvanceSplitPhaseInvalidPredecessor(t *testing.T) {
	db, base := progressFixture(t)
	// Deliberately match the supplied values to the row. A plain stale-value
	// failure would not prove enforcement of the phase/revision contract.
	for _, tc := range []struct {
		name, from, to string
		rev, at, prev  int64
	}{
		{"wrong-revision", "publishing_intent", "backup_started", 2, 5, 6},
		{"admission-drift", "admitted", "publishing_intent", 0, 5, 6},
		{"zero-admission", "admitted", "publishing_intent", 0, 0, 0},
		{"before-admission", "backup_started", "staging_started", 2, 5, 4},
		{"staging", "staging_started", "completed", 3, 5, 6},
		{"aborted", "aborted", "publishing_intent", 1, 5, 6},
		{"completed", "completed", "staging_started", 4, 5, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(t.Context(), `PRAGMA ignore_check_constraints=ON`)
			platformOK(t, err)
			_, err = tx.ExecContext(t.Context(), `UPDATE main.split_attempts SET phase=?, revision=?, admitted_ms=?, changed_ms=?`,
				tc.from, tc.rev, tc.at, tc.prev)
			platformOK(t, err)
			_, err = tx.ExecContext(t.Context(), `PRAGMA ignore_check_constraints=OFF`)
			platformOK(t, err)
			s := base
			s.from, s.to, s.revision, s.admitted, s.previous, s.next = tc.from, tc.to, tc.rev, tc.at, tc.prev, 8
			s.check(t, tx)
			before := transientChanges(t, tx)
			if s.advance(t.Context(), tx) != ErrConflict || transientChanges(t, tx) != before {
				t.Fatal("advanced from an unsupported predecessor")
			}
		})
	}
}

func TestAdvanceSplitPhaseRefusals(t *testing.T) {
	db, base := progressFixture(t)
	// Start beyond admission so the two timestamps and both tags differ.
	base.from, base.to, base.revision, base.previous, base.next = "publishing_intent", "backup_started", 1, 7, 9
	base.oldTag, base.newTag = base.newTag, bytes.Repeat([]byte{2}, 32)
	_, err := db.SQL().ExecContext(t.Context(), `UPDATE main.split_attempts SET phase=?, revision=?, changed_ms=?, phase_tag=?`,
		base.from, base.revision, base.previous, base.oldTag)
	platformOK(t, err)
	base.check(t, db.SQL())
	// Change only one stored field while keeping the submitted step valid.
	for _, tc := range []struct{ name, setup string }{
		{"stored-revision", `UPDATE main.split_attempts SET revision=2`},
		{"stored-phase", `UPDATE main.split_attempts SET phase='backup_started'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, db.SQL())
			_, err := tx.ExecContext(t.Context(), tc.setup)
			platformOK(t, err)
			before := transientChanges(t, tx)
			if base.advance(t.Context(), tx) != ErrConflict || transientChanges(t, tx) != before {
				t.Fatal("ignored a stored predecessor field")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*progressStep)
	}{
		{"attempt", func(s *progressStep) { s.attempt = NewID("split") }},
		{"installation", func(s *progressStep) { s.installation = NewID("inst") }},
		{"approval", func(s *progressStep) { s.approval = NewID("apv") }},
		{"phase", func(s *progressStep) { s.from, s.to, s.revision = "backup_started", "staging_started", 2 }},
		{"unknown", func(s *progressStep) { s.to = "unknown" }},
		{"self", func(s *progressStep) { s.to = s.from }},
		{"reverse", func(s *progressStep) { s.to = "admitted" }},
		{"skip", func(s *progressStep) { s.to = "staging_started" }},
		{"abort", func(s *progressStep) { s.to = "aborted" }},
		{"complete", func(s *progressStep) { s.to = "completed" }},
		{"next-revision", func(s *progressStep) { s.revision++ }},
		{"negative-revision", func(s *progressStep) { s.revision = -1 }},
		{"admission", func(s *progressStep) { s.admitted++ }},
		{"previous", func(s *progressStep) { s.previous++ }},
		{"clock-regression", func(s *progressStep) { s.next = s.previous - 1 }},
		{"old-tag", func(s *progressStep) { s.oldTag = make([]byte, 32) }},
		{"short-tag", func(s *progressStep) { s.oldTag = s.oldTag[:31] }},
		{"missing-tag", func(s *progressStep) { s.newTag = nil }},
		{"long-tag", func(s *progressStep) { s.newTag = make([]byte, 33) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, db.SQL())
			before := transientChanges(t, tx)
			s := base
			tc.change(&s)
			if s.advance(t.Context(), tx) != ErrConflict || transientChanges(t, tx) != before {
				t.Fatal("unexpected transition or unmasked failure")
			}
			base.check(t, tx)
		})
	}
}
