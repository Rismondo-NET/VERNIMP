package store

import (
	"bytes"
	"context"
	"database/sql"
	"testing"
)

// Synthetic register metadata, not authenticated orders or approval evidence.
type terminalFixture struct {
	*DB
	progressStep
	step SplitTerminal
}

func newTerminalFixture(t *testing.T, to string) terminalFixture {
	t.Helper()
	db, p := progressFixture(t)
	p.from, p.revision, p.previous, p.next = "staging_started", 3, 7, 9
	p.oldTag, p.newTag = bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	s := SplitTerminal{
		AttemptID: p.attempt, InstallationID: p.installation, ApprovalID: p.approval,
		Role: DatabaseRole{Role: "combined"}, InstanceID: p.installation, To: to,
		AdmittedMS: p.admitted, PreviousMS: p.previous, NextMS: p.next,
	}
	ctx := t.Context()
	_, err := db.SQL().ExecContext(ctx, `UPDATE main.split_attempts SET phase=?,revision=?,changed_ms=?,phase_tag=?`,
		p.from, p.revision, p.previous, p.oldTag)
	platformOK(t, err)
	if to == "completed" {
		s.InstanceID = NewID("inst")
		s.Role = DatabaseRole{Role: "tenant", TenantID: NewID("tenant"), PlatformInstanceID: p.installation}
		_, err = db.SQL().ExecContext(ctx, `UPDATE main.instance SET instance_id=?`, s.InstanceID)
		platformOK(t, err)
		platformOK(t, SetDatabaseRole(ctx, db.SQL(), DatabaseRole{Role: "combined"}, s.Role))
	}
	p.check(t, db.SQL())
	return terminalFixture{db, p, s}
}

func (f terminalFixture) finish(ctx context.Context, tx *sql.Tx) error {
	return FinishSplitPhase(ctx, tx, f.step, f.oldTag, f.newTag)
}

func (f terminalFixture) refuse(t *testing.T, tx *sql.Tx) {
	t.Helper()
	before := transientChanges(t, tx)
	if f.finish(t.Context(), tx) != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("expected a neutral refusal without writes")
	}
}

func TestFinishSplitPhase(t *testing.T) {
	for _, to := range []string{"completed", "aborted"} {
		t.Run(to, func(t *testing.T) {
			ctx := t.Context()
			f := newTerminalFixture(t, to)
			history := NewID("split")
			grant := splitAttemptApproval(t, f.DB, history)
			_, err := f.SQL().ExecContext(ctx, insertSplitAttemptFixture, history, f.installation, grant, []byte{2}, "aborted", 2, 3, 1)
			platformOK(t, err)
			reader := splitUsersReader(t, f.DB)
			f.check(t, reader)
			for _, commit := range []bool{false, true} {
				tx := inventoryTx(t, f.SQL())
				f.step.NextMS = f.previous // Equal milliseconds are legitimate.
				if commit {
					f.step.NextMS = f.next
				}
				before := transientChanges(t, tx)
				platformOK(t, f.finish(ctx, tx))
				if transientChanges(t, tx)-before != 1 || !bytes.Equal(f.oldTag, bytes.Repeat([]byte{3}, 32)) ||
					!bytes.Equal(f.newTag, bytes.Repeat([]byte{4}, 32)) {
					t.Fatal("unexpected changes or mutation of borrowed tags")
				}
				terminal := f.progressStep
				terminal.from, terminal.revision, terminal.previous, terminal.oldTag = to, 4, f.step.NextMS, f.newTag
				terminal.check(t, tx)
				f.refuse(t, tx) // not even an identical retry in the same writer
				f.check(t, splitUsersReader(t, f.DB))
				if !commit {
					platformOK(t, tx.Rollback())
					f.check(t, f.SQL())
					continue
				}
				platformOK(t, tx.Commit())
				f.check(t, reader)
				terminal.check(t, splitUsersReader(t, f.DB))
				stale := inventoryTx(t, f.SQL())
				f.refuse(t, stale)
				terminal.check(t, stale)
				var intact bool
				platformOK(t, stale.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.split_attempts
					WHERE attempt_id=? AND approval_id=? AND phase='aborted' AND revision=1 AND changed_ms=3 AND order_body=x'02')
					AND EXISTS(SELECT 1 FROM main.approvals WHERE id=? AND state='used' AND used_by=?)
					AND NOT EXISTS(SELECT 1 FROM main.audit_log)`, history, grant, f.approval, f.attempt).Scan(&intact))
				if !intact {
					t.Fatal("unexpected history, approval or audit change")
				}
			}
		})
	}
}

// Exercise the actual inactive B and F fixtures. The terminal CAS must not
// extend any verifier whose contract stops at staging_started/3.
func TestFinishSplitPhaseInactiveBoundaries(t *testing.T) {
	for _, to := range []string{"aborted", "completed"} {
		t.Run(to, func(t *testing.T) {
			f := newInactiveFixture(t)
			s := SplitTerminal{
				AttemptID: f.attempt, InstallationID: f.installation, ApprovalID: f.approval,
				Role: DatabaseRole{Role: "combined"}, InstanceID: f.installation, To: to,
				AdmittedMS: 4, PreviousMS: 5, NextMS: 7,
			}
			if to == "completed" {
				flip := inventoryTx(t, f.db.SQL())
				f.flip(t, flip)
				s.Role, s.InstanceID = f.tenant(), f.cell
				f.check(t, flip, s.Role, nil)
				platformOK(t, flip.Commit())
			}
			tx := inventoryTx(t, f.db.SQL())
			f.check(t, tx, s.Role, nil)
			platformOK(t, FinishSplitPhase(t.Context(), tx, s, make([]byte, 32), bytes.Repeat([]byte{4}, 32)))
			f.check(t, tx, s.Role, ErrConflict)
			platformOK(t, tx.Rollback())
			f.check(t, splitUsersReader(t, f.db), s.Role, nil)
		})
	}
}

// A disposable extra FK demonstrates why RowsAffected alone is insufficient.
// The helper detects the indirect write, but only the caller can undo it.
func TestFinishSplitPhaseIndirectChange(t *testing.T) {
	f := newTerminalFixture(t, "aborted")
	tx := inventoryTx(t, f.SQL())
	ctx := t.Context()
	_, err := tx.ExecContext(ctx, `CREATE UNIQUE INDEX terminal_phase ON split_attempts(phase);
		CREATE TABLE terminal_child(phase TEXT REFERENCES split_attempts(phase) ON UPDATE CASCADE);
		INSERT INTO terminal_child VALUES('staging_started')`)
	platformOK(t, err)
	before := transientChanges(t, tx)
	if f.finish(ctx, tx) != ErrConflict || transientChanges(t, tx)-before != 2 {
		t.Fatal("expected refusal after an indirect change")
	}
	platformOK(t, tx.Rollback())
	f.check(t, f.SQL())
}

func TestFinishSplitPhaseMain(t *testing.T) {
	f := newTerminalFixture(t, "completed")
	tx := inventoryTx(t, f.SQL())
	_, err := tx.ExecContext(t.Context(), `CREATE TEMP TABLE instance(dummy);
		CREATE TEMP TABLE database_role(dummy); CREATE TEMP TABLE approvals(dummy);
		CREATE TEMP TABLE split_attempts AS SELECT * FROM main.split_attempts`)
	platformOK(t, err)
	platformOK(t, f.finish(t.Context(), tx))
	var untouched bool
	platformOK(t, tx.QueryRowContext(t.Context(), `SELECT phase='staging_started' AND revision=3 FROM temp.split_attempts`).Scan(&untouched))
	if !untouched {
		t.Fatal("changed shadow register")
	}
}
