package store

import (
	"bytes"
	"context"
	"database/sql"
	"testing"
)

// Only structural test data: the fixture's hashes and tags are not proofs.
type completedFixture struct {
	inactiveFixture
	terminal SplitTerminal
	tag      []byte
}

func beforeCompletion(t *testing.T) completedFixture {
	t.Helper()
	return completionFor(compactCellFixture(t))
}

func completionFor(f inactiveFixture) completedFixture {
	return completedFixture{f, SplitTerminal{
		AttemptID: f.attempt, InstallationID: f.installation, ApprovalID: f.approval,
		Role: f.tenant(), InstanceID: f.cell, To: "completed", AdmittedMS: 4, PreviousMS: 5, NextMS: 7,
	}, bytes.Repeat([]byte{4}, 32)}
}

func (f completedFixture) finish(t *testing.T) *sql.Tx {
	t.Helper()
	tx := inventoryTx(t, f.db.SQL())
	platformOK(t, FinishSplitPhase(t.Context(), tx, f.terminal, make([]byte, 32), f.tag))
	return tx
}

// Construct each positive or negative event at insertion, never edit the log.
func (f completedFixture) appendCompletion(t *testing.T, tx *sql.Tx, change map[string]any) {
	t.Helper()
	var digest string
	platformOK(t, tx.QueryRowContext(t.Context(), `SELECT json_extract(objects,'$[4].id') FROM main.approvals WHERE action='activate_tenant_separation'`).Scan(&digest))
	detail := map[string]any{"version": 1, "plan_sha256": digest, "flip_seq": 11, "flip_hash": "fixture",
		"platform_seq": 3, "platform_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	e := map[string]any{
		"seq": 12, "ts": f.terminal.NextMS, "actor": "system:migration", "action": "migration.completed",
		"type": "split_attempt", "id": f.attempt, "outcome": "ok", "prev": "fixture", "hash": "fixture-completed",
	}
	for k, v := range change {
		if _, ok := detail[k]; ok {
			detail[k] = v
		} else if _, ok := e[k]; ok || k == "detail" {
			e[k] = v
		} else {
			t.Fatal("unknown completion fixture field")
		}
	}
	if _, ok := e["detail"]; !ok {
		e["detail"] = JSONString(detail)
	}
	_, err := tx.ExecContext(t.Context(), `INSERT INTO main.audit_log(seq,ts_ms,actor,action,object_type,object_id,outcome,prev_hash,hash,detail)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, e["seq"], e["ts"], e["actor"], e["action"], e["type"], e["id"], e["outcome"], e["prev"], e["hash"], e["detail"])
	platformOK(t, err)
}

func newCompletedFixture(t *testing.T) completedFixture {
	t.Helper()
	f := beforeCompletion(t)
	tx := f.finish(t)
	f.appendCompletion(t, tx, nil)
	platformOK(t, tx.Commit())
	return f
}

func checkCompleted(t *testing.T, tx *sql.Tx, terminal SplitTerminal, tag []byte, want error) {
	t.Helper()
	before, saved := transientChanges(t, tx), bytes.Clone(tag)
	if got := CheckSplitCompleted(t.Context(), tx, terminal, tag); got != want {
		t.Fatalf("completed read: got %v, want %v", got, want)
	}
	if transientChanges(t, tx) != before || !bytes.Equal(saved, tag) {
		t.Fatal("completed check changed the transaction or borrowed tag")
	}
}

func TestCheckSplitCompletedBoundary(t *testing.T) {
	f := beforeCompletion(t)
	pinned := splitUsersReader(t, f.db)
	f.check(t, pinned, f.tenant(), nil)
	checkCompleted(t, pinned, f.terminal, f.tag, ErrConflict)
	tx := f.finish(t)
	f.appendCompletion(t, tx, nil)
	checkTerminalRead(t, tx, f.terminal, f.tag, nil)
	checkCompleted(t, tx, f.terminal, f.tag, ErrConflict) // even a matching writer
	checkCompleted(t, splitUsersReader(t, f.db), f.terminal, f.tag, ErrConflict)
	platformOK(t, tx.Commit())
	checkCompleted(t, pinned, f.terminal, f.tag, ErrConflict)
	platformOK(t, pinned.Rollback())
	platformOK(t, f.db.Close())
	reader := splitUsersReader(t, f.db)
	before := trialAudit(t, reader)
	checkCompleted(t, reader, f.terminal, f.tag, nil)
	checkCompleted(t, reader, f.terminal, f.tag, nil)
	f.check(t, reader, f.tenant(), ErrConflict) // never extend F
	if !inactiveCheck(t.Context(), reader, `PRAGMA query_only`) || trialAudit(t, reader) != before {
		t.Fatal("reader mode or audit changed")
	}
}

func TestCheckSplitCompletedInputs(t *testing.T) {
	f := newCompletedFixture(t)
	reader, s := splitUsersReader(t, f.db), f.terminal
	checkCompleted(t, reader, s, f.tag, nil)
	for _, alter := range []func(*SplitTerminal){
		func(s *SplitTerminal) { s.AttemptID = NewID("split") },
		func(s *SplitTerminal) { s.ApprovalID = NewID("apv") },
		func(s *SplitTerminal) { s.InstanceID = NewID("inst") },
		func(s *SplitTerminal) { s.Role.TenantID = NewID("tenant") },
		func(s *SplitTerminal) { s.InstallationID = NewID("inst"); s.Role.PlatformInstanceID = s.InstallationID },
		func(s *SplitTerminal) { s.AdmittedMS++ },
		func(s *SplitTerminal) { s.NextMS++ },
		func(s *SplitTerminal) { s.To = "aborted" },
	} {
		other := s
		alter(&other)
		checkCompleted(t, reader, other, f.tag, ErrConflict)
	}
	for _, wrong := range [][]byte{nil, f.tag[:31], make([]byte, 32), make([]byte, 33)} {
		checkCompleted(t, reader, s, wrong, ErrConflict)
	}
	ctx := t.Context()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckSplitCompleted(nil, reader, s, f.tag) != ErrConflict || CheckSplitCompleted(canceled, reader, s, f.tag) != ErrConflict ||
		CheckSplitCompleted(ctx, nil, s, f.tag) != ErrConflict {
		t.Fatal("accepted missing transaction or unavailable context")
	}
	platformOK(t, reader.Rollback())
	if CheckSplitCompleted(ctx, reader, s, f.tag) != ErrConflict {
		t.Fatal("accepted ended transaction")
	}
}

func TestCheckSplitCompletedNotAborted(t *testing.T) {
	f := newTerminalFixture(t, "aborted")
	tx := inventoryTx(t, f.SQL())
	platformOK(t, f.finish(t.Context(), tx))
	platformOK(t, tx.Commit())
	reader := splitUsersReader(t, f.DB)
	checkTerminalRead(t, reader, f.step, f.newTag, nil)
	checkCompleted(t, reader, f.step, f.newTag, ErrConflict)
}
