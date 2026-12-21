package store

import (
	"bytes"
	"context"
	"database/sql"
	"testing"
)

func checkTerminalRead(t *testing.T, tx *sql.Tx, s SplitTerminal, tag []byte, want error) {
	t.Helper()
	before := transientChanges(t, tx)
	old := bytes.Clone(tag)
	if got := CheckSplitTerminal(t.Context(), tx, s, tag); got != want {
		t.Fatalf("terminal read: got %v, want %v", got, want)
	}
	if transientChanges(t, tx) != before || !bytes.Equal(tag, old) {
		t.Fatal("terminal read changed the transaction or borrowed tag")
	}
}

func TestCheckSplitTerminalSnapshots(t *testing.T) {
	for _, to := range []string{"completed", "aborted"} {
		t.Run(to, func(t *testing.T) {
			ctx := t.Context()
			f := newTerminalFixture(t, to)
			prior := NewID("split")
			approval := splitAttemptApproval(t, f.DB, prior)
			_, err := f.SQL().ExecContext(ctx, insertSplitAttemptFixture, prior, f.installation, approval, []byte{2}, "aborted", 2, 3, 1)
			platformOK(t, err)
			pinned := splitUsersReader(t, f.DB)
			checkTerminalRead(t, pinned, f.step, f.newTag, ErrConflict)
			tx := inventoryTx(t, f.SQL())
			checkTerminalRead(t, tx, f.step, f.newTag, ErrConflict)
			platformOK(t, f.finish(ctx, tx))
			checkTerminalRead(t, tx, f.step, f.newTag, nil)
			checkTerminalRead(t, tx, f.step, f.oldTag, ErrConflict)
			checkTerminalRead(t, splitUsersReader(t, f.DB), f.step, f.newTag, ErrConflict)
			platformOK(t, tx.Rollback())
			checkTerminalRead(t, splitUsersReader(t, f.DB), f.step, f.newTag, ErrConflict)

			tx = inventoryTx(t, f.SQL())
			platformOK(t, f.finish(ctx, tx))
			checkTerminalRead(t, tx, f.step, f.newTag, nil)
			platformOK(t, tx.Commit())
			checkTerminalRead(t, pinned, f.step, f.newTag, ErrConflict)
			fresh := splitUsersReader(t, f.DB)
			checkTerminalRead(t, fresh, f.step, f.newTag, nil)
			checkTerminalRead(t, fresh, f.step, f.oldTag, ErrConflict)

			// The previous changed_ms has been replaced. Another plausible
			// value is indistinguishable here; the witness must bind it.
			s := f.step
			s.PreviousMS = s.AdmittedMS
			checkTerminalRead(t, fresh, s, f.newTag, nil)
			s.PreviousMS = s.NextMS
			checkTerminalRead(t, fresh, s, f.newTag, nil)
			s.PreviousMS++
			checkTerminalRead(t, fresh, s, f.newTag, ErrConflict)
			s.PreviousMS = s.AdmittedMS - 1
			checkTerminalRead(t, fresh, s, f.newTag, ErrConflict)
		})
	}
}

func TestCheckSplitTerminalFreshness(t *testing.T) {
	f := newTerminalFixture(t, "aborted")
	ctx := t.Context()
	tx := inventoryTx(t, f.SQL())
	platformOK(t, f.finish(ctx, tx))
	platformOK(t, tx.Commit())
	pinned := splitUsersReader(t, f.DB)
	checkTerminalRead(t, pinned, f.step, f.newTag, nil)

	// A later attempt leaves the terminal row intact. The pinned snapshot
	// cannot see the new open slot; only a fresh reader can exclude it.
	next := NewID("split")
	approval := splitAttemptApproval(t, f.DB, next)
	_, err := f.SQL().ExecContext(ctx, insertSplitAttemptFixture, next, f.installation, approval, []byte{2}, "admitted", 10, 10, 0)
	platformOK(t, err)
	checkTerminalRead(t, pinned, f.step, f.newTag, nil)
	checkTerminalRead(t, splitUsersReader(t, f.DB), f.step, f.newTag, ErrConflict)
}

func TestCheckSplitTerminalInputs(t *testing.T) {
	f := newTerminalFixture(t, "completed")
	ctx := t.Context()
	tx := inventoryTx(t, f.SQL())
	platformOK(t, f.finish(ctx, tx))
	checkTerminalRead(t, tx, f.step, f.newTag, nil)
	for _, tc := range []struct {
		name string
		edit func(*SplitTerminal)
	}{
		{"attempt", func(s *SplitTerminal) { s.AttemptID = NewID("split") }},
		{"installation", func(s *SplitTerminal) { s.InstallationID = NewID("inst"); s.Role.PlatformInstanceID = s.InstallationID }},
		{"approval", func(s *SplitTerminal) { s.ApprovalID = NewID("apv") }},
		{"tenant", func(s *SplitTerminal) { s.Role.TenantID = NewID("tenant") }},
		{"platform-link", func(s *SplitTerminal) { s.Role.PlatformInstanceID = NewID("inst") }},
		{"instance", func(s *SplitTerminal) { s.InstanceID = NewID("inst") }},
		{"preparing", func(s *SplitTerminal) { s.Role.Preparing = true }},
		{"other-terminal", func(s *SplitTerminal) { s.To = "aborted" }},
		{"nonterminal", func(s *SplitTerminal) { s.To = "staging_started" }},
		{"admission", func(s *SplitTerminal) { s.AdmittedMS++ }},
		{"changed", func(s *SplitTerminal) { s.NextMS++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := f.step
			tc.edit(&s)
			checkTerminalRead(t, tx, s, f.newTag, ErrConflict)
		})
	}
	for _, tag := range [][]byte{nil, f.newTag[:31], make([]byte, 33), f.oldTag} {
		checkTerminalRead(t, tx, f.step, tag, ErrConflict)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if CheckSplitTerminal(nil, tx, f.step, f.newTag) != ErrConflict ||
		CheckSplitTerminal(canceled, tx, f.step, f.newTag) != ErrConflict ||
		CheckSplitTerminal(ctx, nil, f.step, f.newTag) != ErrConflict {
		t.Fatal("accepted missing context, cancellation or nil transaction")
	}
	platformOK(t, tx.Commit())
	if CheckSplitTerminal(ctx, tx, f.step, f.newTag) != ErrConflict {
		t.Fatal("accepted ended transaction")
	}
	conn, err := f.SQL().Conn(ctx)
	platformOK(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
	platformOK(t, err)
	tx, err = conn.BeginTx(ctx, nil)
	platformOK(t, err)
	defer tx.Rollback()
	checkTerminalRead(t, tx, f.step, f.newTag, ErrConflict)
	platformOK(t, tx.Rollback())
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=ON`)
	platformOK(t, err)
}
