package approval

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (f *directoryApprovals) reader(t *testing.T) *sql.Tx {
	t.Helper()
	db, err := store.OpenReadOnly(t.Context(), f.s.DB.Path())
	if err != nil {
		t.Fatal("could not open synthetic tenant reader")
	}
	t.Cleanup(func() { db.Close() })
	return spentTx(t, db)
}

func (f *directoryApprovals) commitWithdrawal(t *testing.T) {
	t.Helper()
	if err := f.s.DB.Tx(t.Context(), func(tx *sql.Tx) error {
		_, err := f.withdraw(t, tx)
		return err
	}); err != nil {
		t.Fatal("synthetic withdrawal failed")
	}
}

func (f *directoryApprovals) readCheck(t *testing.T, tx *sql.Tx, want error) {
	t.Helper()
	ctx := t.Context()
	// A reader needs no service DB or audit writer; all evidence is in tx.
	s := &Service{Clock: f.clk}
	for range 2 {
		if err := s.CheckDirectoryApprovalsTx(ctx, tx, f.binding.UserID); err != want {
			t.Fatalf("unexpected approval readback, wanted success: %t", want == nil)
		}
		var unchanged bool
		if tx.QueryRowContext(ctx, `SELECT total_changes()=0`).Scan(&unchanged) != nil || !unchanged {
			t.Fatal("reader changed or ended the caller transaction")
		}
	}
}

func (f *directoryApprovals) fixtureChange(t *testing.T, query string, args ...any) {
	t.Helper()
	res, err := f.s.DB.SQL().ExecContext(t.Context(), query, args...)
	if err != nil {
		t.Fatal("synthetic change failed")
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatal("expected exactly one changed fixture row")
	}
}

func TestSplitDirectoryReadReconcile(t *testing.T) {
	ctx, f := t.Context(), newDirectoryApprovals(t)
	id := f.binding.UserID
	check := func(tx *sql.Tx, want error) {
		t.Helper()
		if err := f.s.CheckDirectoryReconcileTx(ctx, tx, id); err != want {
			t.Fatalf("unexpected reconciliation result, wanted success: %t", want == nil)
		}
	}
	before := f.reader(t)
	check(before, store.ErrConflict)
	for _, grant := range append([]string{f.standing[0]}, f.singles...) {
		f.fixtureChange(t, `UPDATE approvals SET expires_ms=? WHERE id=?`, store.Ms(f.clk.Now()), grant)
	}
	// The remaining matching-scope renewal was created by a peer, confirmed by id.
	check(f.reader(t), store.ErrConflict)
	f.fixtureChange(t, `UPDATE approvals SET expires_ms=? WHERE id=?`, store.Ms(f.clk.Now()), f.standing[1])
	given, err := f.s.GivenBy(ctx, f.s.DB.SQL(), id)
	if err != nil || len(given.Standing)+len(given.SingleUse) != 0 {
		t.Fatal("expected only a dormant responsibility")
	}
	check(f.reader(t), store.ErrConflict)
	f.fixtureChange(t, `UPDATE approvals SET expires_ms=? WHERE kind='standing' AND created_by=? AND expires_ms=0 AND id<>?`, store.Ms(f.clk.Now()), id, f.otherStanding)
	// The handed-over renewal belongs to the peer, despite its creator.
	check(before, store.ErrConflict)
	clean := f.reader(t)
	check(clean, nil)
	f.readCheck(t, clean, store.ErrConflict)
	writer := spentTx(t, f.s.DB)
	check(writer, store.ErrConflict)
	if err := writer.Rollback(); err != nil {
		t.Fatal(err)
	}
	f.fixtureChange(t, `UPDATE approvals SET expires_ms=? WHERE id=?`, store.Ms(f.clk.Now())+1, f.singles[0])
	fresh := f.reader(t)
	check(fresh, store.ErrConflict)
	f.clk.Advance(time.Millisecond)
	check(fresh, nil)
	f.fixtureChange(t, `UPDATE users SET disabled=1 WHERE id=?`, id)
	check(f.reader(t), store.ErrConflict)
}

func TestSplitDirectoryReadWithdrawal(t *testing.T) {
	f := newDirectoryApprovals(t)
	before := f.reader(t)
	f.readCheck(t, before, store.ErrConflict)
	f.commitWithdrawal(t)
	head := f.fresh(t, true)
	// A pinned snapshot stays pinned. Use a fresh reader after commit.
	f.readCheck(t, before, store.ErrConflict)
	after := f.reader(t)
	f.readCheck(t, after, nil)
	f.checkGrants(t, after, true)
	f.checkAlerts(t, after, f.standing...)
	if f.fresh(t, true) != head {
		t.Fatal("readback changed the journal or approval inventory")
	}
}

func TestSplitDirectoryReadScope(t *testing.T) {
	f := newDirectoryApprovals(t)
	f.commitWithdrawal(t)
	// The original scope no longer matched at withdrawal, so there was no
	// alert for this grant. A matching scope again requires its own episode.
	f.readCheck(t, f.reader(t), nil)
	f.fixtureChange(t, `UPDATE certificates SET name='changed' WHERE id='changed'`)
	f.readCheck(t, f.reader(t), store.ErrConflict)
}

func TestSplitDirectoryReadSingles(t *testing.T) {
	ctx, f := t.Context(), newDirectoryApprovals(t)
	// Deliberately run the alert sweep without withdrawing either open single.
	if err := f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.SetUserDisabled(ctx, tx, f.binding.UserID, true); err != nil {
			return err
		}
		_, err := f.s.ApproverChanged(ctx, tx, f.peer, f.binding.UserID, false)
		return err
	}); err != nil {
		t.Fatal("could not prepare alert-only fixture")
	}
	f.checkAlerts(t, f.s.DB.SQL(), f.standing...)
	f.readCheck(t, f.reader(t), store.ErrConflict)
	// The same snapshot crosses the exclusive expiry boundary only via Clock.
	f.fixtureChange(t, `UPDATE approvals SET expires_ms=? WHERE id=?`, store.Ms(f.at), f.singles[0])
	f.fixtureChange(t, `UPDATE approvals SET expires_ms=? WHERE id=?`, store.Ms(f.at)+1, f.singles[1])
	tx := f.reader(t)
	f.readCheck(t, tx, store.ErrConflict)
	f.clk.Advance(time.Millisecond)
	f.readCheck(t, tx, nil)
}

func TestSplitDirectoryReadTakeover(t *testing.T) {
	ctx, f := t.Context(), newDirectoryApprovals(t)
	f.commitWithdrawal(t)
	// The peer gave the dated approval, but the disabled user took it over.
	// The other direction is also present: handed is still active, no alert.
	f.readCheck(t, f.reader(t), nil)
	id := f.standing[1]
	expected, err := f.s.CheckStandingConfirmation(ctx, f.s.DB.SQL(), id, false)
	if err != nil || expected.Approver != f.binding.UserID {
		t.Fatal("unexpected current responsible account")
	}
	confirmed := WithConfirmation(ctx, authn.Confirmation{Method: "password", At: f.clk.Now()}, func(context.Context, store.Querier) error { return nil })
	grant, err := f.s.ConfirmStanding(confirmed, f.peer, expected)
	if err != nil || grant.approver() != f.peer {
		t.Fatal("fixture takeover failed")
	}
	after := f.reader(t)
	var closed bool
	if after.QueryRowContext(ctx, `SELECT state='closed' FROM alerts WHERE object_id=? AND condition=?`, id, ConditionApproverDisabled).Scan(&closed) != nil || !closed {
		t.Fatal("takeover did not close the previous episode")
	}
	f.readCheck(t, after, nil)
}

func TestSplitDirectoryReadStandingExpiry(t *testing.T) {
	f := newDirectoryApprovals(t)
	f.commitWithdrawal(t)
	f.fixtureChange(t, `UPDATE alerts SET state='closed',closed_ms=updated_ms WHERE object_id=?`, f.standing[1])
	tx := f.reader(t)
	f.clk.Advance(24*time.Hour - time.Millisecond)
	f.readCheck(t, tx, store.ErrConflict)
	f.clk.Advance(time.Millisecond)
	f.readCheck(t, tx, nil)
	// No end date on the other renewal: time alone never removes its alert duty.
	f.fixtureChange(t, `UPDATE alerts SET object_id=? WHERE object_id=?`, f.otherStanding, f.standing[0])
	f.readCheck(t, f.reader(t), store.ErrConflict)
}

func TestSplitDirectoryReadAlerts(t *testing.T) {
	for name, change := range map[string]string{
		"missing-takeover": `DELETE FROM alerts WHERE object_id=?`,
		"other-object":     `UPDATE alerts SET object_type='certificate' WHERE object_id=?`,
		"other-condition":  `UPDATE alerts SET condition='fixture' WHERE object_id=?`,
		"closed":           `UPDATE alerts SET state='closed',closed_ms=updated_ms WHERE object_id=?`,
		"closed-time":      `UPDATE alerts SET closed_ms=updated_ms WHERE object_id=?`,
		"no-episode":       `UPDATE alerts SET occurrences=0 WHERE object_id=?`,
		"empty-cause":      `UPDATE alerts SET message='' WHERE object_id=?`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newDirectoryApprovals(t)
			f.commitWithdrawal(t)
			f.fixtureChange(t, change, f.standing[1])
			f.readCheck(t, f.reader(t), store.ErrConflict)
		})
	}
}

func TestSplitDirectoryReadInputs(t *testing.T) {
	ctx, f := t.Context(), newDirectoryApprovals(t)
	f.commitWithdrawal(t)
	tx := f.reader(t)
	refuse := func(s *Service, ctx context.Context, tx *sql.Tx, user string) {
		t.Helper()
		if s.CheckDirectoryApprovalsTx(ctx, tx, user) != store.ErrConflict {
			t.Fatal("expected neutral readback refusal")
		}
	}
	id := f.binding.UserID
	refuse(nil, ctx, tx, id)
	refuse(&Service{}, ctx, tx, id)
	refuse(f.s, ctx, nil, id)
	refuse(f.s, ctx, tx, "")
	refuse(f.s, ctx, tx, store.NewID("usr"))
	refuse(f.s, ctx, tx, f.peer)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuse(f.s, cancelled, tx, id)
	f.readCheck(t, tx, nil)
	if tx.Rollback() != nil {
		t.Fatal("could not close reader")
	}
	refuse(f.s, ctx, tx, id)
	writer := spentTx(t, f.s.DB)
	refuse(f.s, ctx, writer, id)
}
