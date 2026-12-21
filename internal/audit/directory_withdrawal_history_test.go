package audit

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func checkWithdrawalHistory(t *testing.T, tx *sql.Tx, current, observed Head, order DirectoryWithdrawalOrder, want error) {
	t.Helper()
	ctx := t.Context()
	var before, after int64
	if tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil {
		t.Fatal("missing baseline change count")
	}
	err := CheckDirectoryWithdrawalHistoryTx(ctx, tx, current, observed, order)
	if err != want || tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after) != nil || after != before {
		t.Fatalf("unexpected history check or mutation: conflict=%t wantConflict=%t", err == store.ErrConflict, want == store.ErrConflict)
	}
}

func TestCheckDirectoryWithdrawalHistoryTxBoundary(t *testing.T) {
	w, o := withdrawalFixture(t)
	other := o
	other.CorrelationID, other.PlatformSeq, other.PlatformHash = store.NewID("pair"), o.PlatformSeq-1, strings.Repeat("cd", 32)
	appendStateFixtures(t, w, withdrawalEvent(other))
	before := withdrawalHead(t, w)
	appendStateFixtures(t, w, withdrawalEvent(o))
	receipt := withdrawalHead(t, w)
	appendStateFixtures(t, w, Event{Actor: "system", Action: "fixture.observed"})
	observed := withdrawalHead(t, w)
	pinned := withdrawalReader(t, w)
	checkWithdrawalHistory(t, pinned, observed, receipt, o, nil)

	later := o
	later.CorrelationID, later.PlatformSeq, later.PlatformHash = store.NewID("pair"), o.PlatformSeq+1, strings.Repeat("ef", 32)
	appendStateFixtures(t, w, Event{Actor: "system", Action: "fixture.later"}, withdrawalEvent(later))
	current := withdrawalHead(t, w)
	checkWithdrawalHistory(t, pinned, current, observed, o, store.ErrConflict)
	checkWithdrawalHistory(t, pinned, observed, receipt, o, nil) // snapshot freshness is a caller responsibility
	fresh := withdrawalReader(t, w)
	checkWithdrawalHistory(t, fresh, current, receipt, o, nil)
	checkWithdrawalHistory(t, fresh, current, observed, o, nil)
	checkWithdrawalHistory(t, fresh, current, before, other, nil)
	// Both the anchor and the current receipt are genuine, but the receipt
	// did not yet exist at the claimed cutoff, even for the same user.
	checkWithdrawalHistory(t, fresh, current, before, o, store.ErrConflict)
	checkWithdrawalReceipt(t, fresh, current, later, nil)
	checkWithdrawalHistory(t, fresh, current, observed, later, store.ErrConflict)
	checkWithdrawalHistory(t, fresh, observed, receipt, o, store.ErrConflict)
	checkWithdrawalReceipt(t, fresh, current, o, nil)
	checkWithdrawalHistory(t, fresh, current, current, o, store.ErrConflict)
	if withdrawalHead(t, w) != current {
		t.Fatal("history check changed the chain")
	}
}

func TestCheckDirectoryWithdrawalHistoryTxAnchors(t *testing.T) {
	w, o := withdrawalFixture(t)
	appendStateFixtures(t, w, withdrawalEvent(o), Event{Actor: "system", Action: "fixture.observed"})
	observed := withdrawalHead(t, w)
	appendStateFixtures(t, w, Event{Actor: "system", Action: "fixture.current"})
	current := withdrawalHead(t, w)
	tx := withdrawalReader(t, w)
	checkWithdrawalHistory(t, tx, current, observed, o, nil)
	// A different real chain has the same receipt and length at the cutoff.
	peer, _ := withdrawalFixture(t)
	appendStateFixtures(t, peer, withdrawalEvent(o), Event{Actor: "system", Action: "fixture.other"})
	fork := withdrawalHead(t, peer)
	if fork.Hash == observed.Hash || fork.Seq != observed.Seq || fork.Rows != observed.Rows {
		t.Fatal("expected distinct fixture prefix of equal length")
	}
	for _, bad := range []Head{
		{}, fork, {Seq: observed.Seq, Hash: observed.Hash}, {Seq: observed.Seq, Hash: observed.Hash, Rows: current.Rows},
		{Seq: 1, Rows: 1, Hash: observed.Hash}, {Seq: observed.Seq, Rows: observed.Rows, Hash: current.Hash},
		{Seq: observed.Seq, Rows: observed.Rows, Hash: GenesisHash}, {Seq: current.Seq + 1, Rows: current.Rows + 1, Hash: current.Hash},
	} {
		checkWithdrawalHistory(t, tx, current, bad, o, store.ErrConflict)
	}
	for _, bad := range []Head{
		{Seq: current.Seq, Rows: observed.Rows, Hash: current.Hash}, {Seq: current.Seq, Rows: current.Rows, Hash: observed.Hash},
		{Seq: current.Seq + 1, Rows: current.Rows + 1, Hash: current.Hash},
	} {
		checkWithdrawalHistory(t, tx, bad, observed, o, store.ErrConflict)
	}
	wrong := o
	wrong.Generation++
	checkWithdrawalHistory(t, tx, current, observed, wrong, store.ErrConflict)
}

func TestCheckDirectoryWithdrawalHistoryTxSuffix(t *testing.T) {
	for _, mode := range []string{"duplicate", "collision", "malformed", "broken"} {
		t.Run(mode, func(t *testing.T) {
			w, o := withdrawalFixture(t)
			appendStateFixtures(t, w, withdrawalEvent(o))
			observed := withdrawalHead(t, w)
			var current Head
			if mode == "broken" {
				current = Head{Seq: 2, Rows: 2, Hash: strings.Repeat("f", 64)}
				_, err := w.db.SQL().ExecContext(t.Context(), `INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash)
					VALUES(1,'system','fixture.broken','ok',?,?)`, observed.Hash, current.Hash)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				suffix := o
				if mode != "duplicate" {
					suffix.UserID, suffix.CorrelationID, suffix.PlatformHash = store.NewID("usr"), store.NewID("pair"), strings.Repeat("cd", 32)
				}
				if mode == "malformed" {
					suffix.PlatformSeq++
				}
				e := withdrawalEvent(suffix)
				if mode == "malformed" {
					delete(e.Detail, "disabled")
				}
				appendStateFixtures(t, w, e)
				current = withdrawalHead(t, w)
			}
			checkWithdrawalHistory(t, withdrawalReader(t, w), current, observed, o, store.ErrConflict)
		})
	}
}

func TestCheckDirectoryWithdrawalHistoryTxReader(t *testing.T) {
	ctx := t.Context()
	w, o := withdrawalFixture(t)
	appendStateFixtures(t, w, withdrawalEvent(o))
	observed := withdrawalHead(t, w)
	appendStateFixtures(t, w, Event{Actor: "system", Action: "fixture.later"})
	current := withdrawalHead(t, w)
	tx := withdrawalReader(t, w)
	checkWithdrawalHistory(t, tx, current, observed, o, nil)
	if _, err := tx.ExecContext(ctx, `PRAGMA query_only=OFF`); err != nil {
		t.Fatal(err)
	}
	checkWithdrawalHistory(t, tx, current, observed, o, store.ErrConflict)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	fresh := withdrawalReader(t, w)
	if CheckDirectoryWithdrawalHistoryTx(nil, fresh, current, observed, o) != store.ErrConflict ||
		CheckDirectoryWithdrawalHistoryTx(canceled, fresh, current, observed, o) != store.ErrConflict ||
		CheckDirectoryWithdrawalHistoryTx(ctx, nil, current, observed, o) != store.ErrConflict || fresh.Rollback() != nil ||
		CheckDirectoryWithdrawalHistoryTx(ctx, fresh, current, observed, o) != store.ErrConflict {
		t.Fatal("expected neutral refusal on unusable input")
	}
}
