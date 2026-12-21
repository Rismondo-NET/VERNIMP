package audit

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func withdrawalFixture(t *testing.T) (*Writer, DirectoryWithdrawalOrder) {
	t.Helper()
	ctx := t.Context()
	_, db := newWriter(t)
	w := New(db, clock.NewFake(store.T(100)))
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		link := store.DatabaseRole{Role: "tenant", TenantID: store.NewID("tenant"), PlatformInstanceID: store.NewID("inst")}
		if err := store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, link); err != nil {
			return err
		}
		return store.CreateInstance(ctx, tx, store.NewID("inst"), store.T(1))
	})
	if err != nil {
		t.Fatal(err)
	}
	return w, DirectoryWithdrawalOrder{UserID: store.NewID("usr"), CorrelationID: store.NewID("pair"),
		Generation: 3, PlatformSeq: 1<<53 + 1, PlatformHash: strings.Repeat("ab", 32)}
}

// Use the producing app's map and types, not the reader's detail struct.
func withdrawalEvent(o DirectoryWithdrawalOrder) Event {
	return Event{Actor: "system:directory", Action: "directory.access_revoked", ObjectType: "user", ObjectID: o.UserID,
		Detail: map[string]any{"generation": o.Generation, "correlationId": o.CorrelationID, "platformSeq": o.PlatformSeq,
			"platformHash": o.PlatformHash, "disabled": true, "groups_removed": int64(0), "tokens_revoked": int64(0),
			"singles_revoked": 0, "standing_retained": 2}}
}

func withdrawalHead(t *testing.T, w *Writer) Head {
	t.Helper()
	h, err := w.Head(t.Context())
	if err != nil || h.Seq < 1 {
		t.Fatal("expected valid nonempty fixture chain")
	}
	return h
}

func withdrawalReader(t *testing.T, w *Writer) *sql.Tx {
	t.Helper()
	ro, err := store.OpenReadOnly(t.Context(), w.db.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	tx, err := ro.SQL().BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func checkWithdrawalReceipt(t *testing.T, tx *sql.Tx, head Head, o DirectoryWithdrawalOrder, want error) {
	t.Helper()
	changes := func() int64 {
		var n int64
		if tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n) != nil {
			t.Fatal("cannot read connection change count")
		}
		return n
	}
	before := changes()
	err := CheckDirectoryWithdrawalTx(t.Context(), tx, head, o)
	if err != want || changes() != before {
		t.Fatalf("unexpected event check or mutation: conflict=%t wantConflict=%t", err == store.ErrConflict, want == store.ErrConflict)
	}
}

func TestCheckDirectoryWithdrawalTxSnapshot(t *testing.T) {
	ctx := t.Context()
	w, o := withdrawalFixture(t)
	other := o
	other.CorrelationID, other.PlatformSeq, other.PlatformHash = store.NewID("pair"), 2, strings.Repeat("cd", 32)
	appendStateFixtures(t, w, withdrawalEvent(other))
	before := withdrawalHead(t, w)
	checkWithdrawalReceipt(t, withdrawalReader(t, w), before, o, store.ErrConflict)
	stop := errors.New("fixture rollback")
	var provisional Head
	err := w.db.Tx(ctx, func(tx *sql.Tx) error {
		if err := w.AppendTx(ctx, tx, withdrawalEvent(o)); err != nil {
			return err
		}
		v, err := verifyChain(ctx, tx)
		if err != nil || !v.OK || v.Rows != 2 {
			t.Fatal("missing provisional receipt")
		}
		provisional = Head{Seq: v.HeadSeq, Hash: v.Head, Rows: v.Rows}
		checkWithdrawalReceipt(t, tx, provisional, o, store.ErrConflict)
		return stop
	})
	if err != stop || withdrawalHead(t, w) != before {
		t.Fatal("rollback changed the committed chain")
	}
	checkWithdrawalReceipt(t, withdrawalReader(t, w), provisional, o, store.ErrConflict)
	if err := w.Append(WithoutActingTeam(WithActingTeam(ctx, "fixture")), withdrawalEvent(o)); err != nil {
		t.Fatal(err)
	}
	h := withdrawalHead(t, w)
	pinned := withdrawalReader(t, w)
	checkWithdrawalReceipt(t, pinned, h, o, nil)
	appendStateFixtures(t, w, Event{Actor: "system", Action: "fixture.later"})
	latest := withdrawalHead(t, w)
	checkWithdrawalReceipt(t, pinned, h, o, nil)
	checkWithdrawalReceipt(t, pinned, latest, o, store.ErrConflict)
	fresh := withdrawalReader(t, w)
	if CheckSnapshot(ctx, fresh, h.Seq, h.Hash) != nil {
		t.Fatal("older receipt is not a valid prefix anchor")
	}
	checkWithdrawalReceipt(t, fresh, h, o, store.ErrConflict)
	checkWithdrawalReceipt(t, fresh, latest, o, nil)
	checkWithdrawalReceipt(t, fresh, latest, other, nil)
	if withdrawalHead(t, w) != latest {
		t.Fatal("event check changed chain")
	}
}

func TestCheckDirectoryWithdrawalTxExpected(t *testing.T) {
	w, o := withdrawalFixture(t)
	appendStateFixtures(t, w, withdrawalEvent(o))
	h, tx := withdrawalHead(t, w), withdrawalReader(t, w)
	checkWithdrawalReceipt(t, tx, h, o, nil)
	for name, change := range map[string]func(*DirectoryWithdrawalOrder){
		"user":        func(p *DirectoryWithdrawalOrder) { p.UserID = store.NewID("usr") },
		"generation":  func(p *DirectoryWithdrawalOrder) { p.Generation++ },
		"correlation": func(p *DirectoryWithdrawalOrder) { p.CorrelationID = store.NewID("pair") },
		"sequence":    func(p *DirectoryWithdrawalOrder) { p.PlatformSeq-- },
		"hash":        func(p *DirectoryWithdrawalOrder) { p.PlatformHash = strings.Repeat("ed", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := o
			change(&wrong)
			checkWithdrawalReceipt(t, tx, h, wrong, store.ErrConflict)
		})
	}
	for _, wrong := range []Head{{}, {Seq: h.Seq, Hash: h.Hash}, {Seq: h.Seq, Rows: h.Rows, Hash: o.PlatformHash},
		{Seq: h.Seq + 1, Rows: h.Rows + 1, Hash: h.Hash}} {
		checkWithdrawalReceipt(t, tx, wrong, o, store.ErrConflict)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if CheckDirectoryWithdrawalTx(nil, tx, h, o) != store.ErrConflict || CheckDirectoryWithdrawalTx(ctx, tx, h, o) != store.ErrConflict ||
		CheckDirectoryWithdrawalTx(t.Context(), nil, h, o) != store.ErrConflict || tx.Rollback() != nil ||
		CheckDirectoryWithdrawalTx(t.Context(), tx, h, o) != store.ErrConflict {
		t.Fatal("expected neutral refusal for unusable inputs")
	}
}
