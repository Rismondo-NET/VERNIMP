package audit

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The refusal must precede any write, not just disappear on caller rollback.
func refuseWithdrawalAppend(t *testing.T, w *Writer, tx *sql.Tx, o DirectoryWithdrawalOrder, effects DirectoryWithdrawalEffects) error {
	t.Helper()
	ctx := t.Context()
	var before, after int64
	if err := tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	w.Observe(func(context.Context, *sql.Tx, Event, time.Time) error {
		t.Fatal("observer called on preflight refusal")
		return nil
	})
	err := w.AppendDirectoryWithdrawalTx(ctx, tx, o, effects)
	if err != store.ErrConflict || tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after) != nil || before != after {
		t.Fatal("expected conflict before any write")
	}
	return err
}

func TestAppendDirectoryWithdrawalTxInputs(t *testing.T) {
	ctx := t.Context()
	w, o := withdrawalFixture(t)
	effects := DirectoryWithdrawalEffects{Disabled: true}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	ro := withdrawalReader(t, w)
	refuseWithdrawalAppend(t, w, ro, o, effects)
	if ro.Rollback() != nil || w.AppendDirectoryWithdrawalTx(ctx, ro, o, effects) != store.ErrConflict ||
		w.AppendDirectoryWithdrawalTx(ctx, nil, o, effects) != store.ErrConflict {
		t.Fatal("accepted absent or closed transaction")
	}
	err := w.db.Tx(ctx, func(tx *sql.Tx) error {
		if w.AppendDirectoryWithdrawalTx(nil, tx, o, effects) != store.ErrConflict ||
			w.AppendDirectoryWithdrawalTx(canceled, tx, o, effects) != store.ErrConflict ||
			(*Writer)(nil).AppendDirectoryWithdrawalTx(ctx, tx, o, effects) != store.ErrConflict {
			t.Fatal("accepted missing writer or invalid context")
		}
		platform := New(w.db, w.clk)
		platform.BindTenantJournals(map[string]TenantJournal{})
		for _, bad := range []*Writer{platform, New(nil, w.clk), New(w.db, nil), New(w.db, clock.NewFake(store.T(0)))} {
			refuseWithdrawalAppend(t, bad, tx, o, effects)
		}
		for _, change := range []func(*DirectoryWithdrawalOrder){
			func(p *DirectoryWithdrawalOrder) { p.UserID = "usr_short" },
			func(p *DirectoryWithdrawalOrder) { p.CorrelationID = p.UserID },
			func(p *DirectoryWithdrawalOrder) { p.Generation = 0 },
			func(p *DirectoryWithdrawalOrder) { p.PlatformSeq = 0 },
			func(p *DirectoryWithdrawalOrder) { p.PlatformHash = GenesisHash },
			func(p *DirectoryWithdrawalOrder) { p.PlatformHash = strings.ToUpper(p.PlatformHash) },
		} {
			bad := o
			change(&bad)
			refuseWithdrawalAppend(t, New(w.db, w.clk), tx, bad, effects)
		}
		for _, bad := range []DirectoryWithdrawalEffects{
			{}, {StandingRetained: 1}, {Disabled: true, GroupsRemoved: -1}, {Disabled: true, TokensRevoked: -1},
			{Disabled: true, SinglesRevoked: -1}, {Disabled: true, StandingRetained: -1},
		} {
			refuseWithdrawalAppend(t, New(w.db, w.clk), tx, o, bad)
		}
		return store.ErrConflict
	})
	if err != store.ErrConflict {
		t.Fatal("expected input checks in caller transaction")
	}
}

func TestAppendDirectoryWithdrawalTxCell(t *testing.T) {
	for name, setup := range map[string]string{
		"query-only":     `PRAGMA query_only=ON`,
		"dirty":          `PRAGMA read_uncommitted=ON`,
		"ignored-checks": `PRAGMA ignore_check_constraints=ON`,
		"deferred":       `PRAGMA defer_foreign_keys=ON`,
		"temp":           `CREATE TEMP VIEW audit_log AS SELECT * FROM main.audit_log`,
		"combined":       `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`,
		"preparing":      `UPDATE database_role SET role='platform',preparing=1,tenant_id=NULL,platform_instance_id=NULL`,
		"same-instance":  `UPDATE database_role SET platform_instance_id=(SELECT instance_id FROM instance)`,
		"broken-prefix":  `INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(1,'fixture','fixture.prior','ok','invalid','invalid')`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			w, o := withdrawalFixture(t)
			err := w.db.Tx(ctx, func(tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, setup); err != nil {
					t.Fatal(err)
				}
				return refuseWithdrawalAppend(t, w, tx, o, DirectoryWithdrawalEffects{Disabled: true})
			})
			if err != store.ErrConflict {
				t.Fatal("expected caller rollback")
			}
		})
	}
}

func TestAppendDirectoryWithdrawalTxPriorReceipt(t *testing.T) {
	for _, mode := range []string{"duplicate", "correlation", "sequence", "hash", "malformed", "wrong-actor", "independent"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			w, o := withdrawalFixture(t)
			prior := o
			prior.CorrelationID, prior.PlatformSeq, prior.PlatformHash = store.NewID("pair"), o.PlatformSeq-1, strings.Repeat("cd", 32)
			if mode != "independent" {
				prior.UserID = store.NewID("usr")
			}
			switch mode {
			case "duplicate":
				prior = o
			case "correlation":
				prior.CorrelationID = o.CorrelationID
			case "sequence":
				prior.PlatformSeq = o.PlatformSeq
			case "hash":
				prior.PlatformHash = o.PlatformHash
			}
			e := withdrawalEvent(prior)
			if mode == "malformed" {
				delete(e.Detail, "disabled")
			}
			if mode == "wrong-actor" {
				e.Actor = "fixture"
			}
			appendStateFixtures(t, w, e)
			before := withdrawalHead(t, w)
			effects := DirectoryWithdrawalEffects{GroupsRemoved: 1}
			err := w.db.Tx(ctx, func(tx *sql.Tx) error {
				if mode != "independent" {
					return refuseWithdrawalAppend(t, w, tx, o, effects)
				}
				// Effects may have already produced audit facts in this writer.
				if err := w.AppendTx(ctx, tx, Event{Actor: "system", Action: "fixture.pending"}); err != nil {
					return err
				}
				return w.AppendDirectoryWithdrawalTx(ctx, tx, o, effects)
			})
			after := withdrawalHead(t, w)
			if mode != "independent" {
				if err != store.ErrConflict || after != before {
					t.Fatal("expected refusal without extending the chain")
				}
				return
			}
			if err != nil || after.Seq != before.Seq+2 {
				t.Fatal("expected both provisional events to commit")
			}
			fresh := withdrawalReader(t, w)
			checkWithdrawalReceipt(t, fresh, after, prior, nil)
			checkWithdrawalReceipt(t, fresh, after, o, nil)
		})
	}
}
