package store_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (f viewerFixture) writerCheck(t *testing.T, tx *sql.Tx, h audit.Head, before int64) error {
	t.Helper()
	n := viewerChanges(t, tx)
	err := store.CheckSplitSAMLGuestViewerWriter(t.Context(), tx, f.b, authn.SourceDirectory, f.p, h.Seq, h.Hash, before)
	if viewerChanges(t, tx) != n {
		t.Fatal("writer check mutated the fixture")
	}
	return err
}

func TestCheckSplitSAMLGuestViewerWriter(t *testing.T) {
	t.Parallel()
	ctx, f := t.Context(), stagedViewer(t, nil)
	var head audit.Head
	var before int64
	w := audit.New(f.cell, clock.NewFake(store.T(20)))
	observed := false
	w.Observe(func(context.Context, *sql.Tx, audit.Event, time.Time) error {
		observed = true
		return nil
	})
	viewerOK(t, f.cell.Tx(ctx, func(tx *sql.Tx) error {
		before = viewerChanges(t, tx)
		f.apply(t, tx, nil)
		if f.writerCheck(t, tx, audit.Head{Seq: f.p.StagedSeq + 1, Hash: viewerWrongHash}, before) != store.ErrConflict {
			t.Fatal("accepted before append")
		}
		viewerOK(t, w.AppendTx(ctx, tx, f.event(true)))
		head = viewerHead(t, tx)
		if !observed || viewerChanges(t, tx)-before != 2 {
			t.Fatal("unexpected writer effects")
		}
		f.check(t, tx, head, store.ErrConflict)
		for _, wrong := range []int64{-1, before + 1, before + 2} {
			if f.writerCheck(t, tx, head, wrong) != store.ErrConflict {
				t.Fatal("wrong changes baseline accepted")
			}
		}
		for name, change := range map[string]func(*viewerFixture){
			"role":       func(g *viewerFixture) { g.b.UserRole = "admin" },
			"created":    func(g *viewerFixture) { g.p.Created = store.T(9) },
			"generation": func(g *viewerFixture) { g.p.Generation++ },
			"receipt":    func(g *viewerFixture) { g.p.ReceiptHash = viewerWrongHash },
			"clock":      func(g *viewerFixture) { g.p.Now = store.T(19) },
			"verifier":   func(g *viewerFixture) { g.p.CheckSnapshot = nil },
		} {
			g := f
			change(&g)
			if g.writerCheck(t, tx, head, before) != store.ErrConflict {
				t.Fatalf("wrong %s accepted", name)
			}
		}
		if f.writerCheck(t, tx, audit.Head{Seq: head.Seq, Hash: viewerWrongHash}, before) != store.ErrConflict {
			t.Fatal("wrong head accepted")
		}
		return f.writerCheck(t, tx, head, before)
	}))
	fresh := store.GuestViewerReader(t, f.cell)
	f.check(t, fresh, head, nil)
	if f.writerCheck(t, fresh, head, before) != store.ErrConflict {
		t.Fatal("fresh reader substituted for the writer")
	}
	f.peer(t, fresh)
}

func TestCheckSplitSAMLGuestViewerWriterRollback(t *testing.T) {
	t.Parallel()
	copyViewer := stagedViewerCopies(t)
	for _, name := range []string{"projection", "reference", "peer", "restored", "schema", "wrong-event", "successor", "query-only"} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), copyViewer(t)
			clk := clock.NewFake(store.T(20))
			w := audit.New(f.cell, clk)
			var appended audit.Head
			var observed bool
			w.Observe(func(ctx context.Context, tx *sql.Tx, _ audit.Event, _ time.Time) error {
				appended = viewerHead(t, tx)
				var err error
				switch name {
				case "projection":
					err = store.RecordDirectoryVerification(ctx, tx, f.b.UserID, clk.Now())
				case "reference":
					_, err = tx.ExecContext(ctx, `UPDATE mcp_tokens SET created_by=? WHERE id='manual'`, f.b.UserID)
				case "peer":
					_, err = tx.ExecContext(ctx, `UPDATE users SET directory_verified_ms=4 WHERE username='fixture:first'`)
				case "restored":
					_, err = tx.ExecContext(ctx, `UPDATE users SET display_name='fixture' WHERE created_ms=10;
						UPDATE users SET display_name='' WHERE created_ms=10`)
				case "schema":
					_, err = tx.ExecContext(ctx, `CREATE TABLE fixture_extra(actor TEXT REFERENCES users(id))`)
				case "successor":
					err = audit.New(f.cell, clk).AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "fixture.extra"})
				case "query-only":
					_, err = tx.ExecContext(ctx, `PRAGMA query_only=ON`)
				}
				observed = err == nil
				return err
			})
			err := f.cell.Tx(ctx, func(tx *sql.Tx) error {
				before := viewerChanges(t, tx)
				f.apply(t, tx, nil)
				e := f.event(true)
				if name == "wrong-event" {
					e.Detail["generation"] = 8
				}
				viewerOK(t, w.AppendTx(ctx, tx, e))
				if !observed || appended.Seq != f.p.StagedSeq+1 {
					t.Fatal("observer did not see the new event")
				}
				delta := viewerChanges(t, tx) - before
				want := int64(3)
				switch name {
				case "schema", "wrong-event", "query-only":
					want = 2
				case "restored":
					want = 4
				}
				if delta != want {
					t.Fatal("unexpected effects before the writer check")
				}
				// Isolate the state predicates from the additional DML guard.
				if (name == "projection" || name == "reference" || name == "successor") &&
					f.writerCheck(t, tx, appended, before+delta-2) != store.ErrConflict {
					t.Fatal("observer change rejected by change count alone")
				}
				return f.writerCheck(t, tx, appended, before)
			})
			if err != store.ErrConflict {
				t.Fatal("expected rollback from the writer check itself")
			}
			fresh := store.GuestViewerReader(t, f.cell)
			f.disabled(t, fresh)
			f.peer(t, fresh)
			f.check(t, fresh, appended, store.ErrConflict)
		})
	}
}
