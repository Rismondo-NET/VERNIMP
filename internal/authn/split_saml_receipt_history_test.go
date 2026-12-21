package authn

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSplitSAMLReceiptHistory(t *testing.T) {
	ctx := t.Context()
	f, earlier := newSAMLReceipt(t)
	old := audit.Head{Seq: 2, Rows: 2, Hash: strings.Repeat("bc", 32)}
	// Even correctly chained but contradictory receipt rows must block the
	// next writer. Use only new synthetic appends; never rewrite a row.
	for name, change := range map[string]func(audit.Event) audit.Event{
		"actor":          func(e audit.Event) audit.Event { e.Actor = "anonymous"; return e },
		"outcome":        func(e audit.Event) audit.Event { e.Outcome = "ok"; return e },
		"user":           func(e audit.Event) audit.Event { e.ObjectID = store.NewID("usr"); return e },
		"wrong hash":     func(e audit.Event) audit.Event { e.Detail["platformHash"] = f.work.Intent.Hash; return e },
		"future":         func(e audit.Event) audit.Event { e.Detail["platformSeq"] = f.platform.Seq + 2; return e },
		"correlation":    func(e audit.Event) audit.Event { e.Detail["correlationId"] = f.work.Intent.CorrelationID; return e },
		"reason":         func(e audit.Event) audit.Event { e.Detail["reason"] = "reconcile"; return e },
		"generation":     func(e audit.Event) audit.Event { e.Detail["generation"] = 2; return e },
		"tenant":         func(e audit.Event) audit.Event { e.Detail["tenantId"] = splitSecond; return e },
		"instance drift": func(e audit.Event) audit.Event { e.Detail["cellInstanceId"] = store.NewID("inst"); return e },
		"rows":           func(e audit.Event) audit.Event { e.Detail["cellRows"] = 3; return e },
		"genesis":        func(e audit.Event) audit.Event { e.Detail["cellHash"] = audit.GenesisHash; return e },
		"alias":          func(e audit.Event) audit.Event { e.Detail["CellSeq"] = old.Seq; return e },
		"missing":        func(e audit.Event) audit.Event { delete(e.Detail, "reason"); return e },
		"oversize":       func(e audit.Event) audit.Event { e.Detail["extra"] = strings.Repeat("a", samlReceiptLimit); return e },
		"duplicate":      func(e audit.Event) audit.Event { return e },
	} {
		t.Run(name, func(t *testing.T) {
			x := f
			err := x.s.DB.Tx(ctx, func(tx *sql.Tx) error {
				e := change(samlReceiptEvent(earlier, x.prior.CellInstanceID, old))
				accessOK(t, x.s.Audit.AppendTx(ctx, tx, e))
				if name == "duplicate" {
					accessOK(t, x.s.Audit.AppendTx(ctx, tx, e))
				}
				x.platform = (samlReadFixture{tx: tx}).head(t)
				if _, err := SAMLRevocationWorkTx(ctx, tx, x.prior.PlatformInstanceID, x.platform); err != nil {
					t.Fatal("fixture did not pass intent and chain verification")
				}
				before := samlCount(t, tx, `SELECT total_changes()`)
				if x.record(ctx, tx) != store.ErrConflict || samlCount(t, tx, `SELECT total_changes()`) != before {
					t.Fatal("accepted contradictory receipt history")
				}
				return store.ErrConflict
			})
			if err != store.ErrConflict {
				t.Fatal("missing synthetic rollback")
			}
		})
	}
	// The earlier intent's valid observation must not swallow a later one
	// for the same user, instance and generation.
	accessOK(t, f.s.Audit.Append(ctx, samlReceiptEvent(earlier, f.prior.CellInstanceID, old)))
	h, all := samlReceiptWork(t, f.s, f.prior.PlatformInstanceID)
	f.platform = h
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }))
	next, again := samlReceiptWork(t, f.s, f.prior.PlatformInstanceID)
	if next.Seq != h.Seq+1 || !slices.Equal(again, all) {
		t.Fatal("independent observations merged")
	}
	f.platform = next
	f.cell.Seq++
	f.cell.Rows++
	f.cell.Hash = strings.Repeat("cd", 32)
	f.check = func(context.Context, SAMLRevocationTarget, store.SplitCellDirectoryBinding, SAMLRevocationIntent, audit.Head) error {
		t.Fatal("already receipted intent reached checker with replacement evidence")
		return nil
	}
	f.refuse(t)
}

func TestSplitSAMLReceiptInputs(t *testing.T) {
	ctx := t.Context()
	f, _ := newSAMLReceipt(t)
	tx, err := f.s.DB.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	defer tx.Rollback()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if f.record(nil, tx) != store.ErrConflict || f.record(canceled, tx) != store.ErrConflict || f.record(ctx, nil) != store.ErrConflict {
		t.Fatal("invalid context or transaction accepted")
	}
	for _, service := range []*Service{nil, New(f.s.DB, f.s.Clock, f.s.Audit), {split: true, DB: f.s.DB, Clock: f.s.Clock}, {split: true, DB: f.s.DB, Audit: f.s.Audit}} {
		x := f
		x.s = service
		if x.record(ctx, tx) != store.ErrConflict {
			t.Fatal("non-platform or incomplete service accepted")
		}
	}
	accessOK(t, f.record(ctx, tx))
	f.platform = (samlReadFixture{tx: tx}).head(t)
	if f.record(ctx, tx) != store.ErrConflict {
		t.Fatal("duplicate within writer")
	}
	accessOK(t, tx.Rollback())
	if f.record(ctx, tx) != store.ErrConflict {
		t.Fatal("closed writer accepted")
	}
}

func TestSplitSAMLReceiptReason(t *testing.T) {
	ctx := t.Context()
	f, _ := newSAMLReceipt(t)
	// A genuine intent and a currently disabled account are not sufficient
	// when the historical reason was different.
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		return f.s.samlRevocationIntentsTx(ctx, tx, f.prior.UserID, []samlAssignmentDelta{{Target: f.work.Target, Change: samlIncomplete}})
	}))
	h, items := samlReceiptWork(t, f.s, f.prior.PlatformInstanceID)
	if len(items) != 3 || items[2].Intent.Reason != SAMLRevokeIncomplete {
		t.Fatal("missing independently chained non-blocked intent")
	}
	f.platform, f.work = h, items[2]
	f.check = func(context.Context, SAMLRevocationTarget, store.SplitCellDirectoryBinding, SAMLRevocationIntent, audit.Head) error {
		t.Fatal("unrelated intent reached cell checker")
		return nil
	}
	f.refuse(t)
	f.work.Intent.Reason = SAMLRevokeBlocked
	f.refuse(t)
}

func TestSplitSAMLReceiptConcurrent(t *testing.T) {
	ctx := t.Context()
	f, _ := newSAMLReceipt(t)
	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			results <- f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) })
		}()
	}
	close(start)
	a, b := <-results, <-results
	if !(a == nil && b == store.ErrConflict || b == nil && a == store.ErrConflict) {
		t.Fatal("expected one commit and one conflict")
	}
	h, work := samlReceiptWork(t, f.s, f.prior.PlatformInstanceID)
	if h.Seq != f.platform.Seq+1 || len(work) != 2 || work[1] != f.work {
		t.Fatal("unexpected concurrent result")
	}
	f.platform = h
	f.refuse(t)
}
