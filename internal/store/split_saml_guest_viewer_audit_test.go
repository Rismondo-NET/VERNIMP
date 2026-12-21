package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const viewerWrongHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// Produce independent append-only histories, including cryptographically valid
// events with incorrect semantics. Never edit an existing audit row.
func viewerEventDrift() map[string]func(*audit.Event) {
	return map[string]func(*audit.Event){
		"actor":       func(e *audit.Event) { e.Actor = "other" },
		"action":      func(e *audit.Event) { e.Action = "fixture.other" },
		"object":      func(e *audit.Event) { e.ObjectType = "tenant" },
		"id":          func(e *audit.Event) { e.ObjectID = store.NewID("usr") },
		"outcome":     func(e *audit.Event) { e.Outcome = "ok" },
		"generation":  func(e *audit.Event) { e.Detail["generation"] = 8 },
		"extra":       func(e *audit.Event) { e.Detail["other"] = true },
		"missing":     func(e *audit.Event) { delete(e.Detail, "tenantId") },
		"platform":    func(e *audit.Event) { e.Detail["platformHash"] = audit.GenesisHash },
		"platformSeq": func(e *audit.Event) { e.Detail["platformSeq"] = 2 },
		"timestamp":   func(e *audit.Event) { e.Detail["createdMs"] = "10" },
	}
}

func TestApplySplitSAMLGuestViewerEvidence(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*audit.Event, *audit.Event, *int64, *int64){
		"prior-actor":  func(a, e *audit.Event, _, _ *int64) { a.Actor = e.ObjectID },
		"prior-object": func(a, e *audit.Event, _, _ *int64) { a.ObjectID = e.ObjectID },
		"prior-stage":  func(a, _ *audit.Event, _, _ *int64) { a.Action = authn.SAMLGuestStagedAction },
		"prior-receipt": func(a, _ *audit.Event, _, _ *int64) {
			a.Action = authn.SAMLGuestStagedReceiptAction
		},
		"late-prior":  func(_, _ *audit.Event, at, _ *int64) { *at = 11 },
		"early-stage": func(_, _ *audit.Event, _, at *int64) { *at = 9 },
		"future":      func(_, _ *audit.Event, _, at *int64) { *at = 21 },
	}
	for name, drift := range viewerEventDrift() {
		cases[name] = func(_, e *audit.Event, _, _ *int64) { drift(e) }
	}
	for name, alter := range cases {
		t.Run(name, func(t *testing.T) {
			f := stagedViewer(t, alter)
			f.disabled(t, store.GuestViewerReader(t, f.cell))
			viewerOK(t, f.cell.Tx(t.Context(), func(tx *sql.Tx) error {
				f.apply(t, tx, store.ErrConflict)
				return nil
			}))
		})
	}
}

func TestCheckSplitSAMLGuestViewerEvidence(t *testing.T) {
	t.Parallel()
	f := stagedViewer(t, nil)
	copyCell := store.GuestViewerCopies(t, f.cell)
	cases := viewerEventDrift()
	cases["receipt"] = func(e *audit.Event) { e.Detail["receiptHash"] = f.p.PlatformHash }
	cases["receiptSeq"] = func(e *audit.Event) { e.Detail["receiptSeq"] = f.p.PlatformSeq }
	cases["without-receipt"] = func(e *audit.Event) { delete(e.Detail, "receiptHash") }
	for name, drift := range cases {
		t.Run(name, func(t *testing.T) {
			g := f
			g.cell = copyCell(t)
			e := g.event(true)
			drift(&e)
			h := g.commit(t, 20, e)
			g.check(t, store.GuestViewerReader(t, g.cell), h, store.ErrConflict)
		})
	}
	for name, at := range map[string]int64{"before-stage": 10, "future": 21, "equal": 11} {
		t.Run(name, func(t *testing.T) {
			g := f
			g.cell = copyCell(t)
			h := g.commit(t, at, g.event(true))
			var want error = store.ErrConflict
			if name == "equal" {
				want = nil
			}
			g.check(t, store.GuestViewerReader(t, g.cell), h, want)
		})
	}
}

func TestApplySplitSAMLGuestViewerTerminal(t *testing.T) {
	t.Parallel()
	copyViewer := stagedViewerCopies(t)
	for _, name := range []string{"staged-anchor", "viewer-anchor", "intervening", "missing-event", "broken-chain"} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), copyViewer(t)
			w := audit.New(f.cell, clock.NewFake(store.T(20)))
			other := audit.Event{Actor: "system", Action: "fixture.other"}
			switch name {
			case "staged-anchor":
				viewerOK(t, w.Append(ctx, other))
				viewerOK(t, f.cell.Tx(ctx, func(tx *sql.Tx) error {
					viewerOK(t, audit.CheckSnapshot(ctx, tx, f.p.StagedSeq, f.p.StagedHash))
					f.apply(t, tx, store.ErrConflict)
					return nil
				}))
			case "viewer-anchor":
				h := f.commit(t, 20, f.event(true))
				viewerOK(t, w.Append(ctx, other))
				tx := store.GuestViewerReader(t, f.cell)
				viewerOK(t, audit.CheckSnapshot(ctx, tx, h.Seq, h.Hash))
				f.check(t, tx, h, store.ErrConflict)
			case "broken-chain":
				// A synthetic append with the right shape and a wrong digest.
				viewerOK(t, f.cell.Tx(ctx, func(tx *sql.Tx) error {
					f.apply(t, tx, nil)
					detail, err := json.Marshal(f.event(true).Detail)
					viewerOK(t, err)
					_, err = tx.ExecContext(ctx, `INSERT INTO audit_log(ts_ms,actor,action,object_type,object_id,outcome,detail,prev_hash,hash)
						VALUES(20,'system','directory.saml_guest_viewer','user',?,'activated',?,?,?)`, f.b.UserID, string(detail), f.p.StagedHash, viewerWrongHash)
					return err
				}))
				tx := store.GuestViewerReader(t, f.cell)
				called := false
				f.p.CheckSnapshot = func(ctx context.Context, tx *sql.Tx, seq int64, hash string) error {
					called = true
					return audit.CheckSnapshot(ctx, tx, seq, hash)
				}
				f.check(t, tx, audit.Head{Seq: f.p.StagedSeq + 1, Hash: viewerWrongHash}, store.ErrConflict)
				if !called {
					t.Fatal("did not reach chain verification")
				}
			default:
				viewerOK(t, f.cell.Tx(ctx, func(tx *sql.Tx) error {
					f.apply(t, tx, nil)
					if name == "intervening" {
						viewerOK(t, w.AppendTx(ctx, tx, other))
						return w.AppendTx(ctx, tx, f.event(true))
					}
					return nil
				}))
				tx := store.GuestViewerReader(t, f.cell)
				f.check(t, tx, viewerHead(t, tx), store.ErrConflict)
				f.check(t, tx, audit.Head{Seq: f.p.StagedSeq + 1, Hash: viewerWrongHash}, store.ErrConflict)
			}
		})
	}
}
