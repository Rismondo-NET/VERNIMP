package store_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type viewerFixture struct {
	cell *store.DB
	b    store.SplitCellDirectoryBinding
	p    store.SplitSAMLGuestViewerProof
	peer func(*testing.T, *sql.Tx)
}

// Freeze only the synthetic cell. Each child gets a private file and its own
// copy of the pins. The peer check takes the child's T, not the builder's.
func stagedViewerCopies(t *testing.T) func(*testing.T) viewerFixture {
	t.Helper()
	f := stagedViewer(t, nil)
	copyCell := store.GuestViewerCopies(t, f.cell)
	f.cell = nil
	return func(t *testing.T) viewerFixture {
		t.Helper()
		v := f
		v.cell = copyCell(t)
		return v
	}
}

func viewerOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected fixture failure (%T, conflict=%t)", err, err == store.ErrConflict)
	}
}

func viewerChanges(t *testing.T, tx *sql.Tx) int64 {
	t.Helper()
	var changes int64
	viewerOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&changes))
	return changes
}

func viewerHead(t *testing.T, tx *sql.Tx) audit.Head {
	t.Helper()
	var h audit.Head
	viewerOK(t, tx.QueryRowContext(t.Context(), `SELECT seq,hash,(SELECT count(*) FROM audit_log) FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&h.Seq, &h.Hash, &h.Rows))
	viewerOK(t, audit.CheckSnapshot(t.Context(), tx, h.Seq, h.Hash))
	return h
}

func (f viewerFixture) event(viewer bool) audit.Event {
	e := audit.Event{Actor: "system", Action: authn.SAMLGuestStagedAction, ObjectType: "user", ObjectID: f.b.UserID, Outcome: "staged",
		Detail: map[string]any{"tenantId": f.b.TenantID, "generation": 7, "createdMs": 10,
			"platformSeq": f.p.PlatformSeq, "platformHash": f.p.PlatformHash}}
	if viewer {
		e.Action, e.Outcome = "directory.saml_guest_viewer", "activated"
		e.Detail["receiptSeq"], e.Detail["receiptHash"] = f.p.ReceiptSeq, f.p.ReceiptHash
	}
	return e
}

// Both files have real audit chains. Only the platform pins are consumed by
// store; this fixture is not a signed exchange or an authorization decision.
func stagedViewer(t *testing.T, alter func(*audit.Event, *audit.Event, *int64, *int64)) viewerFixture {
	t.Helper()
	ctx := t.Context()
	cell, platform, b, peer := store.GuestViewerFixture(t)
	f := viewerFixture{cell: cell, b: b, peer: peer, p: store.SplitSAMLGuestViewerProof{
		Created: store.T(10), Now: store.T(20).Add(time.Nanosecond), Generation: 7, CheckSnapshot: audit.CheckSnapshot}}
	pw := audit.New(platform, clock.NewFake(store.T(9)))
	viewerOK(t, pw.Append(ctx, audit.Event{Actor: "system", Action: authn.SAMLGuestPreparedAction, ObjectType: "user", ObjectID: b.UserID}))
	handoff, err := pw.Head(ctx)
	viewerOK(t, err)
	f.p.PlatformSeq, f.p.PlatformHash = handoff.Seq, handoff.Hash
	before, stage := audit.Event{Actor: "system", Action: "fixture.before"}, f.event(false)
	priorMS, stageMS := int64(8), int64(11)
	if alter != nil {
		alter(&before, &stage, &priorMS, &stageMS)
	}
	cw := audit.New(cell, clock.NewFake(store.T(priorMS)))
	viewerOK(t, cw.Append(ctx, before))
	prior, err := cw.Head(ctx)
	viewerOK(t, err)
	f.p.BeforeHash = prior.Hash
	viewerOK(t, cell.Tx(ctx, func(tx *sql.Tx) error {
		viewerOK(t, store.StageSplitSAMLGuestCell(ctx, tx, b, authn.SourceDirectory, f.p.Created))
		return audit.New(cell, clock.NewFake(store.T(stageMS))).AppendTx(ctx, tx, stage)
	}))
	staged, err := cw.Head(ctx)
	viewerOK(t, err)
	f.p.StagedSeq, f.p.StagedHash = staged.Seq, staged.Hash
	receipt := f.event(false)
	receipt.Action, receipt.Outcome = authn.SAMLGuestStagedReceiptAction, "observed"
	receipt.Detail["cellSeq"], receipt.Detail["cellHash"], receipt.Detail["cellInstanceId"] = staged.Seq, staged.Hash, b.CellInstanceID
	// A receipt and its cell events may share a stored millisecond.
	pw = audit.New(platform, clock.NewFake(store.T(stageMS)))
	viewerOK(t, pw.Append(ctx, receipt))
	h, err := pw.Head(ctx)
	viewerOK(t, err)
	f.p.ReceiptSeq, f.p.ReceiptHash = h.Seq, h.Hash
	f.b.UserRole = "viewer"
	return f
}

func (f viewerFixture) apply(t *testing.T, tx *sql.Tx, want error) {
	t.Helper()
	before := viewerChanges(t, tx)
	delta := int64(0)
	if want == nil {
		delta = 1
	}
	if err := store.ApplySplitSAMLGuestViewer(t.Context(), tx, f.b, authn.SourceDirectory, f.p); err != want || viewerChanges(t, tx)-before != delta {
		t.Fatalf("unexpected Viewer transition or side effect: conflict=%t wantConflict=%t", err == store.ErrConflict, want == store.ErrConflict)
	}
}

func (f viewerFixture) check(t *testing.T, tx *sql.Tx, h audit.Head, want error) {
	t.Helper()
	before := viewerChanges(t, tx)
	if err := store.CheckSplitSAMLGuestViewer(t.Context(), tx, f.b, authn.SourceDirectory, f.p, h.Seq, h.Hash); err != want || viewerChanges(t, tx) != before {
		t.Fatalf("unexpected Viewer readback or mutation: conflict=%t wantConflict=%t", err == store.ErrConflict, want == store.ErrConflict)
	}
}

func (f viewerFixture) disabled(t *testing.T, tx *sql.Tx) {
	t.Helper()
	b := f.b
	b.UserRole = ""
	viewerOK(t, store.CheckStagedSplitSAMLGuestCell(t.Context(), tx, b, authn.SourceDirectory, f.p.Created))
	if h := viewerHead(t, tx); h.Seq != f.p.StagedSeq || h.Hash != f.p.StagedHash {
		t.Fatal("staged head changed")
	}
}

func (f viewerFixture) commit(t *testing.T, at int64, e audit.Event) audit.Head {
	t.Helper()
	var h audit.Head
	ctx := t.Context()
	viewerOK(t, f.cell.Tx(ctx, func(tx *sql.Tx) error {
		f.apply(t, tx, nil)
		if viewerHead(t, tx).Hash != f.p.StagedHash {
			t.Fatal("unexpected implicit audit")
		}
		viewerOK(t, audit.New(f.cell, clock.NewFake(store.T(at))).AppendTx(ctx, tx, e))
		h = viewerHead(t, tx)
		f.check(t, tx, h, store.ErrConflict)
		return nil
	}))
	return h
}

func TestApplySplitSAMLGuestViewer(t *testing.T) {
	t.Parallel()
	ctx, f := t.Context(), stagedViewer(t, nil)
	old := store.GuestViewerReader(t, f.cell)
	f.disabled(t, old)
	f.apply(t, old, store.ErrConflict)
	h := f.commit(t, 20, f.event(true))
	f.disabled(t, old)
	f.check(t, old, h, store.ErrConflict)
	fresh := store.GuestViewerReader(t, f.cell)
	f.check(t, fresh, h, nil)
	f.peer(t, fresh)
	b := f.b
	b.UserRole = ""
	if store.CheckStagedSplitSAMLGuestCell(ctx, fresh, b, authn.SourceDirectory, f.p.Created) != store.ErrConflict {
		t.Fatal("active state mistaken for disabled staging")
	}
	u, err := store.GetUserByIdentity(ctx, fresh, b.IDPTenant, b.IDPSubject)
	viewerOK(t, err)
	grants, err := store.TeamGrants(ctx, fresh, u)
	viewerOK(t, err)
	if u.ID != b.UserID || u.Disabled || u.Retired || u.Role != "viewer" || !u.Created.Equal(f.p.Created) || len(grants) != 0 {
		t.Fatal("unexpected projection or inherited team rights")
	}
	viewerOK(t, f.cell.Tx(ctx, func(tx *sql.Tx) error {
		f.apply(t, tx, store.ErrConflict)
		return nil
	}))
	viewerOK(t, store.RecordDirectoryVerification(ctx, f.cell.SQL(), b.UserID, store.T(21)))
	f.check(t, fresh, h, nil)
	f.check(t, store.GuestViewerReader(t, f.cell), h, store.ErrConflict)
}

func TestApplySplitSAMLGuestViewerRollback(t *testing.T) {
	t.Parallel()
	copyViewer := stagedViewerCopies(t)
	for _, name := range []string{"sql", "downstream", "observer", "switched-writer"} {
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), copyViewer(t)
			stop := errors.New("fixture rollback")
			w := audit.New(f.cell, clock.NewFake(store.T(20)))
			if name == "observer" {
				w.Observe(func(context.Context, *sql.Tx, audit.Event, time.Time) error { return stop })
			}
			if name == "sql" {
				_, err := f.cell.SQL().ExecContext(ctx, `CREATE UNIQUE INDEX fixture_once ON users(1) WHERE username='fixture:first' OR (created_ms=10 AND disabled=0)`)
				viewerOK(t, err)
			}
			err := f.cell.Tx(ctx, func(tx *sql.Tx) error {
				if name == "sql" {
					f.apply(t, tx, store.ErrConflict)
					return stop
				}
				f.apply(t, tx, nil)
				f.apply(t, tx, store.ErrConflict)
				f.disabled(t, store.GuestViewerReader(t, f.cell))
				if name == "downstream" {
					return stop
				}
				if err := w.AppendTx(ctx, tx, f.event(true)); err != nil {
					return err
				}
				if name != "switched-writer" {
					t.Fatal("observer refusal ignored")
				}
				h := viewerHead(t, tx)
				_, err := tx.ExecContext(ctx, `PRAGMA query_only=ON`)
				viewerOK(t, err)
				f.check(t, tx, h, store.ErrConflict)
				return stop
			})
			if err != stop {
				t.Fatal("unexpected rollback result")
			}
			fresh := store.GuestViewerReader(t, f.cell)
			f.disabled(t, fresh)
			f.peer(t, fresh)
		})
	}
}
