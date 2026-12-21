package authn

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	samlGuestViewerAction        = "directory.saml_guest_viewer"
	SAMLGuestViewerReceiptAction = "directory.saml_guest_viewer_receipt"
)

// SAMLGuestViewerFinishPlan supplies only the new evidence. Keep the original
// physical pins, publication, restore, admission and write fences throughout.
// CheckJournal must now verify the committed Viewer tip on the selected cell.
// Check independently checks both files, gates and approval references on
// fresh reader pairs. Expect Viewer on the selection and absence elsewhere.
// Never write, close or retain either transaction.
type SAMLGuestViewerFinishPlan struct {
	CellHead     audit.Head            `json:"-"`
	CheckJournal SAMLGuestJournalCheck `json:"-"`
	Check        SAMLGuestPairCheck    `json:"-"`
}

// Finish observes a committed cell effect, NOT a successful login. Call once
// in the original scope after CheckTx, the Store writer check, commit and
// independent cell readback. CellHead is the actual post-append writer head.
// A conflict can follow either commit: keep admission closed, inspect both
// files independently and never repeat the callback, cell action or Finish.
func (d SAMLGuestViewerDecision) Finish(ctx context.Context, p SAMLGuestViewerFinishPlan) (audit.Head, error) {
	var none audit.Head
	a := d.bound
	if a == nil || a.phase.Swap(viewerSpent) != viewerChecked || d.Head != a.head || !a.current(ctx) ||
		p.CheckJournal == nil || p.Check == nil || !guestHandoffHead(p.CellHead) ||
		p.CellHead.Seq-1 != a.plan.Staged.CellHead.Seq || p.CellHead.Hash == a.head.Hash {
		return none, store.ErrConflict
	}
	// Only these two callbacks refer to the old disabled state. Do not accept
	// replacement openers, live handles, original heads or identity evidence.
	f := guestViewerFinish{guestViewerAttempt: a, cells: a.plan.Staged, viewer: p.CellHead}
	f.cells.Plan.CheckJournal, f.cells.Check = p.CheckJournal, p.Check
	if !f.fenced(ctx) || f.read(ctx) != nil || !f.fenced(ctx) {
		return none, store.ErrConflict
	}
	if err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }); err != nil ||
		!f.fenced(ctx) || f.read(ctx) != nil || !f.fenced(ctx) {
		return none, store.ErrConflict
	}
	// A durable receipt alone cannot distinguish a failed final observation.
	f.finishedAt = store.Ms(a.s.Clock.Now())
	a.finished.Store(&f)
	return f.confirmed, nil
}

type guestViewerFinish struct {
	*guestViewerAttempt
	cells                 SAMLGuestStagedPlan
	viewer, confirmed     audit.Head
	activated, finishedAt int64
}

func (f *guestViewerFinish) fenced(ctx context.Context) bool {
	return f.current(ctx) && f.cells.fenced(ctx, f.s) && f.current(ctx)
}

func (f *guestViewerFinish) receipt() audit.Event {
	e := f.intent()
	e.Action, e.Outcome = SAMLGuestViewerReceiptAction, "observed"
	e.Detail["intentSeq"], e.Detail["intentHash"] = f.head.Seq, f.head.Hash
	e.Detail["cellSeq"], e.Detail["cellHash"] = f.viewer.Seq, f.viewer.Hash
	return e
}

func (f *guestViewerFinish) checkViewer(ctx context.Context, tx *sql.Tx, b store.SplitCellDirectoryBinding) (int64, error) {
	if !f.current(ctx) {
		return 0, store.ErrConflict
	}
	h, staged, receipt := f.cells.Expected.Handoff, f.cells.CellHead, f.plan.Receipt
	proof := store.SplitSAMLGuestViewerProof{Created: f.cells.Created, Now: f.s.Clock.Now(), Generation: h.Projection.Target.Generation,
		PlatformSeq: h.PlatformHead.Seq, PlatformHash: h.PlatformHead.Hash, BeforeHash: h.CellHead.Hash,
		StagedSeq: staged.Seq, StagedHash: staged.Hash, ReceiptSeq: receipt.Seq, ReceiptHash: receipt.Hash, CheckSnapshot: audit.CheckSnapshot}
	// Store checks the exact two events and projection. Cross-file ordering
	// additionally requires the successful pre-effect check and platform intent.
	var stamp int64
	const query = `SELECT ts_ms FROM main.audit_log WHERE seq=? AND ts_ms>=? AND ts_ms<?`
	if store.CheckSplitSAMLGuestViewer(ctx, tx, b, SourceDirectory, proof, f.viewer.Seq, f.viewer.Hash) != nil ||
		tx.QueryRowContext(ctx, query, f.viewer.Seq, f.checkedAt, store.Ms(f.x.flow.Expires)).Scan(&stamp) != nil {
		return 0, store.ErrConflict
	}
	return stamp, nil
}

func (f *guestViewerFinish) readCells(ctx context.Context, platform *store.DB, pt *sql.Tx) error {
	stamp, err := f.cells.readProjectionCells(ctx, f.s, platform, pt, f.activated, f.viewer, string(authz.Viewer), f.checkViewer)
	if err != nil || !f.current(ctx) {
		return store.ErrConflict
	}
	f.activated = stamp
	return nil
}

func (f *guestViewerFinish) platform(ctx context.Context, tx *sql.Tx, reader bool) error {
	end := f.confirmed
	if end == (audit.Head{}) {
		end = f.head
	}
	var intent int64
	if f.platformThrough(ctx, tx, reader, end) != nil ||
		tx.QueryRowContext(ctx, `SELECT ts_ms FROM main.audit_log WHERE seq=?`, f.head.Seq).Scan(&intent) != nil ||
		intent > f.checkedAt || f.checkedAt > f.activated || f.activated > store.Ms(f.s.Clock.Now()) {
		return store.ErrConflict
	}
	if end != f.head {
		var ok bool
		const query = `SELECT typeof(ts_ms)='integer' AND ts_ms BETWEEN ? AND ? AND ts_ms<? FROM main.audit_log WHERE seq=?`
		if end.Seq-1 != f.head.Seq || !guestEventMatches(ctx, tx, end, f.head, f.receipt(), end.Rows) ||
			tx.QueryRowContext(ctx, query, f.activated, store.Ms(f.s.Clock.Now()), store.Ms(f.x.flow.Expires), end.Seq).Scan(&ok) != nil || !ok {
			return store.ErrConflict
		}
	}
	return nil
}

func (f *guestViewerFinish) read(ctx context.Context) error {
	return f.cells.withPlatform(ctx, f.s, func(platform *store.DB, pt *sql.Tx) error {
		if f.readCells(ctx, platform, pt) != nil {
			return store.ErrConflict
		}
		return f.platform(ctx, pt, true)
	})
}

func (f *guestViewerFinish) record(ctx context.Context, tx *sql.Tx) error {
	before, err := f.writerStart(ctx, tx)
	if err != nil || f.readCells(ctx, nil, nil) != nil || !f.fenced(ctx) ||
		f.s.appendSAMLDecisionTx(audit.WithoutActingTeam(ctx), tx, f.receipt()) != nil || !f.fenced(ctx) ||
		f.readCells(ctx, nil, nil) != nil || !viewerSuccessor(ctx, tx, before, f.head, &f.confirmed) ||
		f.platform(ctx, tx, false) != nil || !f.current(ctx) {
		return store.ErrConflict
	}
	return nil
}
