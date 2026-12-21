package authn

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const SAMLGuestViewerIntentAction = "directory.saml_guest_viewer_intent"

// SAMLGuestViewerPlan retains the full original evidence under uninterrupted
// maintenance. Receipt is the independently confirmed staged observation, not
// a grant. Pin a separate pending browser row strictly after that observation.
type SAMLGuestViewerPlan struct {
	Staged      SAMLGuestStagedPlan `json:"-"`
	Receipt     audit.Head          `json:"-"`
	PendingFlow store.SignInFlow    `json:"-"`
}

// SAMLGuestViewerDecision is private to one attempt. Head identifies the
// durable intent, not a cell effect, sign-in result or reconstructible grant.
type SAMLGuestViewerDecision struct {
	Head  audit.Head `json:"-"`
	bound *guestViewerAttempt
}

const (
	viewerPending int64 = iota
	viewerChecking
	viewerChecked
	viewerSpent
)

type guestViewerAttempt struct {
	phase     atomic.Int64
	finished  atomic.Pointer[guestViewerFinish] // published only after independent confirmation
	started   atomic.Bool                       // session attempt, including premature calls, across all copies
	cellFiles []os.FileInfo
	checkedAt int64 // published only by the successful transition to viewerChecked
	plan      SAMLGuestViewerPlan
	s         *Service
	x         splitSAMLExchange
	file      os.FileInfo
	current   func(context.Context) bool
	cellTime  int64
	head      audit.Head
}

// DecideSAMLGuestViewer owns one verified exchange. Supply the cancellable
// maintenance scope through CheckTx. The original time bounds the handoff
// and staging evidence; only the new browser flow can prove fresh sign-in.
// The claim survives a later rollback. An unconfirmed intent may also be durable:
// keep admission closed, inspect independently and never retry the callback.
// No cell mutation, session or public callback completion occurs here.
func (f *Federation) DecideSAMLGuestViewer(ctx context.Context, in Callback, p SAMLGuestViewerPlan) (SAMLGuestViewerDecision, error) {
	var none SAMLGuestViewerDecision
	if ctx == nil || ctx.Done() == nil || ctx.Err() != nil || f == nil || f.Service == nil || !f.Service.PlatformOnly() ||
		f.Service.DB == nil || f.Service.DB.SQL() == nil || f.Service.Audit == nil || f.Service.Clock == nil ||
		!p.Staged.bound() || !guestHandoffHead(p.Receipt) || in.Description != "" {
		return none, store.ErrConflict
	}
	p.Staged = p.Staged.clonePins()
	e := p.Staged.Expected
	if e.Handoff.Projection.Role != authz.Viewer || p.Receipt.Seq-1 != e.Handoff.PlatformHead.Seq ||
		p.PendingFlow.ID == e.PendingFlow.ID || !p.PendingFlow.Created.After(p.Staged.Created) ||
		p.PendingFlow.ConfigVersion != e.PendingFlow.ConfigVersion || p.PendingFlow.CredentialID != e.PendingFlow.CredentialID {
		return none, store.ErrConflict
	}
	s, scope, acs := f.Service, ctx, f.RedirectURI
	db, writer, clk := s.DB, s.Audit, s.Clock
	file, err := os.Lstat(db.Path())
	if err != nil || !file.Mode().IsRegular() || !reflect.ValueOf(clk).Comparable() || !reflect.ValueOf(scope).Comparable() {
		return none, store.ErrConflict
	}
	ctx = audit.WithoutActingTeam(ctx)
	a := &guestViewerAttempt{s: s, plan: p, file: file}
	for _, c := range p.Staged.Plan.Cells {
		pin, err := os.Lstat(c.DB.Path())
		if err != nil || !pin.Mode().IsRegular() || os.SameFile(file, pin) {
			return none, store.ErrConflict
		}
		a.cellFiles = append(a.cellFiles, pin)
	}
	started := clk.Now()
	a.current = func(c context.Context) bool {
		now := clk.Now()
		return c != nil && c.Err() == nil && scope.Err() == nil && (c == ctx || c == scope) &&
			f.Service == s && f.RedirectURI == acs && s.PlatformOnly() && s.DB == db && s.Audit == writer && s.Clock == clk &&
			!now.Before(started) && !now.Before(e.Now) && !now.Before(p.PendingFlow.Created) && now.Before(p.PendingFlow.Expires)
	}
	if !a.fenced(ctx) {
		return none, store.ErrConflict
	}
	account := store.SplitSAMLAccount{IDPTenant: e.IDPTenant, IDPSubject: e.IDPSubject}
	a.x, err = f.claimPinnedSplitSAML(ctx, in, &account, &p.PendingFlow)
	if err != nil || !a.current(ctx) || !a.sameGuest() || !a.fenced(ctx) || a.read(ctx) != nil || !a.fenced(ctx) {
		return none, store.ErrConflict
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error { return a.record(ctx, tx) }); err != nil ||
		!a.fenced(ctx) || a.read(ctx) != nil || !a.fenced(ctx) {
		return none, store.ErrConflict
	}
	return SAMLGuestViewerDecision{Head: a.head, bound: a}, nil
}

// CheckTx consumes all copies even on failure. Call immediately before the
// exact pinned cell transition, under the same scope, with a fresh query-only
// platform Tx. App still owns the physical fences, cell writer checks and
// postcommit confirmation. The Store proof continues to use Receipt, not Head.
func (d SAMLGuestViewerDecision) CheckTx(ctx context.Context, pt *sql.Tx) error {
	a := d.bound
	if a == nil || !a.phase.CompareAndSwap(viewerPending, viewerChecking) {
		return store.ErrConflict
	}
	if pt == nil || d.Head != a.head || !a.fenced(ctx) || a.platform(ctx, pt, true) != nil || a.read(ctx) != nil || !a.fenced(ctx) {
		a.phase.Store(viewerSpent)
		return store.ErrConflict
	}
	a.checkedAt = store.Ms(a.s.Clock.Now())
	if !a.phase.CompareAndSwap(viewerChecking, viewerChecked) {
		return store.ErrConflict // premature Finish consumed the attempt
	}
	return nil
}

func (a *guestViewerAttempt) fenced(ctx context.Context) bool {
	return a.current(ctx) && a.plan.Staged.fenced(ctx, a.s) && a.current(ctx)
}

// The original handoff reader proves that the distinct pinned set still
// yields precisely one Viewer assignment, including on a non-default cell.
func (a *guestViewerAttempt) sameGuest() bool {
	who, e := a.x.who, a.plan.Staged.Expected
	if who.Name != e.Name || who.AuthTime.Before(a.x.flow.Created) || who.AuthTime.After(a.s.Clock.Now()) {
		return false
	}
	facts := checkedSAMLFacts(who)
	if facts.problem != nil || len(facts.claims) != len(e.Claims) {
		return false
	}
	remaining := make(map[store.DirectoryClaim]bool, len(e.Claims))
	for _, c := range e.Claims {
		remaining[c] = true
	}
	for _, c := range facts.claims {
		if !remaining[c] {
			return false
		}
		delete(remaining, c)
	}
	return len(remaining) == 0
}

func (a *guestViewerAttempt) intent() audit.Event {
	h, receipt := a.plan.Staged.Expected.Handoff, a.plan.Receipt
	t := h.Projection.Target
	return audit.Event{Actor: "system", Action: SAMLGuestViewerIntentAction, ObjectType: "user", ObjectID: h.UserID, Outcome: "intended",
		Detail: map[string]any{"tenantId": t.TenantID, "generation": t.Generation, "cellInstanceId": h.Projection.CellInstanceID,
			"receiptSeq": receipt.Seq, "receiptHash": receipt.Hash, "role": string(authz.Viewer), "configVersion": a.x.flow.ConfigVersion}}
}

func (a *guestViewerAttempt) read(ctx context.Context) error {
	p := a.plan.Staged
	return p.withPlatform(ctx, a.s, func(reader *store.DB, tx *sql.Tx) error {
		stamp, err := p.readStagedCells(ctx, a.s, reader, tx, a.cellTime)
		if err != nil {
			return store.ErrConflict
		}
		a.cellTime = stamp
		return a.platform(ctx, tx, true)
	})
}

func (a *guestViewerAttempt) platform(ctx context.Context, tx *sql.Tx, reader bool) error {
	end := a.head
	if end == (audit.Head{}) {
		end = a.plan.Receipt
	}
	return a.platformThrough(ctx, tx, reader, end)
}

// Authenticate the actual end and all evidence through the intent (if any).
// Only Finish supplies a later end and must verify its exact successor too.
func (a *guestViewerAttempt) platformThrough(ctx context.Context, tx *sql.Tx, reader bool, end audit.Head) error {
	p, receipt, x := a.plan.Staged, a.plan.Receipt, a.x
	if !a.current(ctx) || !viewerFileTx(ctx, tx, a.file) {
		return store.ErrConflict
	}
	if reader {
		work, err := ReadSAMLRevocationReceiptsTx(ctx, tx, p.Plan.PlatformInstanceID, end)
		if err != nil || len(work) != 0 {
			return store.ErrConflict
		}
	} else {
		work, err := SAMLRevocationWorkTx(ctx, tx, p.Plan.PlatformInstanceID, end)
		if err != nil || len(work) != 0 {
			return store.ErrConflict
		}
	}
	cfg, err := store.GetSignInSettings(ctx, tx)
	if err != nil || !reflect.DeepEqual(cfg, x.cfg) || a.s.checkPlatformSAML(ctx, tx, x.cfg, x.flow, x.who) != nil ||
		p.Expected.handoffExchanges(ctx, tx, end.Rows, &x.flow) != nil || !p.afterHandoff(ctx, tx) ||
		!guestEventMatches(ctx, tx, receipt, p.Expected.Handoff.PlatformHead, p.receipt(), end.Rows) {
		return store.ErrConflict
	}
	const timely = `SELECT typeof(ts_ms)='integer' AND ts_ms>=? AND ts_ms<? AND ts_ms<? FROM main.audit_log WHERE seq=?`
	var ok bool
	if tx.QueryRowContext(ctx, timely, a.cellTime, store.Ms(p.Expected.PendingFlow.Expires), store.Ms(x.flow.Created), receipt.Seq).Scan(&ok) != nil || !ok {
		return store.ErrConflict
	}
	if a.head != (audit.Head{}) {
		if a.head.Seq-1 != receipt.Seq || !guestEventMatches(ctx, tx, a.head, receipt, a.intent(), end.Rows) ||
			tx.QueryRowContext(ctx, timely, store.Ms(x.who.AuthTime), store.Ms(x.flow.Expires), store.Ms(a.s.Clock.Now())+1, a.head.Seq).Scan(&ok) != nil || !ok {
			return store.ErrConflict
		}
	}
	return nil
}

func (a *guestViewerAttempt) writerStart(ctx context.Context, tx *sql.Tx) (int64, error) {
	var before int64
	var dirty, readOnly bool
	if tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
		tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly ||
		tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil ||
		!samlTargetPlatform(ctx, tx, a.plan.Staged.Plan.PlatformInstanceID, false) || a.platform(ctx, tx, false) != nil {
		return 0, store.ErrConflict
	}
	return before, nil
}

func viewerSuccessor(ctx context.Context, tx *sql.Tx, before int64, prev audit.Head, head *audit.Head) bool {
	const last = `SELECT seq,hash,(SELECT count(*) FROM main.audit_log) FROM main.audit_log WHERE total_changes()-?=1 AND seq=?+1 AND prev_hash=?`
	return tx.QueryRowContext(ctx, last, before, prev.Seq, prev.Hash).Scan(&head.Seq, &head.Hash, &head.Rows) == nil && guestHandoffHead(*head)
}

func (a *guestViewerAttempt) record(ctx context.Context, tx *sql.Tx) error {
	before, err := a.writerStart(ctx, tx)
	if err != nil {
		return store.ErrConflict
	}
	if _, err := a.plan.Staged.readStagedCells(ctx, a.s, nil, nil, a.cellTime); err != nil || !a.fenced(ctx) ||
		a.s.appendSAMLDecisionTx(ctx, tx, a.intent()) != nil || !a.fenced(ctx) {
		return store.ErrConflict
	}
	if !viewerSuccessor(ctx, tx, before, a.plan.Receipt, &a.head) || a.platform(ctx, tx, false) != nil || !a.current(ctx) {
		return store.ErrConflict
	}
	return nil
}
