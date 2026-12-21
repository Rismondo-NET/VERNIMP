package authn

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	SAMLGuestStagedAction        = "directory.saml_guest_staged"
	SAMLGuestStagedReceiptAction = "directory.saml_guest_staged_receipt"
)

// SAMLGuestPairCheck checks one generation against its paired platform reader.
// The caller supplies a separate check for each expected projection state.
type SAMLGuestPairCheck = func(context.Context, *sql.Tx, *sql.Tx, SAMLRevocationTarget, store.SplitCellDirectoryBinding) error

// SAMLGuestStagedPlan refers to an already committed DISABLED projection.
// Keep the original preparation Plan (including all pre-write cell heads),
// original handoff pins, independent creation time at store precision and the
// staged cell writer's NEW head. Keep every publication, restore, admission
// and write fence continuously held. Never log the operational inputs.
type SAMLGuestStagedPlan struct {
	Expected SAMLGuestHandoffExpectation `json:"-"`
	Plan     SAMLGuestPlan               `json:"-"`
	Created  time.Time                   `json:"-"`
	CellHead audit.Head                  `json:"-"`
	// Check independently verifies physical files, fences, schema, approval
	// references and identity on each fresh platform/cell reader pair before
	// the platform writer and after commit. Expect disabled at the selected
	// target and absence elsewhere. Do not write, close or retain either Tx.
	Check SAMLGuestPairCheck `json:"-"`
}

// RecordSAMLGuestStaged appends only a platform observation. Neither the
// disabled cell row nor the receipt grants rights, finalizes work or permits
// sign-in. On conflict either file may contain durable evidence; keep gates
// closed and inspect independently. Never retry or compensate automatically.
func (s *Service) RecordSAMLGuestStaged(ctx context.Context, p SAMLGuestStagedPlan) (audit.Head, error) {
	var none, head audit.Head
	if ctx == nil || ctx.Err() != nil || s == nil || !s.PlatformOnly() || s.DB == nil || s.DB.SQL() == nil ||
		s.Audit == nil || s.Clock == nil || !p.bound() {
		return none, store.ErrConflict
	}
	ctx = audit.WithoutActingTeam(ctx)
	p = p.clonePins()
	db, writer, clk := s.DB, s.Audit, s.Clock
	current := func() bool {
		now := clk.Now()
		return ctx.Err() == nil && s.PlatformOnly() && s.DB == db && s.Audit == writer &&
			!now.Before(p.Expected.Now) && now.Before(p.Expected.PendingFlow.Expires)
	}
	if !current() || !p.fenced(ctx, s) || !current() {
		return none, store.ErrConflict
	}
	cellTime, err := p.readPair(ctx, s, none, 0)
	if err != nil || !current() {
		return none, store.ErrConflict
	}
	prev := p.Expected.Handoff.PlatformHead
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		var before int64
		var dirty, readOnly bool
		if tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
			tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly ||
			tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil ||
			!samlTargetPlatform(ctx, tx, p.Plan.PlatformInstanceID, false) {
			return store.ErrConflict
		}
		// Do not use the preflight snapshot in place of the locked state.
		work, err := SAMLRevocationWorkTx(ctx, tx, p.Plan.PlatformInstanceID, prev)
		if err != nil || len(work) != 0 || p.Expected.handoffState(ctx, tx, prev.Rows) != nil ||
			!p.afterHandoff(ctx, tx) || !current() {
			return store.ErrConflict
		}
		if _, err := p.readStagedCells(ctx, s, nil, nil, cellTime); err != nil || !current() {
			return store.ErrConflict
		}
		if s.appendSAMLDecisionTx(ctx, tx, p.receipt()) != nil || !current() || !p.fenced(ctx, s) || !current() {
			return store.ErrConflict
		}
		const last = `SELECT seq,hash,(SELECT count(*) FROM main.audit_log) FROM main.audit_log
			WHERE total_changes()-?=1 AND seq=?+1 AND prev_hash=? AND typeof(ts_ms)='integer'
			AND ts_ms BETWEEN ? AND ? AND ts_ms<?`
		if tx.QueryRowContext(ctx, last, before, prev.Seq, prev.Hash, cellTime, store.Ms(clk.Now()), store.Ms(p.Expected.PendingFlow.Expires)).Scan(
			&head.Seq, &head.Hash, &head.Rows) != nil || !guestHandoffHead(head) || head.Rows != prev.Rows+1 ||
			audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) != nil || !current() {
			return store.ErrConflict
		}
		return nil
	})
	if err != nil || !current() || !p.fenced(ctx, s) || !current() {
		return none, store.ErrConflict
	}
	if _, err := p.readPair(ctx, s, head, cellTime); err != nil || !current() {
		return none, store.ErrConflict
	}
	return head, nil
}

func (p SAMLGuestStagedPlan) clonePins() SAMLGuestStagedPlan {
	p.Plan.Cells = slices.Clone(p.Plan.Cells)
	p.Expected.Targets = slices.Clone(p.Expected.Targets)
	p.Expected.Claims = slices.Clone(p.Expected.Claims)
	p.Expected.Mappings = slices.Clone(p.Expected.Mappings)
	return p
}

func (p SAMLGuestStagedPlan) bound() bool {
	e, plan := p.Expected, p.Plan
	h := e.Handoff
	if p.Check == nil || plan.OpenPlatformReader == nil || plan.CheckJournal == nil || len(plan.Pending) != 0 || len(e.Pending) != 0 ||
		plan.PlatformHead != e.Before || plan.PlatformInstanceID != h.Projection.Target.PlatformInstanceID || len(plan.Cells) != len(e.Targets) ||
		store.Ms(p.Created) <= 0 || !p.Created.Equal(store.T(store.Ms(p.Created))) || p.Created.After(e.Now) ||
		!guestHandoffHead(p.CellHead) || p.CellHead.Seq-1 != h.CellHead.Seq || p.CellHead.Hash == h.PlatformHead.Hash {
		return false
	}
	seen := map[string]bool{plan.PlatformInstanceID: true}
	selected := false
	for n, c := range plan.Cells {
		t := e.Targets[n]
		if c.SAMLCellGeneration != t.SAMLCellGeneration || !samlInternalID(c.CellInstanceID, "inst_") || seen[c.CellInstanceID] ||
			c.OpenReader == nil || c.DB == nil || c.DB.Path() == "" || !guestHandoffHead(c.Head) || c.Head.Hash == p.CellHead.Hash {
			return false
		}
		seen[c.CellInstanceID] = true
		if t == h.Projection.Target {
			if c.CellInstanceID != h.Projection.CellInstanceID || c.Head != h.CellHead {
				return false
			}
			selected = true
		}
	}
	return selected
}

func (p SAMLGuestStagedPlan) fenced(ctx context.Context, s *Service) bool {
	for n, target := range p.Expected.Targets {
		if p.Plan.checkJournal(ctx, s, n, target) != nil {
			return false
		}
	}
	return true
}

func (p SAMLGuestStagedPlan) cellEvent() audit.Event {
	h := p.Expected.Handoff
	t := h.Projection.Target
	return audit.Event{Actor: "system", Action: SAMLGuestStagedAction, ObjectType: "user", ObjectID: h.UserID, Outcome: "staged",
		Detail: map[string]any{"platformSeq": h.PlatformHead.Seq, "platformHash": h.PlatformHead.Hash,
			"tenantId": t.TenantID, "generation": t.Generation, "createdMs": store.Ms(p.Created)}}
}

func (p SAMLGuestStagedPlan) receipt() audit.Event {
	e := p.cellEvent()
	e.Action, e.Outcome = SAMLGuestStagedReceiptAction, "observed"
	e.Detail["cellInstanceId"] = p.Expected.Handoff.Projection.CellInstanceID
	e.Detail["cellSeq"], e.Detail["cellHash"] = p.CellHead.Seq, p.CellHead.Hash
	return e
}

func (p SAMLGuestStagedPlan) afterHandoff(ctx context.Context, tx *sql.Tx) bool {
	var ok bool
	return tx.QueryRowContext(ctx, `SELECT ts_ms<=? FROM main.audit_log WHERE seq=?`,
		store.Ms(p.Created), p.Expected.Handoff.PlatformHead.Seq).Scan(&ok) == nil && ok
}

// No platform reader is opened inside the platform writer. The first pair
// sees the original handoff at the end; the second must see exactly one more
// row, at the independently retained writer head.
func (p SAMLGuestStagedPlan) readPair(ctx context.Context, s *Service, head audit.Head, cellTime int64) (int64, error) {
	err := p.withPlatform(ctx, s, func(platform *store.DB, tx *sql.Tx) error {
		e := p.Expected
		if head == (audit.Head{}) {
			if CheckSAMLGuestHandoffTx(ctx, tx, e) != nil {
				return store.ErrConflict
			}
		} else {
			work, err := ReadSAMLRevocationReceiptsTx(ctx, tx, p.Plan.PlatformInstanceID, head)
			prev := e.Handoff.PlatformHead
			var timely bool
			if err != nil || len(work) != 0 || head.Seq-1 != prev.Seq || !guestEventMatches(ctx, tx, head, prev, p.receipt(), head.Rows) ||
				tx.QueryRowContext(ctx, `SELECT typeof(ts_ms)='integer' AND ts_ms BETWEEN ? AND ? FROM main.audit_log WHERE seq=?`,
					cellTime, store.Ms(s.Clock.Now()), head.Seq).Scan(&timely) != nil || !timely || e.handoffState(ctx, tx, head.Rows) != nil {
				return store.ErrConflict
			}
		}
		if !p.afterHandoff(ctx, tx) {
			return store.ErrConflict
		}
		var err error
		cellTime, err = p.readStagedCells(ctx, s, platform, tx, cellTime)
		return err
	})
	return cellTime, err
}

// Retain the transferred platform handle for the cell reader ownership check.
func (p SAMLGuestStagedPlan) withPlatform(ctx context.Context, s *Service, check func(*store.DB, *sql.Tx) error) error {
	plan := p.Plan
	var platform *store.DB
	plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
		var err error
		platform, err = p.Plan.OpenPlatformReader(ctx)
		return platform, err
	}
	return plan.readPlatform(ctx, s, func(tx *sql.Tx) error { return check(platform, tx) })
}

func (p SAMLGuestStagedPlan) readStagedCells(ctx context.Context, s *Service, platform *store.DB, pt *sql.Tx, cellTime int64) (int64, error) {
	return p.readProjectionCells(ctx, s, platform, pt, cellTime, p.CellHead, "", p.checkStagedCell)
}

// Reopen every cell in all three phases. Only the selected cell changes
// between protocols. Its role, exact tip and mandatory verifier travel together;
// the app sees only query-only pairs, never the platform writer.
func (p SAMLGuestStagedPlan) readProjectionCells(ctx context.Context, s *Service, platform *store.DB, pt *sql.Tx,
	cellTime int64, selected audit.Head, role string, check func(context.Context, *sql.Tx, store.SplitCellDirectoryBinding) (int64, error)) (int64, error) {
	live := s.DB
	h := p.Expected.Handoff
	who := entraid.Identity{Tenant: p.Expected.IDPTenant, Subject: p.Expected.IDPSubject}
	for n, c := range p.Plan.Cells {
		target := p.Expected.Targets[n]
		if p.Plan.checkJournal(ctx, s, n, target) != nil || s.DB != live {
			return 0, store.ErrConflict
		}
		r, err := c.OpenReader(ctx)
		if !p.Plan.ownsReader(r, live) || (platform != nil && r.SQL() == platform.SQL()) || (s.DB != nil && r.SQL() == s.DB.SQL()) {
			return 0, store.ErrConflict
		}
		if err != nil || s.DB != live || r.Path() != c.DB.Path() || ctx.Err() != nil {
			_ = r.Close()
			return 0, store.ErrConflict
		}
		b := c.binding(h.UserID, who)
		err = r.Tx(ctx, func(ct *sql.Tx) error {
			version, err := store.SchemaVersion(ctx, ct)
			if err != nil || version != target.SchemaVersion || !samlReceiptReader(ctx, ct) {
				return store.ErrConflict
			}
			if target == h.Projection.Target {
				b.UserRole = role
				stamp, err := check(ctx, ct, b)
				if err != nil || (cellTime != 0 && stamp != cellTime) {
					return store.ErrConflict
				}
				cellTime = stamp
			} else if store.CheckSplitCellDirectoryAbsent(ctx, ct, b, SourceDirectory) != nil ||
				audit.CheckSnapshot(ctx, ct, c.Head.Seq, c.Head.Hash) != nil {
				return store.ErrConflict
			}
			var clean bool
			const prior = `SELECT NOT EXISTS(SELECT 1 FROM main.audit_log WHERE seq<=?1 AND
				(typeof(action)<>'text' OR action IN (?2,?3,?6,?7,?8) OR CAST(actor AS TEXT)=?4 OR CAST(object_id AS TEXT)=?4))
				AND (SELECT count(*) FROM main.audit_log WHERE seq<=?1)=?1 AND (SELECT max(seq) FROM main.audit_log)=?5`
			end := c.Head.Seq
			if target == h.Projection.Target {
				end = selected.Seq
			}
			if ct.QueryRowContext(ctx, prior, c.Head.Seq, SAMLGuestStagedAction, SAMLGuestStagedReceiptAction, h.UserID, end,
				SAMLGuestViewerIntentAction, samlGuestViewerAction, SAMLGuestViewerReceiptAction).Scan(&clean) != nil || !clean {
				return store.ErrConflict
			}
			if pt != nil && p.Check(ctx, pt, ct, target, b) != nil {
				return store.ErrConflict
			}
			return ctx.Err()
		})
		if closeErr := r.Close(); err != nil || closeErr != nil {
			return 0, store.ErrConflict
		}
	}
	if !p.fenced(ctx, s) || cellTime == 0 {
		return 0, store.ErrConflict
	}
	return cellTime, nil
}

func (p SAMLGuestStagedPlan) checkStagedCell(ctx context.Context, tx *sql.Tx, b store.SplitCellDirectoryBinding) (int64, error) {
	prev, head := p.Expected.Handoff.CellHead, p.CellHead
	var stamp int64
	const query = `SELECT e.ts_ms FROM main.audit_log e JOIN main.audit_log b ON b.seq=e.seq-1 AND b.hash=e.prev_hash
		WHERE e.seq=? AND typeof(e.ts_ms)='integer' AND typeof(b.ts_ms)='integer' AND b.ts_ms<=? AND e.ts_ms BETWEEN ? AND ?`
	created := store.Ms(p.Created)
	if store.CheckStagedSplitSAMLGuestCell(ctx, tx, b, SourceDirectory, p.Created) != nil ||
		!guestEventMatches(ctx, tx, head, prev, p.cellEvent(), head.Rows) || audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) != nil ||
		tx.QueryRowContext(ctx, query, head.Seq, created, created, store.Ms(p.Expected.Now)).Scan(&stamp) != nil {
		return 0, store.ErrConflict
	}
	return stamp, nil
}
