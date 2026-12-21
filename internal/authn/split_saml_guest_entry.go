package authn

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLGuestPreparedAction records only the platform side of a proposed
// projection, never the creation of a cell account or an admission decision.
const SAMLGuestPreparedAction = "directory.saml_guest_prepared"

// SAMLGuestProjection is the app's independent expectation, not a grant.
// Use the active registry row, pinned cell instance and expected tenant role,
// not the platform user's legacy default projection.
type SAMLGuestProjection struct {
	Target         SAMLRevocationTarget `json:"-"`
	CellInstanceID string               `json:"-"`
	Role           authz.Role           `json:"-"`
}

// SAMLGuestHandoff identifies one confirmed preparation and the selected
// cell's still-unchanged PRE-write head. Never trust a reconstructed value.
// Keep the independent identity and all file and generation pins under the
// same fence. A later cell writer needs its own authorization and durable
// correlated readback. Admission additionally requires a NEW signed exchange.
type SAMLGuestHandoff struct {
	Projection   SAMLGuestProjection `json:"-"`
	UserID       string              `json:"-"`
	PlatformHead audit.Head          `json:"-"`
	CellHead     audit.Head          `json:"-"`
}

// Require one positive, independently expected assignment. All other cells
// remain part of the proof, even though they cannot be selected.
func (e SAMLGuestProjection) selected(cells []SAMLGuestCell, deltas []samlAssignmentDelta) int {
	if len(cells) != len(deltas) || !authz.ValidAccountRole(e.Role) {
		return -1
	}
	selected := -1
	for n, d := range deltas {
		if d.Target.State != SAMLTargetActive || d.Journal != samlJournalFenced || d.Before != (samlAssignment{}) || d.After.PlatformAdmin {
			return -1
		}
		if d.Change == samlNoPriorGrant && d.After.Role == "" {
			continue
		}
		if selected >= 0 || d.Change != samlAssigned || d.Target != e.Target || d.After.Role != e.Role || cells[n].CellInstanceID != e.CellInstanceID {
			return -1
		}
		selected = n
	}
	return selected
}

// PrepareSAMLGuestHandoff is an alternative to PrepareSAMLGuest, not a
// follow-up using its failed flow. This first handoff requires no earlier
// platform handoff (even for another user) and no other sign-in flow row.
// The same fences and independent absence proof are mandatory.
// Check runs once per cell; openers must transfer a fresh
// reader on EVERY call. Hold the fences through both commits and readbacks.
// On conflict either commit may already be durable. Inspect independently;
// never replay, compensate, finalize again or dispatch a cell write on error.
func (f *Federation) PrepareSAMLGuestHandoff(ctx context.Context, in Callback, plan SAMLGuestPlan, expected SAMLGuestProjection) (SAMLGuestHandoff, error) {
	var none SAMLGuestHandoff
	if expected.Target.State != SAMLTargetActive || !expected.Target.SAMLCellGeneration.validFor(plan.PlatformInstanceID) ||
		!samlInternalID(expected.CellInstanceID, "inst_") || !authz.ValidAccountRole(expected.Role) {
		return none, store.ErrConflict
	}
	plan.projection = &expected
	x, out, err := f.prepareSAMLGuest(ctx, in, &plan)
	if err != nil {
		return none, store.ErrConflict
	}
	n := expected.selected(plan.Cells, out.Deltas)
	if n < 0 || out.prepared.Selected != expected.Target.SAMLCellGeneration || out.Guest == nil ||
		out.Guest.PlatformAdmin || len(out.Guest.Tenants) != 1 || out.Guest.Selected.Role != expected.Role {
		return none, store.ErrConflict
	}
	h := SAMLGuestHandoff{Projection: expected, UserID: out.prepared.UserID, CellHead: plan.Cells[n].Head}
	ctx = audit.WithoutActingTeam(ctx)
	s, db, writer := f.Service, f.Service.DB, f.Service.Audit
	current := func() bool {
		return ctx.Err() == nil && f.Service == s && s.DB == db && s.Audit == writer && s.PlatformOnly()
	}
	bindings := make([]store.SplitCellDirectoryBinding, len(plan.Cells))
	for i, cell := range plan.Cells {
		bindings[i] = cell.binding(h.UserID, x.who)
	}
	check := func(tx *sql.Tx) error {
		if !current() || plan.confirmState(ctx, tx, s, x, out) != nil || !current() ||
			!cleanGuestHandoff(ctx, tx, h.UserID, x.flow.ID, plan.PlatformHead.Seq) ||
			plan.readCells(ctx, s, out.Deltas, bindings) != nil || !current() || !s.Clock.Now().Before(x.flow.Expires) {
			return store.ErrConflict
		}
		return nil
	}
	event := h.event(x.flow.ConfigVersion)
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		var before int64
		var dirty bool
		if tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
			tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil ||
			!samlTargetPlatform(ctx, tx, plan.PlatformInstanceID, false) || !out.pin.matchesHead(ctx, tx, plan.PlatformHead) || check(tx) != nil {
			return store.ErrConflict
		}
		if s.appendSAMLDecisionTx(ctx, tx, event) != nil || !current() {
			return store.ErrConflict
		}
		// Only this single link may be written by the second transaction.
		const last = `SELECT seq,hash,(SELECT count(*) FROM main.audit_log) FROM main.audit_log
			WHERE total_changes()-?=1 AND seq=?+1 AND prev_hash=? AND typeof(ts_ms)='integer'
			AND ts_ms>=(SELECT ts_ms FROM main.audit_log WHERE seq=?) AND ts_ms<?`
		prev := out.pin.head
		if tx.QueryRowContext(ctx, last, before, prev.Seq, prev.Hash, prev.Seq, store.Ms(x.flow.Expires)).Scan(
			&h.PlatformHead.Seq, &h.PlatformHead.Hash, &h.PlatformHead.Rows) != nil || h.PlatformHead.Rows != prev.Rows+1 ||
			audit.CheckSnapshot(ctx, tx, h.PlatformHead.Seq, h.PlatformHead.Hash) != nil {
			return store.ErrConflict
		}
		for i, d := range out.Deltas {
			if plan.checkJournal(ctx, s, i, d.Target) != nil || !current() {
				return store.ErrConflict
			}
		}
		return nil
	})
	if err != nil || !current() {
		return none, store.ErrConflict
	}
	err = plan.readPlatform(ctx, s, func(tx *sql.Tx) error {
		work, err := ReadSAMLRevocationReceiptsTx(ctx, tx, plan.PlatformInstanceID, h.PlatformHead)
		if err != nil || len(work) != 0 || !guestEventMatches(ctx, tx, h.PlatformHead, out.pin.head, event, h.PlatformHead.Rows) {
			return store.ErrConflict
		}
		return check(tx)
	})
	if err != nil || !current() {
		return none, store.ErrConflict
	}
	return h, nil
}

// No provider identifiers, assertion, flow values, names or group facts in
// the chain. prev_hash binds the exact already-confirmed guest denial.
func (h SAMLGuestHandoff) event(version int64) audit.Event {
	p, c := h.Projection, h.CellHead
	t := p.Target
	return audit.Event{Actor: "system", Action: SAMLGuestPreparedAction, ObjectType: "user", ObjectID: h.UserID, Outcome: "prepared",
		Detail: map[string]any{"platformInstanceId": t.PlatformInstanceID, "tenantId": t.TenantID, "generation": t.Generation,
			"default": t.Default, "schemaVersion": t.SchemaVersion, "stateSinceMs": store.Ms(t.StateSince),
			"cellInstanceId": p.CellInstanceID, "cellSeq": c.Seq, "cellRows": c.Rows, "cellHash": c.Hash,
			"role": string(p.Role), "configVersion": version}}
}

// The caller authenticates the exact end and checks any successors separately.
func guestEventMatches(ctx context.Context, tx *sql.Tx, head, prev audit.Head, e audit.Event, rows int) bool {
	detail, err := json.Marshal(e.Detail)
	var ok bool
	const query = `SELECT (SELECT count(*) FROM main.audit_log)=? AND EXISTS(SELECT 1 FROM main.audit_log
		WHERE seq=? AND hash=? AND prev_hash=? AND actor=? AND action=? AND object_type=? AND object_id=? AND outcome=? AND detail=?)`
	return err == nil && tx.QueryRowContext(ctx, query, rows, head.Seq, head.Hash,
		prev.Hash, e.Actor, e.Action, e.ObjectType, e.ObjectID, e.Outcome, string(detail)).Scan(&ok) == nil && ok
}

// Check the same pre-creation prefix before either commit and on readback.
// A cell observation is not admission. Never supersede an earlier preparation
// on this platform or infer settlement from an empty work list.
func cleanGuestHandoff(ctx context.Context, tx *sql.Tx, user, flow string, prefix int64) bool {
	var alone bool
	return tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main.sign_in_flows WHERE CAST(purpose AS TEXT)=? AND id IS NOT ?)`,
		PurposeSignIn, flow).Scan(&alone) == nil && alone && cleanGuestPrefix(ctx, tx, user, prefix)
}

// Callers check the exact set of browser exchanges separately.
func cleanGuestPrefix(ctx context.Context, tx *sql.Tx, user string, prefix int64) bool {
	const query = `SELECT NOT EXISTS(SELECT 1 FROM main.audit_log WHERE seq<=?2 AND
		(CAST(actor AS TEXT)=?1 OR CAST(object_id AS TEXT)=?1 OR CAST(action AS TEXT) IN (?3,?4,?5,?6,?7,?8,?9,?10)))
		AND NOT EXISTS(SELECT 1 FROM main.tenant_members WHERE CAST(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups WHERE CAST(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.team_member_sources WHERE CAST(principal AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.approvals WHERE CAST(created_by AS TEXT)=?1 OR CAST(used_by AS TEXT)=?1 OR CAST(revoked_by AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.mcp_tokens WHERE CAST(user_id AS TEXT)=?1 OR CAST(created_by AS TEXT)=?1)`
	var ok bool
	return tx.QueryRowContext(ctx, query, user, prefix, SAMLRevocationAction, SAMLRevocationReceiptAction,
		SAMLGuestPreparedAction, SAMLGuestStagedAction, SAMLGuestStagedReceiptAction, SAMLGuestViewerIntentAction,
		samlGuestViewerAction, SAMLGuestViewerReceiptAction).Scan(&ok) == nil && ok
}
