package approval

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Only for the active -> used transition inside one transaction. This does
// not set or extend the reviewed execution deadline.
const splitApprovalTTL = time.Minute

// CreateAndSpendSplitTx calls CreateAndSpendSplitWithTimeTx and discards the
// confirmation time. Use the latter instead when recording history evidence.
func (s *Service) CreateAndSpendSplitTx(ctx context.Context, tx *sql.Tx, actor string, plan splitrecovery.Plan) (SpentSplit, error) {
	spent, _, err := s.CreateAndSpendSplitWithTimeTx(ctx, tx, actor, plan)
	return spent, err
}

// CreateAndSpendSplitWithTimeTx requires the caller's immediate Combined writer,
// a verified preview and a non-delegated administrator. It consumes the bound
// confirmation itself. On success it returns the spent row expectation and
// the checked confirmation's Unix milliseconds for CheckSplitHistory. Both
// are provisional until readback. The caller must roll back on ANY error,
// append the third admission event, verify the full sequence and persist
// the attempt before committing.
func (s *Service) CreateAndSpendSplitWithTimeTx(ctx context.Context, tx *sql.Tx, actor string, plan splitrecovery.Plan) (SpentSplit, int64, error) {
	if s == nil || s.Clock == nil || s.Audit == nil || tx == nil {
		return SpentSplit{}, 0, ErrInvalid
	}
	checked := s.Clock.Now()
	if CheckSplitConfirmation(ctx, tx, actor, plan, checked) != nil {
		return SpentSplit{}, 0, ErrInvalid
	}
	bound, _ := ctx.Value(splitConfirmationKey{}).(*splitConfirmation)
	if bound == nil {
		return SpentSplit{}, 0, ErrInvalid
	}
	refs, err := splitApprovalRefs(plan, bound.digest)
	if err != nil || !splitIssueSource(ctx, tx, plan) {
		return SpentSplit{}, 0, ErrInvalid
	}
	created := s.Clock.Now()
	if created.Before(checked) || created.Sub(bound.proof.At) > InitializeConfirmationMaxAge || plan.CheckWindow(created) != nil {
		return SpentSplit{}, 0, ErrInvalid
	}
	spent := SpentSplit{Plan: plan, Digest: bound.digest, Actor: actor, AttemptID: plan.AttemptID,
		CreatedMS: store.Ms(created), ExpiresMS: store.Ms(created.Add(splitApprovalTTL))}
	if spent.ExpiresMS <= spent.CreatedMS {
		return SpentSplit{}, 0, ErrInvalid
	}

	// Unlike generic insert, require a positive insert count and never expose
	// the confirmation as generic authority to approver checks or observers.
	objects := store.JSONString(refs)
	result, err := tx.ExecContext(ctx, `INSERT INTO main.approvals
		(id,kind,state,action,objects,binding_ids,actions,reason,created_by,created_ms,expires_ms)
		VALUES(?,?,?,?,?,'null','null',?,?,?,?)`, plan.ApprovalID, SingleUse, StateActive,
		splitrecovery.PlanAction, objects, splitApprovalReason, actor, spent.CreatedMS, spent.ExpiresMS)
	if err != nil || !splitChangedOne(result) || s.checkApprovers(ctx, tx) != nil {
		return SpentSplit{}, 0, ErrInvalid
	}
	createdDetail := map[string]any{"kind": SingleUse, "action": splitrecovery.PlanAction, "objects": slices.Clone(refs),
		"certificate": "", "bindings": []string(nil), "actions": []string(nil), "expires_ms": spent.ExpiresMS, "reason": splitApprovalReason}
	ConfirmationDetail(WithConfirmation(ctx, bound.proof, nil), createdDetail)
	createdJSON := store.JSONString(createdDetail)
	if s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.created", ObjectType: "approval",
		ObjectID: plan.ApprovalID, Detail: createdDetail}) != nil {
		return SpentSplit{}, 0, ErrInvalid
	}

	used := s.Clock.Now()
	spent.UsedMS = store.Ms(used)
	if used.Before(created) || used.Sub(bound.proof.At) > InitializeConfirmationMaxAge ||
		plan.CheckWindow(used) != nil || spent.UsedMS >= spent.ExpiresMS {
		return SpentSplit{}, 0, ErrInvalid
	}
	result, err = tx.ExecContext(ctx, `UPDATE main.approvals SET state='used',used_ms=?1,used_by=?2
		WHERE id=?3 AND kind='single_use' AND state='active' AND action=?4 AND objects=?5
		AND created_by=?6 AND reason=?7 AND created_ms=?8 AND expires_ms=?9
		AND created_ms<=?1 AND expires_ms>?1 AND used_ms IS NULL AND used_by=''
		AND auto=0 AND via='' AND revoked_ms IS NULL AND revoked_by='' AND superseded_by=''
		AND certificate_id='' AND ca_profile_id='' AND binding_ids='null' AND actions='null' AND expiry_noted=0`,
		spent.UsedMS, spent.AttemptID, plan.ApprovalID, splitrecovery.PlanAction, objects,
		actor, splitApprovalReason, spent.CreatedMS, spent.ExpiresMS)
	if err != nil || !splitChangedOne(result) {
		return SpentSplit{}, 0, ErrInvalid
	}
	usedDetail := map[string]any{"kind": SingleUse, "action": splitrecovery.PlanAction,
		"used_by": spent.AttemptID, "plan_sha256": spent.Digest, "named": refs}
	usedJSON := store.JSONString(usedDetail)
	if s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "approval.used", ObjectType: "approval",
		ObjectID: plan.ApprovalID, Detail: usedDetail}) != nil ||
		!splitIssueEvents(ctx, tx, spent, createdJSON, usedJSON) || CheckSpentSplit(ctx, tx, spent) != nil {
		return SpentSplit{}, 0, ErrInvalid
	}
	// In-transaction observers must not change the reviewed access projection.
	projection, err := splitrecovery.PlanProjectionSHA256(ctx, tx, plan.InstallationID, actor)
	finished := s.Clock.Now()
	if err != nil || projection != plan.ProjectionSHA256 || finished.Before(used) || plan.CheckWindow(finished) != nil || ctx.Err() != nil {
		return SpentSplit{}, 0, ErrInvalid
	}
	return spent, store.Ms(bound.proof.At), nil
}

func splitChangedOne(result sql.Result) bool {
	n, err := result.RowsAffected()
	return err == nil && n == 1
}

func splitIssueSource(ctx context.Context, tx *sql.Tx, p splitrecovery.Plan) bool {
	// CheckSplitAdministrator (also part of the projection) requires exactly
	// the named effective local admin. No team scope or MCP attribution.
	if _, limited := authz.ReadableTeams(ctx); limited || len(audit.MCPDetail(ctx, map[string]any{})) != 0 {
		return false
	}
	var role string
	if tx.QueryRowContext(ctx, `SELECT role FROM main.users WHERE id=?`, p.AdminID).Scan(&role) != nil ||
		!authz.Allow(authz.Role(role), authz.Manage) {
		return false
	}
	var readOnly int
	var head audit.Head
	var conflict bool
	// The shared audit writer and approver checks use unqualified table names.
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type IN ('table','view'))
			OR EXISTS(SELECT 1 FROM main.approvals WHERE id=? OR used_by=?)`, p.ApprovalID, p.AttemptID).Scan(&conflict) != nil || conflict ||
		tx.QueryRowContext(ctx, `SELECT seq,hash,(SELECT count(*) FROM main.audit_log)
			FROM main.audit_log ORDER BY seq DESC LIMIT 1`).Scan(&head.Seq, &head.Hash, &head.Rows) != nil || head != p.H0 {
		return false
	}
	projection, err := splitrecovery.PlanProjectionSHA256(ctx, tx, p.InstallationID, p.AdminID)
	return err == nil && projection == p.ProjectionSHA256
}

// CheckSnapshot verifies the chain through both appends, but a valid anchor
// alone says nothing about the number or content of subsequent events. Keep
// team attribution visible: an attributed event must fail exact readback.
func splitIssueEvents(ctx context.Context, tx *sql.Tx, spent SpentSplit, created, used string) bool {
	p := spent.Plan
	const query = `SELECT count(*)=2 AND count(*) FILTER (WHERE actor=?1 AND object_type='approval'
		AND object_id=?2 AND outcome='ok' AND typeof(ts_ms)='integer' AND ts_ms<?8 AND (
		(seq=?3+1 AND action='approval.created' AND detail=?4 AND ts_ms>=?5 AND ts_ms<=?6) OR
		(seq=?3+2 AND action='approval.used' AND detail=?7 AND ts_ms>=?6)))=2
		FROM main.audit_log WHERE seq>?3`
	var exact bool
	return tx.QueryRowContext(ctx, query, spent.Actor, p.ApprovalID, p.H0.Seq, created,
		spent.CreatedMS, spent.UsedMS, used, p.DeadlineMS).Scan(&exact) == nil &&
		exact && audit.CheckSnapshot(ctx, tx, p.H0.Seq, p.H0.Hash) == nil
}
