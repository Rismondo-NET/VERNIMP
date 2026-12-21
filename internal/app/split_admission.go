package app

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Provisional only. The caller excludes delegated actors, holds maintenance,
// and must roll back on any failure or missing durable order in this writer.
// The issuer alone checks and consumes the request confirmation.
func (s splitPreviewSource) admitTx(ctx context.Context, tx *sql.Tx, service *approval.Service, p splitrecovery.Plan, actor string, proof vault.Secret) (approval.SplitOrder, error) {
	if s.checkWriter(ctx, tx, p, actor, proof) != nil {
		return approval.SplitOrder{}, tenancy.ErrUnavailable
	}
	spent, authenticatedMS, err := service.CreateAndSpendSplitWithTimeTx(ctx, tx, actor, p)
	if err != nil || service.Audit.AppendTx(ctx, tx, splitAuthorizationEvent(spent)) != nil {
		return approval.SplitOrder{}, tenancy.ErrUnavailable
	}
	i, err := splitAdmissionIntent(ctx, tx, spent, authenticatedMS)
	if err != nil {
		return approval.SplitOrder{}, tenancy.ErrUnavailable
	}
	projection, err := splitrecovery.PlanProjectionSHA256(ctx, tx, p.InstallationID, actor)
	now := s.keys.Clock.Now()
	if err != nil || projection != p.ProjectionSHA256 || now.UnixMilli() < spent.UsedMS || p.CheckWindow(now) != nil || ctx.Err() != nil {
		return approval.SplitOrder{}, tenancy.ErrUnavailable
	}
	return approval.SplitOrder{Spent: spent, Intent: i, AuthenticatedMS: authenticatedMS}, nil
}

// Only at the original admission boundary, before any backup events. The
// caller verifies the source file, anchor, maintenance hold and register phase.
func readSplitAdmission(ctx context.Context, tx *sql.Tx, installation *vault.Vault, expected approval.SplitOrderRef, body []byte, tag vault.Secret) (approval.SplitOrder, error) {
	order, err := approval.OpenSplitOrder(installation, expected, body, tag)
	if err != nil {
		return approval.SplitOrder{}, tenancy.ErrUnavailable
	}
	i, err := splitAdmissionIntent(ctx, tx, order.Spent, order.AuthenticatedMS)
	if err != nil || i != order.Intent {
		return approval.SplitOrder{}, tenancy.ErrUnavailable
	}
	return order, nil
}

func splitAuthorizationEvent(spent approval.SpentSplit) audit.Event {
	p := spent.Plan
	return audit.Event{Actor: p.AdminID, Action: "migration.authorized", ObjectType: "split_attempt", ObjectID: p.AttemptID,
		Detail: map[string]any{"approval_id": p.ApprovalID, "plan_sha256": spent.Digest, "source_seq": p.H0.Seq, "source_hash": p.H0.Hash}}
}

// Check the admission boundary in the caller's transaction before recording
// the order. This is not a commit check or permission to start a backup.
// The issuer owns the detailed checks of the first two approval events.
func splitAdmissionIntent(ctx context.Context, tx *sql.Tx, spent approval.SpentSplit, authenticatedMS int64) (splitrecovery.Intent, error) {
	var invalid splitrecovery.Intent
	p := spent.Plan
	if approval.CheckSplitHistory(ctx, tx, spent, authenticatedMS) != nil {
		return invalid, tenancy.ErrUnavailable
	}
	head, err := splitSnapshotHead(ctx, tx)
	if err != nil || head.Seq-p.H0.Seq != 3 {
		return invalid, tenancy.ErrUnavailable
	}
	if !splitAdmissionEvents(ctx, tx, spent) {
		return invalid, tenancy.ErrUnavailable
	}
	i := splitrecovery.Intent{IntentRef: p.IntentRef, CellInstanceID: p.CellInstanceID, TenantID: p.TenantID,
		TenantName: p.TenantName, AdminID: p.AdminID, ServerVersion: p.ServerVersion, ChainHead: head}
	if p.CheckIntent(i, spent.Digest, head) != nil || ctx.Err() != nil {
		return invalid, tenancy.ErrUnavailable
	}
	return i, nil
}

func splitAdmissionEvents(ctx context.Context, tx *sql.Tx, spent approval.SpentSplit) bool {
	p := spent.Plan
	last := splitAuthorizationEvent(spent)
	var matches bool
	const query = `SELECT count(*)=3 FROM main.audit_log WHERE actor=?1 AND outcome='ok'
		AND ts_ms>=?2 AND ts_ms<?3 AND (
		(object_type='approval' AND object_id=?4 AND ((seq=?5 AND action='approval.created') OR (seq=?6 AND action='approval.used')))
		OR (seq=?7 AND action=?8 AND object_type=?9 AND object_id=?10 AND detail=?11
		AND typeof(ts_ms)='integer' AND ts_ms>=(SELECT ts_ms FROM main.audit_log WHERE seq=?6)))`
	err := tx.QueryRowContext(ctx, query, p.AdminID, spent.CreatedMS, p.DeadlineMS, p.ApprovalID,
		p.H0.Seq+1, p.H0.Seq+2, p.H0.Seq+3, last.Action, last.ObjectType, last.ObjectID, store.JSONString(last.Detail)).Scan(&matches)
	return err == nil && matches
}
