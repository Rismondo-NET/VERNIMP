package approval

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckSplitHistory reads the spent row and the two v1 approval events at
// H0+1 and H0+2 in the caller's snapshot. Supply both the independently
// authenticated expectation and the original local confirmation's Unix
// milliseconds, never values recovered from the candidate audit details.
// The chain may have grown. The caller still verifies the admission head,
// migration.authorized, the allowed suffix and the current external anchor.
func CheckSplitHistory(ctx context.Context, tx *sql.Tx, expected SpentSplit, authenticatedMS int64) error {
	p := expected.Plan
	if CheckSpentSplit(ctx, tx, expected) != nil ||
		expected.ExpiresMS-expected.CreatedMS != splitApprovalTTL.Milliseconds() ||
		authenticatedMS < p.PreviewMS || authenticatedMS > expected.CreatedMS ||
		expected.UsedMS-authenticatedMS > InitializeConfirmationMaxAge.Milliseconds() {
		return ErrInvalid
	}
	refs, err := planRefs(p, expected.Digest, p.HistoricalDigest)
	if err != nil {
		return ErrInvalid
	}
	// Reconstruct the exact persisted v1 details. Do not decode, normalize
	// or reuse a confirmation context to verify a historical fact.
	created := store.JSONString(map[string]any{
		"kind": SingleUse, "action": splitrecovery.PlanAction, "objects": refs,
		"certificate": "", "bindings": nil, "actions": nil,
		"expires_ms": expected.ExpiresMS, "reason": splitApprovalReason,
		"authentication": splitConfirmationMethod(ctx, tx, expected.Actor), "authenticated_ms": authenticatedMS, "authentication_reused": false,
	})
	used := store.JSONString(map[string]any{
		"kind": SingleUse, "action": splitrecovery.PlanAction, "named": refs,
		"used_by": expected.AttemptID, "plan_sha256": expected.Digest,
	})
	// CheckSnapshot reads unqualified audit_log. Never verify a different
	// journal from the one supplying the two details below.
	const query = `SELECT NOT EXISTS (SELECT 1 FROM temp.sqlite_schema
		WHERE name='audit_log' COLLATE NOCASE AND type IN ('table','view')) AND count(*)=2
		FROM main.audit_log WHERE actor=?1 AND object_type='approval' AND object_id=?2
		AND outcome='ok' AND typeof(ts_ms)='integer' AND ts_ms<?3 AND (
		(seq=?4 AND action='approval.created' AND detail COLLATE BINARY=?5 AND ts_ms>=?6 AND ts_ms<=?7) OR
		(seq=?8 AND action='approval.used' AND detail COLLATE BINARY=?9 AND ts_ms>=?7))`
	var match bool
	if tx.QueryRowContext(ctx, query, expected.Actor, p.ApprovalID, p.DeadlineMS,
		p.H0.Seq+1, created, expected.CreatedMS, expected.UsedMS, p.H0.Seq+2, used).Scan(&match) != nil || !match ||
		audit.CheckSnapshot(ctx, tx, p.H0.Seq, p.H0.Hash) != nil || ctx.Err() != nil {
		return ErrInvalid
	}
	return nil
}
