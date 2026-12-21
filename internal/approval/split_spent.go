package approval

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The dedicated issuer must use this controlled reason, not client text.
const splitApprovalReason = "Activate tenant separation for the reviewed migration plan."

// SpentSplit is the independently retained expectation, never populated from
// the candidate approval. Times are the exact stored Unix milliseconds.
type SpentSplit struct {
	Plan                         splitrecovery.Plan
	Digest, Actor, AttemptID     string
	CreatedMS, UsedMS, ExpiresMS int64
}

// splitApprovalRefs is shared with the future issuer. These references are
// specific to the migration and are not generic approval object types.
func splitApprovalRefs(p splitrecovery.Plan, digest string) ([]Ref, error) {
	return planRefs(p, digest, p.Digest)
}

func planRefs(p splitrecovery.Plan, digest string, compute func() (string, error)) ([]Ref, error) {
	d, err := compute()
	if err != nil || d != digest {
		return nil, ErrInvalid
	}
	return sortedRefs([]Ref{
		{"installation", p.InstallationID},
		{"split_attempt", p.AttemptID},
		{"cell_instance", p.CellInstanceID},
		{"tenant", p.TenantID},
		{"split_admin", p.AdminID},
		{"split_plan_sha256", d},
	}), nil
}

// CheckSpentSplit reads only the caller's transaction, either the admitting
// writer or a fresh verified snapshot. It checks the historic row, not current
// eligibility, the execution window, authorization, commit or audit evidence.
func CheckSpentSplit(ctx context.Context, tx *sql.Tx, expected SpentSplit) error {
	p := expected.Plan
	if tx == nil || ctx.Err() != nil || expected.Actor != p.AdminID || expected.AttemptID != p.AttemptID ||
		expected.CreatedMS <= 0 || expected.CreatedMS < p.PreviewMS || expected.CreatedMS > expected.UsedMS ||
		expected.UsedMS >= p.DeadlineMS || expected.UsedMS >= expected.ExpiresMS ||
		expected.ExpiresMS-expected.CreatedMS > MaxSingleUseTTL.Milliseconds() {
		return ErrInvalid
	}
	refs, err := planRefs(p, expected.Digest, p.HistoricalDigest)
	if err != nil {
		return ErrInvalid
	}

	// Compare the exact stored representation, not scan's decoded slices.
	// Service.insert encodes nil BindingIDs and Actions as JSON null. Count
	// all candidates for either identity, including conflicting second spends.
	const query = `SELECT count(*)=1 AND count(*) FILTER (WHERE
		id COLLATE BINARY=?1 AND used_by COLLATE BINARY=?2 AND created_by COLLATE BINARY=?3
		AND kind=?4 AND state=?5 AND action=?6 AND objects COLLATE BINARY=?7 AND reason=?8
		AND typeof(created_ms)='integer' AND created_ms=?9
		AND typeof(used_ms)='integer' AND used_ms=?10
		AND typeof(expires_ms)='integer' AND expires_ms=?11
		AND typeof(auto)='integer' AND auto=0 AND via=''
		AND certificate_id='' AND ca_profile_id='' AND binding_ids='null' AND actions='null'
		AND revoked_ms IS NULL AND revoked_by='' AND superseded_by=''
		AND typeof(expiry_noted)='integer' AND expiry_noted=0)=1
		FROM main.approvals WHERE id COLLATE BINARY=?1 OR used_by COLLATE BINARY=?2`
	var exact bool
	if err := tx.QueryRowContext(ctx, query, p.ApprovalID, expected.AttemptID, expected.Actor,
		SingleUse, StateUsed, splitrecovery.PlanAction, store.JSONString(refs), splitApprovalReason,
		expected.CreatedMS, expected.UsedMS, expected.ExpiresMS).Scan(&exact); err != nil || !exact || ctx.Err() != nil {
		return ErrInvalid
	}
	return nil
}
