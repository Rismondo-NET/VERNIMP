package store

import (
	"context"
	"database/sql"
)

// SplitCellDirectoryState describes a local observation, never an access grant.
type SplitCellDirectoryState uint8

const (
	SplitCellDirectoryUnknown SplitCellDirectoryState = iota
	SplitCellDirectoryAbsent
	SplitCellDirectoryPresent
)

// SplitCellDirectoryProjection reports the prior effective cell role and the
// separate disabled flag only for Present. Unknown is never evidence of absence.
type SplitCellDirectoryProjection struct {
	State    SplitCellDirectoryState
	UserRole string
	Disabled bool
}

// LookupSplitCellDirectory reads in the same verified immediate tenant writer
// as RevokeSplitCellDirectory. Pass an empty UserRole and authn.SourceDirectory.
// Only if Present, copy the observed UserRole into the binding for revocation.
// The caller must decide whether absence is expected, fence re-verification and
// verify generation, file and schema. Do not reuse an observation across Tx.
func LookupSplitCellDirectory(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string) (SplitCellDirectoryProjection, error) {
	var zero, out SplitCellDirectoryProjection
	if ctx == nil || ctx.Err() != nil || tx == nil || b.UserRole != "" || !b.validIdentity(directorySource) || !cellDirectoryWriter(ctx, tx) {
		return zero, ErrConflict
	}
	var matches int64
	err := tx.QueryRowContext(ctx, cellDirectoryCandidates, b.PlatformInstanceID, b.TenantID, b.CellInstanceID,
		b.UserID, b.IDPTenant, b.IDPSubject).Scan(&matches, &out.UserRole, &out.Disabled)
	if err != nil {
		return zero, ErrConflict
	}
	switch matches {
	case 0:
		if !inactiveCheck(ctx, tx, cellDirectoryNoReferences, b.UserID, b.IDPTenant, b.IDPSubject) {
			return zero, ErrConflict
		}
		out = SplitCellDirectoryProjection{State: SplitCellDirectoryAbsent}
	case 1:
		// One candidate is not a match until both identity keys, the raw
		// role encoding, account state and all its cache rows agree.
		b.UserRole = out.UserRole
		if !b.valid(directorySource) {
			return zero, ErrConflict
		}
		if _, _, ok := b.state(ctx, tx); !ok {
			return zero, ErrConflict
		}
		out.State = SplitCellDirectoryPresent
	default:
		return zero, ErrConflict
	}
	if ctx.Err() != nil {
		return zero, ErrConflict
	}
	return out, nil
}

// Match either key, including malformed byte-equivalent storage so that it
// cannot masquerade as absence. Only the strict binary state check accepts a
// positive match. HAVING keeps a wrong cell distinct from an empty result.
const cellDirectoryCandidates = `SELECT count(*),
	coalesce(max(CASE WHEN request_only=1 THEN 'requester' WHEN team_only=1 THEN 'scoped'
		WHEN role IN ('admin','operator','viewer') THEN role ELSE '' END),''), coalesce(max(disabled),0)
	FROM main.users WHERE cast(id AS TEXT) COLLATE BINARY=?4
		OR (cast(idp_tenant AS TEXT) COLLATE BINARY=?5 AND cast(idp_subject AS TEXT) COLLATE BINARY=?6)
	HAVING ` + cellDirectoryLink

// Neither an absent identity nor a clean migrated projection may have these
// access references. A group with the same value as a subject is not a user.
const cellDirectoryNoAccessReferences = `NOT EXISTS(SELECT 1 FROM main.sessions WHERE user_id=?1)
	AND NOT EXISTS(SELECT 1 FROM main.tenant_members WHERE user_id=?1)
	AND NOT EXISTS(SELECT 1 FROM main.platform_verified_groups WHERE user_id=?1)
	AND NOT EXISTS(SELECT 1 FROM main.team_member_sources WHERE cast(source AS TEXT)='local' AND cast(principal AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows WHERE cast(user_id AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.sign_in_settings WHERE cast(tenant_id AS TEXT)=?2 AND cast(tested_subject AS TEXT)=?3)`

// A missing row is insufficient evidence: user references can outlive a row
// even without a declared FK. Include historical/revoked records and both
// approval actors, not just the current responsible approver. Audit events are
// immutable evidence (including platform intents), not cell projections.
const cellDirectoryNoReferences = `SELECT NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='json_each' COLLATE NOCASE)
	AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
		AND name IN ('mcp_tokens','certificate_requests','alert_clearances','sessions','tenant_members',
			'platform_verified_groups','team_member_sources','sign_in_flows','sign_in_settings','idempotent_answers',
			'notification_outbox','setup_guide','device_requests','csr_enrollments','acmes_profiles',
			'scep_profiles','scep_challenges','scep_requests','approvals'))=19
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main') WHERE parent='users' COLLATE NOCASE)
	AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups WHERE user_id=?1)
	AND NOT EXISTS(SELECT 1 FROM main.mcp_tokens WHERE user_id=?1 OR created_by=?1)
	AND NOT EXISTS(SELECT 1 FROM main.certificate_requests WHERE requester_id=?1 OR reviewer_id=?1)
	AND NOT EXISTS(SELECT 1 FROM main.alert_clearances WHERE user_id=?1)
	AND ` + cellDirectoryNoAccessReferences + `
	AND NOT EXISTS(SELECT 1 FROM main.idempotent_answers WHERE cast(actor AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.notification_outbox WHERE cast(actor AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.setup_guide WHERE cast(updated_by AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.device_requests WHERE cast(decided_by AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.csr_enrollments WHERE cast(requested_by AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.acmes_profiles WHERE cast(created_by AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.scep_profiles WHERE cast(created_by AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.scep_challenges WHERE cast(created_by AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.scep_requests WHERE cast(decided_by AS TEXT)=?1)
	AND NOT EXISTS(SELECT 1 FROM main.approvals WHERE cast(created_by AS TEXT)=?1 OR cast(revoked_by AS TEXT)=?1
		OR cast(used_by AS TEXT)=?1 OR typeof(objects)<>'text' OR NOT json_valid(objects) OR instr(objects,char(0))<>0)
	AND NOT EXISTS(SELECT 1 FROM main.approvals p JOIN main.json_each(p.objects) j
		WHERE lower(j.key)='confirmedby' GROUP BY p.id
		HAVING count(*)<>1 OR j.key<>'confirmedBy' OR j.type<>'text' OR j.atom=?1
			OR j.atom IS NOT json_extract(p.objects,'$.confirmedBy') COLLATE BINARY)`
