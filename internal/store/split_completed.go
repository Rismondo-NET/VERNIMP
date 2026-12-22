package store

import (
	"context"
	"database/sql"
)

// CheckSplitCompleted reads the first completed/4 boundary of the synthetic
// cell, not a running tenant. The caller opens a fresh read-only transaction
// under offline locks, verifies file and schema, authenticates the register,
// approval, audit chain and event details, and checks D/F/A and inventory MACs.
// The expected tag is borrowed. Success is not permission to start or replay.
func CheckSplitCompleted(ctx context.Context, tx *sql.Tx, terminal SplitTerminal, expectedTag []byte) error {
	if terminal.To != "completed" || ctx == nil || ctx.Err() != nil || tx == nil {
		return ErrConflict
	}
	var ignoreChecks bool
	if !inactiveCheck(ctx, tx, `PRAGMA query_only`) ||
		tx.QueryRowContext(ctx, `PRAGMA ignore_check_constraints`).Scan(&ignoreChecks) != nil || ignoreChecks ||
		CheckSplitTerminal(ctx, tx, terminal, expectedTag) != nil {
		return ErrConflict
	}
	// The terminal check binds the tenant links and the distinct cell ID,
	// and forbids TEMP objects. inactiveIdentity also checks actual FK data.
	r := terminal.Role
	h0, ok := splitOriginalBoundary(ctx, tx, terminal.ApprovalID)
	head, contiguous := splitContiguousHead(ctx, tx)
	if !ok || !contiguous || head != h0+7 || !splitOriginalInventory(ctx, tx, r.Role) || !splitCurrentMigrations(ctx, tx) ||
		!inactiveCheck(ctx, tx, inactiveIdentity, r.Role, r.Preparing, r.TenantID, r.PlatformInstanceID, terminal.InstallationID) ||
		!inactiveCheck(ctx, tx, completedApproval, terminal.ApprovalID, terminal.AttemptID) ||
		!inactiveCheck(ctx, tx, inactiveOriginalAudit, terminal.InstallationID, terminal.AttemptID, terminal.ApprovalID, r.Role, h0) ||
		!inactiveCheck(ctx, tx, completedAudit, terminal.AttemptID, terminal.NextMS, terminal.AdmittedMS, head, terminal.ApprovalID) {
		return ErrConflict
	}
	rows, err := tx.QueryContext(ctx, `PRAGMA main.integrity_check`)
	if err != nil || !splitCompactIntegrityOK(rows) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Bind the spent grant to this attempt. Other approvals in the file belong to
// the tenant's own history. Preserve the scope and restrictions of inactiveOriginal
// without accepting staging_started/3 or a combined bootstrap here.
const completedApproval = `WITH spent AS (
	SELECT *,json_extract(objects,'$[4].id') AS digest FROM main.approvals WHERE id=?1 AND used_by=?2
)
SELECT EXISTS(SELECT 1 FROM spent a JOIN main.users u ON u.id=a.created_by,
	main.database_role r, main.instance i, main.split_attempts s
	WHERE s.attempt_id=?2 AND (SELECT count(*) FROM main.split_attempts)=1
	AND a.action='activate_tenant_separation' AND a.auto=0 AND a.via=''
	AND a.certificate_id='' AND a.ca_profile_id='' AND a.binding_ids='null' AND a.actions='null'
	AND a.revoked_ms IS NULL AND a.revoked_by='' AND a.superseded_by='' AND a.expiry_noted=0
	AND typeof(a.created_ms)='integer' AND typeof(a.expires_ms)='integer'
	AND a.created_ms>0 AND a.created_ms<=a.used_ms AND a.used_ms<a.expires_ms
	AND typeof(a.digest)='text' AND length(a.digest)=64 AND instr(a.digest,char(0))=0 AND a.digest NOT GLOB '*[^0-9a-f]*'
	AND a.objects=json_array(json_object('type','cell_instance','id',i.instance_id),
		json_object('type','installation','id',s.installation_id),json_object('type','split_admin','id',u.id),
		json_object('type','split_attempt','id',s.attempt_id),json_object('type','split_plan_sha256','id',a.digest),
		json_object('type','tenant','id',r.tenant_id)))`

// In every profile the completion must immediately follow the flip and be
// the last event. Compare the canonical v1 detail to local rows. The platform
// hash has no independent counterpart here: the caller must compare it (and
// D/F) to trusted evidence.
const completedAudit = `WITH completion AS (
	SELECT *,json_extract(detail,'$.platform_hash') AS platform_hash FROM main.audit_log WHERE seq=?4
)
SELECT EXISTS(SELECT 1 FROM completion c JOIN main.audit_log f ON f.seq=c.seq-1, main.approvals a
	WHERE a.id=?5 AND a.action='activate_tenant_separation' AND c.actor='system:migration' AND c.action='migration.completed'
	AND c.object_type='split_attempt' AND c.object_id=?1 COLLATE BINARY AND c.outcome='ok'
	AND typeof(c.ts_ms)='integer' AND c.ts_ms=?2 AND typeof(f.ts_ms)='integer' AND f.ts_ms BETWEEN ?3 AND c.ts_ms
	AND c.prev_hash=f.hash COLLATE BINARY AND typeof(f.hash)='text' AND f.hash<>''
	AND typeof(c.hash)='text' AND c.hash<>'' AND c.hash<>f.hash
	AND typeof(c.platform_hash)='text' AND length(c.platform_hash)=64 AND instr(c.platform_hash,char(0))=0
	AND c.platform_hash NOT GLOB '*[^0-9a-f]*' AND c.platform_hash<>hex(zeroblob(32))
	AND c.detail=json_object('flip_hash',f.hash,'flip_seq',f.seq,'plan_sha256',json_extract(a.objects,'$[4].id'),
		'platform_hash',c.platform_hash,'platform_seq',3,'version',1) COLLATE BINARY)`
