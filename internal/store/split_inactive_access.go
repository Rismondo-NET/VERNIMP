package store

import (
	"context"
	"database/sql"
	"net/netip"
	"strings"
)

// Only the original file carries the spent approval. Check its scope against
// the local identities as well as the caller's IDs. The authenticated order
// and approval.CheckSpentSplit remain authoritative for the plan and times.
const inactiveOriginal = `WITH spent AS (
	SELECT *,json_extract(objects,'$[0].id') AS cell,json_extract(objects,'$[4].id') AS digest,
		json_extract(objects,'$[5].id') AS tenant FROM main.approvals
)
SELECT EXISTS(SELECT 1 FROM main.split_attempts s
	JOIN spent a ON a.id=s.approval_id JOIN main.users u ON u.id=a.created_by,
	main.database_role r, main.instance i
	WHERE s.installation_id=?1 AND s.attempt_id=?2 AND s.approval_id=?3
	AND ((?4=0 AND s.phase='staging_started' AND s.revision=3) OR
		(?4=1 AND r.role='combined' AND s.phase='admitted' AND s.revision=0 AND s.changed_ms=s.admitted_ms
		AND typeof(s.admitted_ms)='integer' AND typeof(s.changed_ms)='integer'
		AND typeof(s.order_body)='blob' AND length(s.order_body) BETWEEN 1 AND 16384
		AND typeof(s.order_tag)='blob' AND length(s.order_tag)=32
		AND typeof(s.phase_tag)='blob' AND length(s.phase_tag)=32))
	AND a.kind='single_use' AND a.state='used'
	AND a.action='activate_tenant_separation' AND a.used_by=?2 AND a.auto=0 AND a.via=''
	AND a.certificate_id='' AND a.ca_profile_id='' AND a.binding_ids='null' AND a.actions='null'
	AND a.revoked_ms IS NULL AND a.revoked_by='' AND a.superseded_by='' AND a.expiry_noted=0
	AND typeof(a.created_ms)='integer' AND typeof(a.used_ms)='integer' AND typeof(a.expires_ms)='integer'
	AND a.created_ms>0 AND a.created_ms<=a.used_ms AND a.used_ms<a.expires_ms AND a.used_ms<=s.admitted_ms
	AND typeof(a.cell)='text' AND length(a.cell)=29 AND instr(a.cell,char(0))=0 AND a.cell<>?1
	AND substr(a.cell,1,5)='inst_' AND substr(a.cell,6) NOT GLOB '*[^0-9a-f]*'
	AND typeof(a.tenant)='text' AND length(a.tenant)=31 AND instr(a.tenant,char(0))=0
	AND substr(a.tenant,1,7)='tenant_' AND substr(a.tenant,8) NOT GLOB '*[^0-9a-f]*'
	AND typeof(a.digest)='text' AND length(a.digest)=64 AND instr(a.digest,char(0))=0 AND a.digest NOT GLOB '*[^0-9a-f]*'
	AND a.objects=json_array(json_object('type','cell_instance','id',a.cell),json_object('type','installation','id',?1),
		json_object('type','split_admin','id',u.id),json_object('type','split_attempt','id',?2),
		json_object('type','split_plan_sha256','id',a.digest),json_object('type','tenant','id',a.tenant))
	AND (r.role='combined' OR (a.cell=i.instance_id AND a.tenant=r.tenant_id))
	AND (r.role='tenant' OR EXISTS(SELECT 1 FROM main.bootstrap WHERE id=1
		AND typeof(used_ms)='integer' AND typeof(expires_ms)='integer' AND used_ms>0 AND used_ms<expires_ms
		AND typeof(token_hash)='text' AND length(token_hash)=64 AND instr(token_hash,char(0))=0
		AND token_hash NOT GLOB '*[^0-9a-f]*')))`

// splitBootstrapLogins checks the first event after initialization. The
// platform has a separate history, never a login prefix. A longer profile
// must additionally validate the entire sequence through H0.
func splitBootstrapLogins(ctx context.Context, tx *sql.Tx, role string) (int, bool) {
	if role == "platform" {
		return 0, true
	}
	// At most 39 bytes for an IPv6 literal plus the 13-byte JSON envelope.
	const query = `SELECT e.action, CASE WHEN e.action='session.sign_in' THEN e.detail ELSE '' END
		FROM main.audit_log e WHERE e.seq=6 AND (e.action='approval.created' OR (
			e.action='session.sign_in' AND e.outcome='ok' AND e.object_type='user'
			AND e.actor=(SELECT id FROM main.users WHERE id=e.actor) AND e.object_id=e.actor
			AND typeof(e.detail)='text' AND length(CAST(e.detail AS BLOB))<=52
			AND typeof(e.ts_ms)='integer' AND e.ts_ms>0 AND EXISTS (
				SELECT 1 FROM main.audit_log b, main.audit_log a, main.approvals p
				WHERE b.seq=5 AND a.seq=7 AND b.actor=e.actor AND (a.action<>'approval.created' OR p.created_by=e.actor)
				AND p.action='activate_tenant_separation' AND e.ts_ms<=p.created_ms
				AND typeof(b.ts_ms)='integer' AND typeof(a.ts_ms)='integer' AND e.ts_ms BETWEEN b.ts_ms AND a.ts_ms
				AND e.prev_hash=b.hash AND typeof(b.hash)='text' AND b.hash<>''
				AND a.prev_hash=e.hash AND typeof(e.hash)='text' AND e.hash<>'' AND e.hash<>b.hash)))`
	var action, detail string
	if tx.QueryRowContext(ctx, query).Scan(&action, &detail) != nil {
		return 0, false
	}
	if action == "approval.created" {
		return 0, true
	}
	return 1, splitLocalLoginDetail(detail)
}

func splitLocalLoginDetail(detail string) bool {
	// Canonical IP literals need no JSON escapes. Require the exact local
	// Authn encoding, not a decoded object that could hide duplicate fields.
	raw, prefix := strings.CutPrefix(detail, `{"source":"`)
	raw, suffix := strings.CutSuffix(raw, `"}`)
	ip, err := netip.ParseAddr(raw)
	return prefix && suffix && err == nil && ip.Zone() == "" && ip.String() == raw
}

// Five initialization and three admission events. The verified local history
// contributes H0-5 events. Parameter ?5 shifts only the suffix. The caller
// authenticates the chain and anchor. bootstrap.used is at seq 5 unless
// automatic update checks came first; splitLoginHistory then replays every
// event from seq 5 and admits only those checks before it.
const splitInitialization = ` FROM main.audit_log LEFT JOIN main.users u ON u.id=actor
	WHERE outcome='ok' AND (
		(actor='system' AND (
			(seq=1 AND action='instance.created' AND object_type='instance' AND object_id=?1) OR
			(seq=2 AND action='internal_ca.created' AND object_type='internal_ca' AND object_id=?1) OR
			(seq=3 AND action='console_certificate.issued' AND object_type='console_certificate') OR
			(seq=4 AND action='bootstrap.installed' AND object_type='bootstrap'))) OR
		(actor=u.id AND action='bootstrap.used' AND object_type='user' AND object_id=u.id
			AND seq=(SELECT min(b.seq) FROM main.audit_log b WHERE b.action='bootstrap.used'))`

const splitThroughAuthorization = splitInitialization + ` OR (actor=u.id AND u.id=(SELECT created_by FROM main.approvals WHERE id=?3) AND (
			(seq=6+?5 AND action='approval.created' AND object_type='approval' AND object_id=?3) OR
			(seq=7+?5 AND action='approval.used' AND object_type='approval' AND object_id=?3) OR
			(seq=8+?5 AND action='migration.authorized' AND object_type='split_attempt' AND object_id=?2)))`

const localAdmissionAudit = `SELECT count(*)=8 AND ?4='combined' AND (?5=1 OR ?5>=3)` + splitThroughAuthorization + `)`

// B, F and C also require both backup events; F and C require the flip.
const inactiveOriginalAudit = `SELECT count(*)=10+(?4='tenant')` + splitThroughAuthorization + ` OR
		(actor='system:migration' AND (
			(seq=9+?5 AND action='migration.backup_publish_intent' AND object_type='instance' AND object_id=?1) OR
			(seq=10+?5 AND action='migration.backup_created' AND object_type='instance' AND object_id=?1) OR
			(seq=11+?5 AND ?4='tenant' AND action='migration.flipped' AND object_type='split_attempt' AND object_id=?2))))`

const inactivePlatform = `SELECT EXISTS(SELECT 1 FROM main.tenants t
	JOIN main.tenant_keys k ON k.tenant_id=t.id, main.users u
	WHERE t.is_default=1 AND t.state='active' AND t.generation=1 AND t.schema_version=?2
	AND t.backup_retention_days IS NULL AND typeof(t.name)='text' AND t.name<>'' AND instr(t.name,char(0))=0
	AND length(t.id)=31 AND instr(t.id,char(0))=0 AND substr(t.id,1,7)='tenant_'
	AND substr(t.id,8) NOT GLOB '*[^0-9a-f]*'
	AND k.version=1 AND k.wrapping_version=1 AND k.state='active' AND k.recovery_ms IS NULL
	AND EXISTS(SELECT 1 FROM main.tenant_members WHERE user_id=u.id AND target='platform' AND tenant_id IS NULL AND role='admin')
	AND EXISTS(SELECT 1 FROM main.tenant_members WHERE user_id=u.id AND target=t.id AND tenant_id=t.id AND role='admin')
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=1 AND actor='system' AND action='platform.preparing'
		AND object_type='instance' AND object_id=?1 AND outcome='ok')
	AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=2 AND action='access.prepared'
        AND (actor=u.id OR EXISTS(SELECT 1 FROM main.users a WHERE a.id=actor AND a.idp_subject<>'' AND a.role='admin' AND a.disabled=0 AND a.retired=0))
		AND object_type='tenant' AND object_id=t.id AND outcome='ok'))`
