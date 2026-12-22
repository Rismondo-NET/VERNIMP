package store

// Only the original file carries the spent approval. Check its scope against
// the local identities as well as the caller's IDs. The authenticated order
// and approval.CheckSpentSplit remain authoritative for the plan and times.
const inactiveOriginal = `WITH spent AS (
	SELECT *,json_extract(objects,'$[0].id') AS cell,json_extract(objects,'$[4].id') AS digest,
		json_extract(objects,'$[5].id') AS tenant FROM main.approvals WHERE id=?3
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
	AND (r.role='combined' OR (a.cell=i.instance_id AND a.tenant=r.tenant_id)))
	AND (SELECT count(*) FROM main.split_attempts)=1
	AND (SELECT count(*) FROM main.approvals WHERE used_by=?2)=1`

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
