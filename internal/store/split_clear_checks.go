package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
)

// Check the shape of the staged access, not the authority to select its IDs.
// The caller already bound those IDs, the tenant envelope and the two audit
// heads to the approved attempt. A prepared platform is not a combined source.
func splitClearAccess(ctx context.Context, tx, source, platform *sql.Tx) bool {
	const prepared = `SELECT t.id,coalesce((SELECT actor FROM main.audit_log WHERE seq=2 AND action='access.prepared'),m.user_id)
        FROM main.tenants t,main.tenant_members m,main.tenant_keys k
		WHERE m.target='platform' AND (EXISTS(SELECT 1 FROM main.audit_log WHERE seq=2 AND action='access.prepared')
 OR (SELECT count(*) FROM main.tenant_members WHERE target='platform')=1) AND t.schema_version=(SELECT max(version) FROM main.schema_migrations)
		AND (SELECT count(*) FROM main.tenant_keys)=1 AND k.tenant_id=t.id AND k.version=1
		AND k.state='active' AND k.recovery_ms IS NULL
		AND NOT EXISTS(SELECT 1 FROM main.tenant_routes) AND NOT EXISTS(SELECT 1 FROM main.tenant_networks) AND NOT EXISTS(SELECT 1 FROM main.tenant_ldap_sign_in)
		AND NOT EXISTS(SELECT 1 FROM main.device_claims) AND NOT EXISTS(SELECT 1 FROM main.console_permits)
		AND NOT EXISTS(SELECT 1 FROM main.console_keys) AND NOT EXISTS(SELECT 1 FROM main.listener_names)
		AND NOT EXISTS(SELECT 1 FROM main.shared_console_adoption) AND NOT EXISTS(SELECT 1 FROM main.backup_sets)
		AND NOT EXISTS(SELECT 1 FROM main.backup_set_members)
		AND NOT EXISTS(SELECT 1 FROM main.tenant_transitions)
		AND NOT EXISTS(SELECT 1 FROM main.tenant_deletion_policy)`
	var tenant, admin string
	var ok bool
	if platform.QueryRowContext(ctx, prepared).Scan(&tenant, &admin) != nil ||
		!splitAdminID(tenant, "tenant_") || !splitAdminID(admin, "usr_") ||
		platform.QueryRowContext(ctx, splitProjectionPlatform).Scan(&ok) != nil || !ok ||
		CheckSplitAccess(ctx, source, platform, tenant, admin) != nil || !sameSplitUsers(ctx, tx, platform, true) {
		return false
	}
	var changes, remaining int64
	if tx.QueryRowContext(ctx, splitProjectionState).Scan(&changes, &remaining) != nil || remaining != 0 ||
		source.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main.sessions WHERE active_tenant_id IS NOT NULL)`).Scan(&ok) != nil || !ok {
		return false
	}
	for _, view := range []*sql.Tx{tx, source, platform} {
		if view.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')
			AND NOT EXISTS(SELECT 1 FROM main.ldap_sign_in)
			AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))
			AND EXISTS(SELECT 1 FROM main.platform_updates WHERE typeof(one)='integer' AND typeof(daily)='integer'
				AND typeof(request_resolved_ms)='integer' AND typeof(candidate)='text' AND typeof(failure)='text'
				AND typeof(request_resolution)='text' AND typeof(request_installed_version)='text')`).Scan(&ok) != nil || !ok {
			return false
		}
	}
	before, valid := splitUserReferences(ctx, source)
	after, same := splitUserReferences(ctx, tx)
	return valid && same && before == after
}

// The platform-only tables have no triggers. None of the seven Move tables
// accepts incoming FKs. Require the known fifteen non-cascading secret edges,
// including platform_updates.token_id, and no other outgoing edge on a write
// target. Full catalog and migration verification remain caller prerequisites.
func splitClearSchema(ctx context.Context, tx *sql.Tx) bool {
	count := 0
	for name, class := range tableClasses {
		if class != platformOnly {
			continue
		}
		count++
		var trigger bool
		if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.sqlite_schema
			WHERE type='trigger' AND tbl_name=? COLLATE NOCASE)`, name).Scan(&trigger) != nil || trigger {
			return false
		}
	}
	var exact bool
	return count == 27 && tx.QueryRowContext(ctx, splitClearEdges).Scan(&exact) == nil && exact
}

const splitClearEdges = `WITH moved(name) AS (VALUES ('internal_ca'),('console_certificate'),
	('agent_console_address'),('platform_updates'),('server_settings'),('sign_in_settings'),('ldap_sign_in')),
expected(child,col,del) AS (SELECT column1,column2,'NO ACTION' FROM (VALUES ('notification_secrets','secret_id'),('pending_connection_certificates','secret_id'),
	('platform_updates','token_id'),('worker_operations','password_secret_id'),('issuing_ca_requests','key_secret_id'),
	('issuing_ca_root_drafts','key_secret_id'),('issuing_ca_generations','key_secret_id'),
	('issuing_ca_crl_restore_margin','key_secret_id'),('issuing_ca_crl_failures','key_secret_id'),
	('issuing_ca_versions','key_secret_id'),('discovery_ssh_hosts','key_secret_id'),('discovery_sources','ct_token_secret_id'),('acmes_eab','secret_id'),('scep_credentials','secret_id'),
	('heartbeat_settings','url_secret_id'),('manual_certificate_requests','key_secret_id'))
	UNION ALL SELECT 'secret_store_credentials','secret_id','CASCADE'),
edges AS (
	SELECT m.name AS child,f."from" AS col,f."table" AS parent,f."to" AS target,f.seq,f.on_delete,f.on_update
	FROM main.sqlite_schema m JOIN main.pragma_foreign_key_list(m.name,'main') f
	WHERE m.type='table' AND (lower(f."table") IN moved OR lower(f."table")='secrets'
		OR lower(m.name) IN moved OR lower(m.name)='secrets')
)
SELECT NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name='secrets' COLLATE NOCASE)
	AND (SELECT count(*) FROM edges)=(SELECT count(*) FROM expected)
	AND NOT EXISTS(SELECT child,col,del FROM expected EXCEPT SELECT child,col,on_delete FROM edges
		WHERE parent='secrets' AND target='id' AND seq=0 AND on_update='NO ACTION')`

// Before and after the seven deletes, every retained ID must still have the
// original metadata and a newly wrapped v1 envelope, even for v1 -> v1. Shape
// and inequality are not authentication; the enclosing transfer checks the rings.
func (r *splitClearRows) retained(ctx context.Context, tx, source *sql.Tx) bool {
	for id, class := range r.plan {
		if (class != SplitSecretTenant && class != SplitSecretKEKProbe) || !splitClearRetainedRow(ctx, tx, source, id) {
			return false
		}
	}
	return len(r.plan) > 0
}

func splitClearRetainedRow(ctx context.Context, tx, source *sql.Tx, id string) bool {
	var old, current splitTransferRow
	defer old.clear()
	defer current.clear()
	return old.read(ctx, source, id) && current.read(ctx, tx, id) && old.ObjectID == current.ObjectID &&
		old.Purpose == current.Purpose && old.created == current.created && current.Sealed.KeyVersion == 1 &&
		len(old.Sealed.Ciphertext) == len(current.Sealed.Ciphertext) &&
		subtle.ConstantTimeCompare(old.Sealed.WrappedDEK, current.Sealed.WrappedDEK) == 0 &&
		subtle.ConstantTimeCompare(old.Sealed.Ciphertext, current.Sealed.Ciphertext) == 0
}
