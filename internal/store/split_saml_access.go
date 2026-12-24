package store

import (
	"context"
	"database/sql"
)

// CheckSplitSAMLAccess checks the mixed-account projection after a committed
// PrepareMigrationAccess, before publication. Supply the same independent
// inputs as CheckStagedSplitSAMLUsers and the approved first tenant and local
// administrator. The caller holds the offline locks and verifies fresh query-only
// snapshots, schemas, issuer, intent, audit chains and the separate tenant key
// receipt. This checks stored access, not a successful login or permission to flip.
func CheckSplitSAMLAccess(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings, accounts []SplitSAMLAccount, tenantID, administratorID string) error {
	if !splitAdminID(tenantID, "tenant_") || !splitAdminID(administratorID, "usr_") {
		return ErrConflict
	}
	external, ok := splitSAMLAccountEvidence(ctx, source, target, installationID, directorySource, expected, accounts, true)
	if !ok || !splitSAMLAccessInventory(ctx, target) || CheckStagedSplitUpdates(ctx, source, target) != nil {
		return ErrConflict
	}
	locals, ok := splitSAMLLocalCount(ctx, source, len(external))
	if !ok || !splitSAMLUsersMatch(ctx, source, target, directorySource, external, locals) {
		return ErrConflict
	}
	version, err := LatestSchemaVersion()
	if err != nil || !inactiveCheck(ctx, target, splitSAMLRegistry, tenantID, administratorID, installationID, version) ||
		!inactiveCheck(ctx, target, splitSAMLMemberships, tenantID, administratorID) ||
		!splitSAMLRoleMappings(ctx, target, tenantID, directorySource, expected.Roles) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// A preparing platform has only migration seeds and the projections checked
// here. In particular no static or verified directory facts, sessions, tokens,
// teams, routes or other authority may accompany the new registry. Only names
// from the compiled plan enter SQL, never identifiers from the inspected file.
func splitSAMLAccessInventory(ctx context.Context, tx *sql.Tx) bool {
	if !inactiveCheck(ctx, tx, `SELECT count(*)=? AND `+splitPolicyNoEdges+` FROM main.sqlite_schema WHERE type='table'`, len(tableClasses)) {
		return false
	}
	if !splitProfileTables(ctx, tx, func(name string) (int, bool) {
		switch name {
		case "schema_migrations", "sqlite_sequence", "database_role", "instance", "users", "secrets", "internal_ca",
			"console_certificate", "platform_updates", "sign_in_settings", "access_policy", "tenants", "tenant_keys",
			"tenant_members", "tenant_role_mappings", "audit_log":
			return 0, false
		case "agent_console_address", "server_settings", "heartbeat_settings", "metrics_access", "setup_guide", "policy", "discovery_policy",
			"monitor_policy", "discovery_network_policy", "device_address_policy", "issuance_settings", "worker_agent_update_policy", "mcp_settings":
			return 1, true
		case "discovery_sources":
			return 2, true
		}
		return 0, true
	}) {
		return false
	}
	return inactiveCheck(ctx, tx, `SELECT (SELECT token_hash IS NULL FROM main.metrics_access)
		AND (SELECT mcp_enabled=0 FROM main.mcp_settings)
		AND (SELECT count(*)=5 AND max(hidden)=0 FROM main.pragma_table_xinfo('tenant_members','main'))
		AND (SELECT count(*)=8 AND max(hidden)=0 FROM main.pragma_table_xinfo('tenant_role_mappings','main'))
		AND (SELECT count(*)=9 AND max(hidden)=0 FROM main.pragma_table_xinfo('tenants','main'))`)
}

// The direct writer appends access.prepared. The offline coordinator also
// records platform.preparing beforehand and creates the key separately after
// the access commit. Neither the key's presence nor this audit shape proves a
// verified preparation receipt.
const splitSAMLRegistry = `SELECT (SELECT count(*) FROM main.tenants)=1
	AND EXISTS(SELECT 1 FROM main.tenants WHERE id COLLATE BINARY=?1 AND typeof(id)='text'
		AND typeof(name)='text' AND name=trim(name) AND name<>'' AND instr(name,char(0))=0
		AND typeof(is_default)='integer' AND is_default=1 AND state COLLATE BINARY='active'
		AND typeof(generation)='integer' AND generation=1 AND backup_retention_days IS NULL
		AND typeof(schema_version)='integer' AND schema_version=?4 AND schema_version=(SELECT max(version) FROM main.schema_migrations)
		AND typeof(created_ms)='integer' AND typeof(state_ms)='integer' AND created_ms=state_ms)
	AND (SELECT count(*)<=1 AND count(*)=count(*) FILTER (WHERE tenant_id COLLATE BINARY=?1
		AND version=1 AND state COLLATE BINARY='active' AND recovery_ms IS NULL) FROM main.tenant_keys)
	AND (SELECT count(*) IN (1,2) AND count(*)=count(*) FILTER (WHERE outcome='ok' AND (
		(seq=1 AND actor='system' AND action='platform.preparing' AND object_type='instance' AND object_id=?3) OR
		(seq=(SELECT count(*) FROM main.audit_log) AND actor=?2 AND action='access.prepared' AND object_type='tenant' AND object_id=?1)))
		AND count(*) FILTER (WHERE action='access.prepared')=1 FROM main.audit_log)`

// Only after complete account comparison. Disabled locals keep their tenant
// memberships; retired and external users never receive one. Expected tuples
// are unique, so inclusion plus equal cardinality also excludes duplicates.
const splitSAMLMemberships = `WITH expected(user_id,target,tenant_id,role) AS (
	SELECT id COLLATE BINARY,?1,?1,CASE WHEN request_only=1 THEN 'requester' WHEN team_only=1 THEN 'scoped' ELSE role END
	FROM main.users WHERE retired=0 AND idp_subject COLLATE BINARY=''
	UNION ALL SELECT ?2,'platform',NULL,'admin'
)
SELECT EXISTS(SELECT 1 FROM main.users WHERE id COLLATE BINARY=?2 AND idp_subject COLLATE BINARY=''
		AND role COLLATE BINARY='admin' AND disabled=0 AND retired=0 AND team_only=0 AND request_only=0)
	AND (SELECT count(*) FROM main.tenant_members)=(SELECT count(*) FROM expected)
	AND NOT EXISTS(SELECT user_id,target,tenant_id,role FROM expected
		EXCEPT SELECT user_id COLLATE BINARY,target COLLATE BINARY,tenant_id COLLATE BINARY,role COLLATE BINARY
		FROM main.tenant_members WHERE typeof(created_ms)='integer' AND created_ms=(SELECT created_ms FROM main.tenants))`

// Mirror authn.EntraRolePolicy and the three fixed wire claims in
// authn/entraid (which imports store). Source groups have already passed the
// canonical UUID, trimmed label and uniqueness checks in readDirectoryRoles.
func splitSAMLRoleMappings(ctx context.Context, tx *sql.Tx, tenant, source string, policy *EntraRoles) bool {
	return splitEntraMappings(ctx, tx, tenant, source, policy, false)
}
func splitEntraMappings(ctx context.Context, tx *sql.Tx, tenant, source string, policy *EntraRoles, platform bool) bool {
	type mapping struct{ kind, value, label, role string }
	want := make(map[mapping]bool)
	if policy == nil || policy.AppRoles {
		want[mapping{"app_role", "VERNIMP.Viewer", "VERNIMP.Viewer", "viewer"}] = true
		want[mapping{"app_role", "VERNIMP.Operator", "VERNIMP.Operator", "operator"}] = true
		want[mapping{"app_role", "VERNIMP.Admin", "VERNIMP.Admin", "admin"}] = true
	}
	if policy != nil && policy.GroupMapping {
		for _, g := range policy.Groups {
			want[mapping{"group", g.Group, g.DisplayName, g.Role}] = true
		}
	}
	if len(want) == 0 || len(want) > 32 && !platform {
		return false
	}
	// Never filter on target: a second tenant, platform or another source must
	// not disappear. Consume each expected tuple once, independent of order.
	admins := make(map[mapping]bool)
	if platform {
		for m := range want {
			if m.role == "admin" {
				admins[m] = true
			}
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT kind,value,display_name,role,target='platform',
		((target COLLATE BINARY=?1 AND tenant_id COLLATE BINARY=?1) OR (target='platform' AND tenant_id IS NULL)) AND source COLLATE BINARY=?2
		AND typeof(kind)='text' AND typeof(value)='text' AND typeof(display_name)='text' AND typeof(role)='text'
		AND typeof(created_ms)='integer' AND created_ms=(SELECT created_ms FROM main.tenants)
		FROM main.tenant_role_mappings`, tenant, source)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var m mapping
		var valid, global bool
		if rows.Scan(&m.kind, &m.value, &m.label, &m.role, &global, &valid) != nil || !valid {
			return false
		}
		expected := want
		if global {
			expected = admins
		}
		if !expected[m] {
			return false
		}
		delete(expected, m)
	}
	return rows.Err() == nil && len(want) == 0 && len(admins) == 0
}
