package store

import (
	"context"
	"database/sql"
	"strings"
)

// DiscardSplitTransient removes only transient combined-state rows before the
// caller changes the instance or file role. The caller must already have locked
// and verified the file, schema, recovery access and migration prerequisites.
// Roll back the entire caller transaction on any error, including cancellation.
func DiscardSplitTransient(ctx context.Context, tx *sql.Tx, expectedInstanceID string) error {
	if tx == nil || ctx.Err() != nil || expectedInstanceID == "" || strings.TrimSpace(expectedInstanceID) != expectedInstanceID ||
		strings.ContainsRune(expectedInstanceID, 0) || CheckSplitInventory(ctx, tx) != nil {
		return ErrConflict
	}
	var readOnly, foreignKeys int
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 {
		return ErrConflict
	}
	var ready bool
	if tx.QueryRowContext(ctx, splitTransientReady, expectedInstanceID).Scan(&ready) != nil || !ready {
		return ErrConflict
	}

	// No identifier read from the database can become a deletion target. A new
	// discard rule or column needs its own review before any of these writes.
	tables := [...]struct{ name, columns string }{
		{"sessions", "id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms,confirmed_ms,confirmed_role,confirmed_method,order_install_confirm,renewal_confirm,host_adoption_confirm,active_tenant_id"},
		{"sign_in_flows", "id,state_hash,binding_hash,purpose,user_id,session_hash,request,request_hash,credential_id,config_version,state,problem,created_ms,expires_ms,auth_time_ms,result"},
		{"platform_verified_groups", "user_id,source,kind,value,verified_ms"},
		{"verified_team_groups", "user_id,source,principal"},
		{"bootstrap", "id,token_hash,expires_ms,used_ms"},
		{"idempotent_answers", "actor,route,key,request_hash,status,response,created_ms"},
	}
	discard := 0
	for name := range tableClasses {
		if action, ok := SplitTablePlan(name); ok && action == SplitDiscard {
			discard++
		}
	}
	if discard != len(tables) {
		return ErrConflict
	}
	for _, table := range tables {
		if action, ok := SplitTablePlan(table.name); !ok || action != SplitDiscard {
			return ErrConflict
		}
		var columns string
		if tx.QueryRowContext(ctx, `SELECT group_concat(name, ',' ORDER BY cid) FROM main.pragma_table_xinfo(?,'main')
			HAVING max(hidden)=0 AND count(*)=?`, table.name, strings.Count(table.columns, ",")+1).Scan(&columns) != nil || columns != table.columns {
			return ErrConflict
		}
	}

	return discardSplitTransientRows(ctx, tx)
}

// Only called on the checked transaction above. Keep the write set literal.
func discardSplitTransientRows(ctx context.Context, tx *sql.Tx) error {
	var before, after, deleted int64
	if tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil {
		return ErrConflict
	}
	for _, statement := range [...]string{
		`DELETE FROM main.platform_verified_groups`, `DELETE FROM main.verified_team_groups`,
		`DELETE FROM main.sessions`,
		`DELETE FROM main.sign_in_flows`,
		`DELETE FROM main.bootstrap`,
		`DELETE FROM main.idempotent_answers`,
	} {
		result, err := tx.ExecContext(ctx, statement)
		if err != nil {
			return ErrConflict
		}
		n, err := result.RowsAffected()
		if err != nil || n < 0 {
			return ErrConflict
		}
		deleted += n
	}
	var empty bool
	if tx.QueryRowContext(ctx, `SELECT total_changes(), NOT EXISTS(SELECT 1 FROM main.sessions)
		AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows) AND NOT EXISTS(SELECT 1 FROM main.bootstrap)
		AND NOT EXISTS(SELECT 1 FROM main.platform_verified_groups) AND NOT EXISTS(SELECT 1 FROM main.verified_team_groups)
 AND NOT EXISTS(SELECT 1 FROM main.idempotent_answers)`).Scan(&after, &empty) != nil ||
		!empty || after-before != deleted || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// Reject incoming FKs regardless of action, even if currently unpopulated.
// Only sessions and the two verification caches have outgoing FKs: removing child rows cannot delete their
// parents. TEMP triggers can target main; no transient table has a trigger.
const splitTransientReady = `WITH transient(name) AS (
	VALUES ('sessions'),('sign_in_flows'),('bootstrap'),('idempotent_answers'),('verified_team_groups'),('platform_verified_groups')
), edges AS (
	SELECT m.name AS child,f."from" AS col,f."table" AS parent,f."to" AS target,f.seq,f.on_delete,f.on_update
	FROM main.sqlite_schema m JOIN main.pragma_foreign_key_list(m.name,'main') f
	WHERE m.type='table' AND (m.name IN transient OR lower(f."table") IN transient)
)
SELECT (SELECT count(*) FROM main.database_role)=1 AND EXISTS(
	SELECT 1 FROM main.database_role WHERE singleton=1 AND role='combined' COLLATE BINARY AND preparing=0
	AND tenant_id IS NULL AND platform_instance_id IS NULL)
	AND (SELECT count(*) FROM main.instance)=1 AND EXISTS(
		SELECT 1 FROM main.instance WHERE id=1 AND typeof(instance_id)='text' AND instance_id=? COLLATE BINARY)
	AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name IN transient AND sql GLOB 'CREATE TABLE *')=6
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND lower(tbl_name) IN transient)
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')
	AND (SELECT count(*) FROM edges)=4
 AND (SELECT count(DISTINCT child) FROM edges WHERE child IN ('platform_verified_groups','verified_team_groups')
 AND col='user_id' AND parent='users' AND target='id' AND seq=0 AND on_delete='CASCADE' AND on_update='NO ACTION')=2
	AND EXISTS(SELECT 1 FROM edges WHERE child='sessions' AND col='user_id' AND parent='users' AND target='id'
		AND seq=0 AND on_delete='NO ACTION' AND on_update='NO ACTION')
	AND EXISTS(SELECT 1 FROM edges WHERE child='sessions' AND col='active_tenant_id' AND parent='tenants' AND target='id'
		AND seq=0 AND on_delete='RESTRICT' AND on_update='NO ACTION')
	AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check('sessions','main'))`
