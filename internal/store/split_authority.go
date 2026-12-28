package store

import (
	"context"
	"database/sql"
)

// SplitAuthority identifies the installation's two platform bindings, not
// their contents. ConsoleSecretID is empty only for an absent console pair.
type SplitAuthority struct {
	InternalCASecretID string
	ConsoleSecretID    string
}

// ReadSplitAuthority inventories an initialized combined snapshot. The caller
// verifies the file and schema and must establish external TLS if the console
// pair is absent. Metadata cannot prove that any key opens or matches a cert.
func ReadSplitAuthority(ctx context.Context, source *sql.Tx) (SplitAuthority, error) {
	if !splitSourceReady(ctx, source, "internal_ca", SplitMovePlatform) {
		return SplitAuthority{}, ErrConflict
	}
	return splitAuthorityInTx(ctx, source)
}

// The caller checks the transaction mode. Both paths need the same combined
// role, singleton bindings and exclusivity checks before removing any references.
func splitAuthorityInTx(ctx context.Context, source *sql.Tx) (SplitAuthority, error) {
	if plan, ok := SplitTablePlan("internal_ca"); !ok || plan != SplitMovePlatform {
		return SplitAuthority{}, ErrConflict
	}
	if plan, ok := SplitTablePlan("console_certificate"); !ok || plan != SplitMovePlatform {
		return SplitAuthority{}, ErrConflict
	}
	if plan, ok := SplitTablePlan("secrets"); !ok || plan != SplitSecrets {
		return SplitAuthority{}, ErrConflict
	}
	var inventory SplitAuthority
	var console sql.NullString
	if err := source.QueryRowContext(ctx, splitAuthorityBindings).Scan(&inventory.InternalCASecretID, &console); err != nil {
		return SplitAuthority{}, ErrConflict
	}
	inventory.ConsoleSecretID = console.String
	if !inventory.exclusive(ctx, source, sql.NullString{}) {
		return SplitAuthority{}, ErrConflict
	}
	return inventory, nil
}

// Also protect the destination's own probe from unrelated consumers.
func (inventory SplitAuthority) exclusive(ctx context.Context, tx *sql.Tx, probe sql.NullString) bool {
	console := sql.NullString{String: inventory.ConsoleSecretID, Valid: inventory.ConsoleSecretID != ""}
	// The identifiers below are compiled constants, never schema input. Include
	// non-FK references and compare BLOB aliases as text too. An absent console
	// binds SQL NULL, not the empty sentinel used by unrelated optional slots.
	for _, ref := range splitAuthorityOtherRefs() {
		query := `SELECT EXISTS(SELECT 1 FROM main.` + ref.table + ` WHERE CAST(` + ref.column + ` AS TEXT) IN (?,?,?))`
		var shared bool
		if err := tx.QueryRowContext(ctx, query, inventory.InternalCASecretID, console, probe).Scan(&shared); err != nil || shared {
			return false
		}
	}
	var shared bool
	err := tx.QueryRowContext(ctx, splitAuthorityBindingRefs, inventory.InternalCASecretID, console, probe).Scan(&shared)
	return err == nil && !shared && ctx.Err() == nil
}

// Neither key_secret_id has an FK. Verify both directions: exactly one matching
// secret per present singleton, no other row claiming either object or purpose.
// The names mirror internalca.Authority and app.loadConsoleKey; Put uses NewID("sec").
const splitAuthorityBindings = `WITH refs AS (
	SELECT key_secret_id AS sid,'internal-ca' AS object_id,'internal-ca-key' AS purpose FROM main.internal_ca
	UNION ALL SELECT key_secret_id,'console-certificate','console-key' FROM main.console_certificate
)
SELECT ca.key_secret_id,cc.key_secret_id FROM main.internal_ca ca
LEFT JOIN main.console_certificate cc ON cc.id=1
WHERE ca.id=1 AND (SELECT count(*) FROM main.internal_ca)=1
	AND (SELECT count(*) FROM main.console_certificate)=(cc.id IS NOT NULL)
	AND ca.key_secret_id IS NOT cc.key_secret_id
	AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name IN ('internal_ca','console_certificate','secrets'))=3
	AND (SELECT count(*) FROM main.database_role)=1
	AND EXISTS(SELECT 1 FROM main.database_role WHERE singleton=1 AND role='combined' AND preparing=0
		AND tenant_id IS NULL AND platform_instance_id IS NULL)
	AND (SELECT count(*) FROM main.instance)=1
	AND EXISTS(SELECT 1 FROM main.instance WHERE id=1 AND typeof(instance_id)='text' AND instance_id<>''
		AND instance_id=trim(instance_id) AND instr(instance_id,char(0))=0)
	AND (SELECT count(*) FROM pragma_table_xinfo('internal_ca','main'))=7
	AND (SELECT count(*) FROM pragma_table_xinfo('console_certificate','main'))=9
	AND (SELECT count(*) FROM pragma_table_xinfo('secrets','main'))=7
	AND NOT EXISTS(SELECT 1 FROM refs r WHERE typeof(r.sid)<>'text' OR length(r.sid)<>28
		OR instr(r.sid,char(0))<>0 OR substr(r.sid,1,4)<>'sec_' OR substr(r.sid,5) GLOB '*[^0-9a-f]*'
		OR (SELECT count(*) FROM main.secrets s WHERE s.id=r.sid AND s.object_id=r.object_id
			AND s.purpose=r.purpose AND typeof(s.key_version)='integer' AND s.key_version BETWEEN 1 AND 4294967295)<>1)
	AND (SELECT count(*) FROM main.secrets WHERE CAST(id AS TEXT) IN (SELECT sid FROM refs)
		OR CAST(object_id AS TEXT) IN ('internal-ca','console-certificate')
		OR CAST(purpose AS TEXT) IN ('internal-ca-key','console-key'))=(SELECT count(*) FROM refs)`

// All other direct secret references in the current schema. Sign-in flow
// credential_id also names a secret for certificate-based directory sign-in.
func splitAuthorityOtherRefs() []struct{ table, column string } {
	return []struct{ table, column string }{
		{"acme_orders", "key_secret_id"},
		{"acmes_eab", "secret_id"},
		{"adcs_requests", "key_secret_id"},
		{"ca_profiles", "account_key_secret_id"},
		{"ca_profiles", "eab_hmac_secret_id"},
		{"connection_profiles", "auth_secret_id"},
		{"discovery_ssh_hosts", "key_secret_id"},
		{"discovery_sources", "ct_token_secret_id"},
		{"dns_profiles", "credential_secret_id"},
		{"heartbeat_settings", "url_secret_id"},
		{"issuing_ca_crl_failures", "key_secret_id"},
		{"issuing_ca_crl_restore_margin", "key_secret_id"},
		{"issuing_ca_generations", "key_secret_id"},
		{"issuing_ca_requests", "key_secret_id"},
		{"issuing_ca_root_drafts", "key_secret_id"},
		{"issuing_ca_versions", "key_secret_id"},
		{"scep_credentials", "secret_id"},
		{"ldap_sign_in", "bind_secret_id"},
		{"tenant_ldap_sign_in", "bind_secret_id"},
		{"manual_certificate_requests", "key_secret_id"},
		{"notification_secrets", "secret_id"},
		{"pending_connection_certificates", "secret_id"},
		{"platform_updates", "token_id"},
		{"secret_store_credentials", "secret_id"},
		{"secret_stores", "credential_secret_id"},
		{"sign_in_flows", "credential_id"},
		{"sign_in_settings", "pending_secret_id"},
		{"sign_in_settings", "secret_id"},
		{"sign_in_settings", "tested_secret_id"},
		{"versions", "key_secret_id"},
		{"worker_operations", "password_secret_id"},
	}
}

// Linux binding password IDs also occur inside binding metadata. Inspect only
// these references in SQLite; no parameter or operation payload is returned.
const splitAuthorityBindingRefs = `WITH metadata(doc) AS (
	SELECT params FROM main.bindings
	UNION ALL SELECT params FROM main.deployment_bindings
	UNION ALL SELECT operation FROM main.worker_operations
	UNION ALL SELECT json_extract(params,'$.binding') FROM main.jobs WHERE kind='preflight_binding'
)
SELECT EXISTS(SELECT 1 FROM metadata m,json_tree(m.doc) j
	WHERE j.key='password_secret_id' AND j.atom IN (?,?,?))`
