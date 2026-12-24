package splitrecovery

import (
	"context"
	"database/sql"
	"errors"
)

var errCellInventory = errors.New("the migrated cell inventory could not be confirmed")

// CheckMigratedCellInventory checks the cleanup postconditions in the caller's
// transaction, before the role flip or on a later read-only snapshot. The caller
// separately verifies schema, identity, role, user projection and key ownership.
func CheckMigratedCellInventory(ctx context.Context, tx *sql.Tx) error {
	if tx == nil || ctx.Err() != nil {
		return errCellInventory
	}
	// Only these compiled-in names enter SQL. Even the two migration seeds must
	// be absent in a converted cell. A missing table or empty view is not proof.
	for _, name := range [...]string{
		"sessions", "sign_in_settings", "sign_in_flows", "ldap_sign_in", "tenant_ldap_sign_in", "bootstrap",
		"internal_ca", "console_certificate", "agent_console_address", "platform_updates", "server_settings",
		"tenants", "tenant_keys", "tenant_members", "tenant_role_mappings", "platform_verified_groups",
		"tenant_routes", "tenant_networks", "device_claims", "backup_sets", "backup_set_members",
		"tenant_transitions", "tenant_deletion_policy",
		"console_permits", "console_keys", "listener_names", "shared_console_adoption",
		"idempotent_answers",   // Every-file cache, discarded alongside platform state.
		"verified_team_groups", // Directory sign-in cache; a tenant reverifies after the flip.
	} {
		var empty bool
		err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main."`+name+`")
			FROM main.sqlite_schema WHERE type='table' AND name=?`, name).Scan(&empty)
		if err != nil || !empty {
			return errCellInventory
		}
	}

	// Check the entire main file, including retained tables. A reader need not
	// enforce foreign keys on its connection to observe a broken reference.
	// Directory identities stay on their user rows, but no verification time
	// no Entra credential and no release token remain: they belong to the platform.
	const check = `SELECT NOT EXISTS(SELECT 1 FROM main.users
		WHERE typeof(password_hash)<>'text' OR password_hash<>'' COLLATE BINARY OR directory_verified_ms IS NOT NULL)
		AND NOT EXISTS(SELECT 1 FROM main.secrets WHERE object_id='sign-in' OR purpose IN ('sign_in_certificate','platform-update-token'))
		AND NOT EXISTS(SELECT 1 FROM main.pragma_foreign_key_check(NULL,'main'))
		FROM main.sqlite_schema WHERE type='table' AND name='users'`
	var clean bool
	if tx.QueryRowContext(ctx, check).Scan(&clean) != nil || !clean || ctx.Err() != nil {
		return errCellInventory
	}
	return nil
}
