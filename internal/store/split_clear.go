package store

import (
	"context"
	"database/sql"
	"maps"
)

// ClearSplitPlatform removes five singletons and the two installation envelopes
// from the immediate combined writer after rewrap, discard and user projection,
// the release token, and the directory configuration moved by
// StageMigrationDirectory with its client key, each exactly as staged.
// The caller pins the original combined and preparing platform readers, verifies
// both files, schemas, approved IDs, audit and keys, and must roll back the whole
// writer on any error. Never commit this intermediate state separately.
func ClearSplitPlatform(ctx context.Context, tx, source, platform *sql.Tx, installationID string) error {
	if tx == nil || source == nil || platform == nil || tx == source || tx == platform || source == platform ||
		ctx.Err() != nil || !splitAdminID(installationID, "inst_") ||
		!splitSourceReady(ctx, source, "agent_console_address", SplitMovePlatform) ||
		!splitSourceReady(ctx, platform, "agent_console_address", SplitMovePlatform) {
		return ErrConflict
	}
	var readOnly, foreignKeys int
	if tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		tx.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 ||
		!splitClearSchema(ctx, tx) || !splitUserTriggers(ctx, tx) || !splitClearAccess(ctx, tx, source, platform) {
		return ErrConflict
	}
	var rows splitClearRows
	defer rows.ca.clear()
	defer rows.console.clear()
	defer rows.directory.clear()
	defer rows.token.clear()
	if !rows.prepare(ctx, tx, source, platform, installationID) || !rows.remove(ctx, tx) ||
		!rows.cleared(ctx, tx, source, platform) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

type splitClearRows struct {
	SplitAuthority
	ca, console splitAuthorityPair
	address     splitClearAddress
	settings    splitServerSettings
	updates     splitUpdateHistory
	token       splitTransferRow
	directory   splitMigrationDirectory
	plan        SplitSecretPlan
}

type splitClearAddress struct {
	selected, server, saved string
	version                 int64
}

func readClearAddress(ctx context.Context, tx *sql.Tx) (splitClearAddress, bool) {
	var a splitClearAddress
	const query = `SELECT selected_url,server_url,saved_default,version FROM main.agent_console_address
		WHERE singleton=1 AND typeof(singleton)='integer' AND typeof(version)='integer' AND version>=0
		AND (SELECT count(*) FROM main.agent_console_address)=1
		AND (SELECT count(*) FROM main.pragma_table_xinfo('agent_console_address','main'))=5
		AND typeof(selected_url)='text' AND instr(selected_url,char(0))=0 AND length(selected_url)<=512
		AND typeof(server_url)='text' AND instr(server_url,char(0))=0 AND length(server_url)<=512
		AND typeof(saved_default)='text' AND instr(saved_default,char(0))=0 AND length(saved_default)<=512`
	err := tx.QueryRowContext(ctx, query).Scan(&a.selected, &a.server, &a.saved, &a.version)
	return a, err == nil
}

func (r *splitClearRows) prepare(ctx context.Context, tx, source, platform *sql.Tx, installation string) bool {
	var ok bool
	r.address, ok = readClearAddress(ctx, source)
	if !ok {
		return false
	}
	for _, other := range []*sql.Tx{tx, platform} {
		if a, ok := readClearAddress(ctx, other); !ok || a != r.address {
			return false
		}
	}
	if r.settings, ok = readSplitServerSettings(ctx, source); !ok {
		return false
	}
	for _, other := range []*sql.Tx{tx, platform} {
		if s, ok := readSplitServerSettings(ctx, other); !ok || s != r.settings {
			return false
		}
	}
	// The writer must still have the original completed request. Only the
	// platform has the reduced projection without actionable request fields.
	var err error
	r.updates, err = splitUpdatesSource(ctx, source)
	if err != nil || r.updates.instance != installation {
		return false
	}
	if h, ok := splitUpdatesCombined(ctx, tx); !ok || h != r.updates {
		return false
	}
	if id := r.updates.token; id != "" && (!splitUpdateToken(ctx, source, id, &r.token) ||
		!sameSplitUpdateToken(ctx, source, tx, id) || !sameSplitUpdateToken(ctx, source, platform, id)) {
		return false
	}
	if h, ok := splitUpdatesTarget(ctx, platform); !ok || h != r.updates.staged() {
		return false
	}
	r.SplitAuthority, err = splitAuthorityPairing(ctx, source, platform, true)
	if err != nil || r.ConsoleSecretID == "" {
		return false
	}
	if a, err := splitAuthorityInTx(ctx, tx); err != nil || a != r.SplitAuthority {
		return false
	}
	for _, id := range r.pairIDs() {
		if !r.samePair(ctx, source, tx, id) || !r.samePair(ctx, source, platform, id) {
			return false
		}
	}
	if !r.readPair(ctx, source, r.InternalCASecretID, &r.ca) || !r.readPair(ctx, source, r.ConsoleSecretID, &r.console) {
		return false
	}
	r.plan, err = ReadSplitSecretPlan(ctx, source)
	if err != nil {
		return false
	}
	current, err := splitSecretPlanInTx(ctx, tx)
	if err != nil || !maps.Equal(current, r.plan) {
		return false
	}
	// The same configuration and key, still sealed by the installation, in
	// all three views. The full plan classifies exactly this key as moved.
	if !r.directory.read(ctx, source) || !r.directory.owned(ctx, source, r.plan) ||
		!splitDirectoryExclusive(ctx, source, &r.directory) ||
		!sameMigrationDirectory(ctx, &r.directory, tx) || !sameMigrationDirectory(ctx, &r.directory, platform) ||
		!splitDirectoryExclusive(ctx, tx, &r.directory) || !splitDirectoryExclusive(ctx, platform, &r.directory) {
		return false
	}
	delete(r.plan, r.InternalCASecretID)
	delete(r.plan, r.ConsoleSecretID)
	if r.directory.keyed() {
		delete(r.plan, r.directory.key.ID)
	}
	delete(r.plan, r.updates.token)
	return r.retained(ctx, tx, source) && ctx.Err() == nil
}

// Count indirect writes as well as the seven direct hits, the release token and
// the one or two directory hits. Both reads also require the original installation and a
// clean FK check.
func (r *splitClearRows) remove(ctx context.Context, tx *sql.Tx) bool {
	var before, after int64
	want := 7 + r.directory.changes()
	if r.updates.token != "" {
		want++
	}
	return tx.QueryRowContext(ctx, splitRewrapReady, r.updates.instance).Scan(&before) == nil &&
		r.deleteRows(ctx, tx) && tx.QueryRowContext(ctx, splitRewrapReady, r.updates.instance).Scan(&after) == nil &&
		after-before == want
}

// All seven predicates use the pinned predecessor, never just an ID or purpose.
// References go first, then the two envelopes. Each call requires one hit.
func (r *splitClearRows) deleteRows(ctx context.Context, tx *sql.Tx) bool {
	a, s, h := r.address, r.settings, r.updates
	if platformChange(tx.ExecContext(ctx, `DELETE FROM main.agent_console_address WHERE singleton=1
		AND selected_url=? AND server_url=? AND saved_default=? AND version=?`, a.selected, a.server, a.saved, a.version)) != nil ||
		platformChange(tx.ExecContext(ctx, `DELETE FROM main.server_settings WHERE singleton=1
		AND revision=? AND saved=? AND trial=? AND reverted=?`, s.revision, s.saved, s.trial, s.reverted)) != nil ||
		platformChange(tx.ExecContext(ctx, `DELETE FROM main.platform_updates WHERE one=1 AND daily=? AND policy_revision=?
		AND token_id IS nullif(?,'') AND checked_ms=? AND next_ms=? AND check_repository=?
		AND request_id=? AND request_action=? AND request_version=? AND request_ms=? AND observed_request=?
		AND request_resolution=? AND request_installed_version=? AND request_resolved_ms=?`,
			h.daily, h.revision, h.token, h.checked, h.next, h.repository, h.request, h.action, h.version, h.requested, h.observed,
			h.resolution, h.resolvedVersion, h.resolved)) != nil {
		return false
	}
	ca, cc := &r.ca, &r.console
	if platformChange(tx.ExecContext(ctx, `DELETE FROM main.internal_ca WHERE id=1 AND cert_pem=? AND fingerprint=?
		AND key_secret_id=? AND not_before_ms=? AND not_after_ms=? AND created_ms=?`,
		ca.cert, ca.fingerprint, r.InternalCASecretID, ca.before, ca.after, ca.issued)) != nil ||
		platformChange(tx.ExecContext(ctx, `DELETE FROM main.console_certificate WHERE id=1 AND hosts=? AND cert_pem=?
		AND key_secret_id=? AND serial=? AND fingerprint=? AND not_before_ms=? AND not_after_ms=? AND issued_ms=?`,
			cc.hosts, cc.cert, r.ConsoleSecretID, cc.serial, cc.fingerprint, cc.before, cc.after, cc.issued)) != nil {
		return false
	}
	const envelope = `DELETE FROM main.secrets WHERE id=? AND object_id=? AND purpose=?
		AND key_version=? AND wrapped_dek=? AND ciphertext=? AND created_ms=?`
	return platformChange(tx.ExecContext(ctx, envelope, r.InternalCASecretID, ca.object, ca.purpose,
		ca.version, ca.wrapped, ca.ciphertext, ca.created)) == nil &&
		platformChange(tx.ExecContext(ctx, envelope, r.ConsoleSecretID, cc.object, cc.purpose,
			cc.version, cc.wrapped, cc.ciphertext, cc.created)) == nil &&
		(h.token == "" || r.token.remove(ctx, tx)) && r.directory.delete(ctx, tx)
}

func (r *splitClearRows) cleared(ctx context.Context, tx, source, platform *sql.Tx) bool {
	var clean bool
	const query = `SELECT NOT EXISTS(SELECT 1 FROM main.idempotent_answers)
		AND (SELECT count(*) FROM main.secrets)=?
		AND NOT EXISTS(SELECT 1 FROM main.secrets WHERE id IN (?,?) OR object_id IN ('internal-ca','console-certificate')
			OR purpose IN ('internal-ca-key','console-key'))
		AND EXISTS(SELECT 1 FROM main.database_role WHERE singleton=1 AND role='combined' AND preparing=0
			AND tenant_id IS NULL AND platform_instance_id IS NULL)`
	if tx.QueryRowContext(ctx, query, len(r.plan), r.InternalCASecretID, r.ConsoleSecretID).Scan(&clean) != nil || !clean {
		return false
	}
	// No envelope may keep a moved credential's ID or binding in the tenant.
	if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main.secrets WHERE CAST(object_id AS TEXT)=?
		OR CAST(purpose AS TEXT) IN (?,?) OR CAST(id AS TEXT) IS ?)`, splitDirectoryObject, splitDirectoryPurpose, splitUpdatePurpose,
		r.directoryID()).Scan(&clean) != nil || !clean {
		return false
	}
	// Read only, from the compiled classification. Never derive a DELETE from it.
	for name, class := range tableClasses {
		if class == platformOnly {
			if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main."`+name+`")`).Scan(&clean) != nil || !clean {
				return false
			}
		}
	}
	return r.exclusive(ctx, tx, sql.NullString{}) && r.retained(ctx, tx, source) && sameSplitUsers(ctx, tx, platform, true)
}

// NULL without a moved key: "IS NULL" never matches a NOT NULL id.
func (r *splitClearRows) directoryID() sql.NullString {
	return sql.NullString{String: r.directory.key.ID, Valid: r.directory.keyed()}
}
