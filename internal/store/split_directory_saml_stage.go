package store

import (
	"context"
	"database/sql"
	"strings"
	"unicode/utf8"
)

// StageSplitSAMLSettings inserts one active configuration into a private,
// preparing platform after authority, updates and policy, before registry or
// audit. The caller locks and verifies both files and schemas, supplies
// authn.SourceDirectory and independently validates and binds expected to the
// approved installation, issuer and signing certificate. Never derive trust
// from the candidate classification. Roll back the whole writer on any error.
// This neither commits nor publishes, stages accounts or enables a login.
func StageSplitSAMLSettings(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings) error {
	if ctx == nil || ctx.Err() != nil || target == nil || source == target ||
		!inactiveCheck(ctx, target, `PRAGMA foreign_keys`) || !splitSAMLMode(ctx, target, false) {
		return ErrConflict
	}
	row, ok := splitSAMLPair(ctx, source, target, installationID, directorySource, expected)
	if !ok || !inactiveCheck(ctx, target, `SELECT NOT EXISTS(SELECT 1 FROM main.sign_in_settings)`) {
		return ErrConflict
	}
	var before int64
	if target.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil {
		return ErrConflict
	}
	// Not PutSignInSettings: never upsert, normalize, or accept a credential
	// or test field. Spell out even the empty slots rather than trust defaults.
	result, err := target.ExecContext(ctx, `INSERT INTO main.sign_in_settings(
		id,active,protocol,version,tenant_id,local_sign_in,updated_ms,session_minutes,role_sources,
		login_label,saml_entity_id,saml_signing_certificate,client_id,secret_id,certificate_pem,
		pending_secret_id,pending_certificate_pem,tested_secret_id,tested_redirect_uri,tested_subject,tested_ms)
		VALUES(1,1,?,?,?,?,?,?,?,?,?,?,'','','','','','','','',NULL)`, row.args()...)
	if platformChange(result, err) != nil || !inactiveCheck(ctx, target, `SELECT changes()=1 AND total_changes()-?=1`, before) ||
		!row.matches(ctx, target) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// CheckStagedSplitSAMLSettings compares fresh query-only snapshots at the
// same pre-registry boundary against the same trusted expectation. The caller
// ensures freshness after commit. No other split gate is discharged by a match.
func CheckStagedSplitSAMLSettings(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, expected SignInSettings) error {
	if ctx == nil || ctx.Err() != nil || target == nil || source == target || !splitSAMLMode(ctx, target, true) ||
		!inactiveCheck(ctx, target, `SELECT total_changes()=0`) {
		return ErrConflict
	}
	row, ok := splitSAMLPair(ctx, source, target, installationID, directorySource, expected)
	if !ok || !row.matches(ctx, target) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

func splitSAMLMode(ctx context.Context, tx *sql.Tx, reader bool) bool {
	var queryOnly, dirty, deferred bool
	return tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly) == nil && queryOnly == reader &&
		tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) == nil && !dirty &&
		tx.QueryRowContext(ctx, `PRAGMA defer_foreign_keys`).Scan(&deferred) == nil && !deferred
}

// Only the public settings and canonical policy participate. Freeze the JSON
// once so the compared bytes and the bytes bound for insertion are identical.
type splitSAMLRow struct {
	version, updated                          int64
	minutes                                   int
	tenant, local, roles, label, entity, cert string
}

func splitSAMLPair(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, s SignInSettings) (splitSAMLRow, bool) {
	row, ok := splitSAMLSettingsEvidence(ctx, source, target, installationID, directorySource, s)
	return row, ok && splitBeforeRegistryReady(ctx, source, target) && inactiveCheck(ctx, target, `SELECT NOT EXISTS(SELECT 1 FROM main.users WHERE idp_tenant IS NOT ''
		OR idp_subject IS NOT '' OR idp_login IS NOT '' OR directory_verified_ms IS NOT NULL)`)
}

// Shared settings, policy and authority evidence. Callers must additionally
// check the users, updater and registry state for their particular phase.
func splitSAMLSettingsEvidence(ctx context.Context, source, target *sql.Tx, installationID, directorySource string, s SignInSettings) (splitSAMLRow, bool) {
	class, err := CheckSplitSAMLCompatibility(ctx, source, installationID, directorySource)
	if err != nil || class != SplitSAMLActiveCandidate || !s.Active || s.Protocol != SignInProtocolSAML ||
		!directoryGroupID(s.TenantID) || !s.Updated.Equal(T(Ms(s.Updated))) || !utf8.ValidString(s.LoginLabel) ||
		!utf8.ValidString(s.SAMLEntityID) || !utf8.ValidString(s.SAMLSigningCertificate) ||
		strings.TrimSpace(s.SAMLEntityID) == "" || strings.TrimSpace(s.SAMLSigningCertificate) == "" ||
		s.ClientID != "" || s.SecretID != "" || s.CertificatePEM != "" || s.PendingSecretID != "" ||
		s.PendingCertificatePEM != "" || s.TestedSecretID != "" || s.TestedRedirectURI != "" || s.TestedSubject != "" || !s.Tested.IsZero() {
		return splitSAMLRow{}, false
	}
	if s.Roles != nil {
		// JSON marshaling would replace invalid bytes rather than preserve them.
		for _, g := range s.Roles.Groups {
			if !utf8.ValidString(g.DisplayName) {
				return splitSAMLRow{}, false
			}
		}
	}
	row := splitSAMLRow{version: s.Version, updated: Ms(s.Updated), minutes: s.SessionMinutes, tenant: s.TenantID,
		local: s.LocalSignIn, roles: JSONString(s.Roles), label: s.LoginLabel, entity: s.SAMLEntityID, cert: s.SAMLSigningCertificate}
	if !row.matches(ctx, source) || !splitDirectoryLayout(ctx, target) {
		return splitSAMLRow{}, false
	}
	from, err := ReadSplitAccessPolicy(ctx, source, installationID)
	to, targetErr := splitPolicySnapshot(ctx, target, installationID, "platform", 1)
	if err != nil || targetErr != nil || from != to {
		return splitSAMLRow{}, false
	}
	// No directory key is supported, even an orphan left behind by a switch
	// of protocols. Reuse the full ownership check and target probe pairing.
	for _, tx := range []*sql.Tx{source, target} {
		if !inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.sqlite_schema
			WHERE name COLLATE NOCASE IN ('pragma_table_xinfo','pragma_foreign_key_list'))`) || !splitClearSchema(ctx, tx) {
			return splitSAMLRow{}, false
		}
	}
	if _, err := ReadSplitSecretPlan(ctx, source); err != nil {
		return splitSAMLRow{}, false
	}
	return row, splitSAMLTargetKeys(ctx, source, target) && ctx.Err() == nil
}

// The probe and the exact authority pairs account for all target envelopes.
// No other consumer may have a reference, even one with no matching envelope.
func splitSAMLTargetKeys(ctx context.Context, source, target *sql.Tx) bool {
	a, err := splitAuthorityPairing(ctx, source, target, true)
	if err != nil || !splitSecretColumnsKnown(ctx, target) {
		return false
	}
	for _, id := range a.pairIDs() {
		if !a.samePair(ctx, source, target, id) {
			return false
		}
	}
	for _, ref := range splitAuthorityOtherRefs() {
		query, known := splitSecretReference(ref.table, ref.column)
		if !known || !inactiveCheck(ctx, target, `SELECT NOT EXISTS(`+query+`)`) {
			return false
		}
	}
	return inactiveCheck(ctx, target, `SELECT NOT EXISTS(`+splitLinuxSecretRefs+`)`)
}

func (r splitSAMLRow) args() []any {
	return []any{SignInProtocolSAML, r.version, r.tenant, r.local, r.updated, r.minutes, r.roles, r.label, r.entity, r.cert}
}

// Compare all 21 columns. Neither decoded role equivalence nor SQLite's
// affinity conversions are sufficient for a preservation check.
func (r splitSAMLRow) matches(ctx context.Context, tx *sql.Tx) bool {
	return inactiveCheck(ctx, tx, `SELECT (SELECT count(*) FROM main.sign_in_settings)=1 AND EXISTS(
		SELECT 1 FROM main.sign_in_settings WHERE typeof(id)='integer' AND id=1 AND typeof(active)='integer' AND active=1
		AND typeof(protocol)='text' AND protocol COLLATE BINARY=? AND typeof(version)='integer' AND version=?
		AND typeof(tenant_id)='text' AND tenant_id COLLATE BINARY=? AND typeof(local_sign_in)='text' AND local_sign_in COLLATE BINARY=?
		AND typeof(updated_ms)='integer' AND updated_ms=? AND typeof(session_minutes)='integer' AND session_minutes=?
		AND typeof(role_sources)='text' AND role_sources COLLATE BINARY=? AND typeof(login_label)='text' AND login_label COLLATE BINARY=?
		AND typeof(saml_entity_id)='text' AND saml_entity_id COLLATE BINARY=?
		AND typeof(saml_signing_certificate)='text' AND saml_signing_certificate COLLATE BINARY=?
		AND client_id COLLATE BINARY='' AND secret_id COLLATE BINARY='' AND certificate_pem COLLATE BINARY=''
		AND pending_secret_id COLLATE BINARY='' AND pending_certificate_pem COLLATE BINARY=''
		AND tested_secret_id COLLATE BINARY='' AND tested_redirect_uri COLLATE BINARY='' AND tested_subject COLLATE BINARY=''
		AND tested_ms IS NULL)`, r.args()...)
}
