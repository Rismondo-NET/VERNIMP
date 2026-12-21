package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"strings"
)

// The vault binding of the OIDC client assertion key, exactly as
// authn.Federation seals it. The key moves to the platform unchanged, as a
// third installation credential beside the internal CA and console pairs.
const (
	splitDirectoryObject  = "sign-in"
	splitDirectoryPurpose = "sign_in_certificate"
)

// Only an active OIDC configuration with exactly one sealed key, no prepared
// key, no LDAP row and no other envelope claiming the binding moves its key.
// '@' is the alias of a sign_in_settings row. Compiled constants only. The
// subquery alias "s" must not be used as the outer alias.
const splitDirectoryMovedTemplate = `(typeof(@.id)='integer' AND @.id=1
	AND typeof(@.protocol)='text' AND @.protocol='oidc' AND typeof(@.active)='integer' AND @.active=1
	AND typeof(@.secret_id)='text' AND length(@.secret_id)=28 AND instr(@.secret_id,char(0))=0
	AND substr(@.secret_id,1,4)='sec_' AND substr(@.secret_id,5) NOT GLOB '*[^0-9a-f]*'
	AND typeof(@.pending_secret_id)='text' AND @.pending_secret_id=''
	AND typeof(@.pending_certificate_pem)='text' AND @.pending_certificate_pem=''
	AND typeof(@.tested_secret_id)='text' AND (@.tested_secret_id='' OR @.tested_secret_id=@.secret_id)
	AND (SELECT count(*) FROM main.sign_in_settings)=1 AND NOT EXISTS(SELECT 1 FROM main.ldap_sign_in)
	AND (SELECT count(*) FROM main.secrets s WHERE s.id=@.secret_id
		AND s.object_id='` + splitDirectoryObject + `' AND s.purpose='` + splitDirectoryPurpose + `')=1
	AND (SELECT count(*) FROM main.secrets s WHERE CAST(s.object_id AS TEXT)='` + splitDirectoryObject + `'
		OR CAST(s.purpose AS TEXT)='` + splitDirectoryPurpose + `')=1)`

// SAML has no vault key. Its test and flow markers are not secret IDs.
const splitDirectorySAMLTemplate = `(typeof(@.id)='integer' AND @.id=1
	AND typeof(@.protocol)='text' AND @.protocol='saml' AND typeof(@.active)='integer' AND @.active=1
	AND typeof(@.secret_id)='text' AND @.secret_id='' AND typeof(@.pending_secret_id)='text' AND @.pending_secret_id=''
	AND (SELECT count(*) FROM main.sign_in_settings)=1)`

func splitDirectoryMoved(alias string) string {
	return strings.ReplaceAll(splitDirectoryMovedTemplate, "@", alias)
}

func splitDirectorySAML(alias string) string {
	return strings.ReplaceAll(splitDirectorySAMLTemplate, "@", alias)
}

func splitSAMLMarker(expr string) string {
	return `(typeof(` + expr + `)='text' AND ` + expr + ` GLOB 'saml:*' AND length(` + expr + `)=69
		AND substr(` + expr + `,6) NOT GLOB '*[^0-9a-f]*')`
}

// splitDirectoryExempt names the occurrences that belong to the moved
// directory configuration, not to the tenant. It is applied as "IS NOT 1", so a
// NULL never exempts. The moved key itself is seeded as a platform credential;
// any other slot that names it still collides with that seed and refuses.
func splitDirectoryExempt(slot string) (string, bool) {
	switch slot {
	case "sign_in_settings.secret_id":
		return splitDirectoryMoved("r"), true
	case "sign_in_settings.tested_secret_id":
		return `((` + splitDirectoryMoved("r") + ` AND r.tested_secret_id=r.secret_id)
			OR (` + splitDirectorySAML("r") + ` AND ` + splitSAMLMarker("r.tested_secret_id") + `))`, true
	case "sign_in_flows.credential_id":
		// Discarded with the other transient rows; the state is not trusted here.
		return `(EXISTS(SELECT 1 FROM main.sign_in_settings g WHERE ` + splitDirectoryMoved("g") + `
			AND g.secret_id=r.credential_id)
			OR (` + splitSAMLMarker("r.credential_id") + ` AND EXISTS(SELECT 1 FROM main.sign_in_settings g
				WHERE ` + splitDirectorySAML("g") + `)))`, true
	}
	return "", false
}

// splitDirectoryCredentialInTx returns the moved OIDC key ID, or "" when no
// key moves. It neither validates the remaining settings nor opens the key.
func splitDirectoryCredentialInTx(ctx context.Context, tx *sql.Tx) (string, bool) {
	var id string
	err := tx.QueryRowContext(ctx, `SELECT r.secret_id FROM main.sign_in_settings r WHERE `+splitDirectoryMoved("r")).Scan(&id)
	if err == sql.ErrNoRows {
		return "", ctx.Err() == nil
	}
	return id, err == nil && id != "" && ctx.Err() == nil
}

// SplitDirectoryCredentialID returns the ID of the OIDC client key that the
// secret plan classifies as a moved platform credential, or "" if none. The
// query-only combined snapshot is the only valid source. This is metadata;
// it neither proves that the key opens nor validates the configuration.
func SplitDirectoryCredentialID(ctx context.Context, source *sql.Tx) (string, error) {
	if !splitSourceReady(ctx, source, "sign_in_settings", SplitMovePlatform) {
		return "", ErrConflict
	}
	id, ok := splitDirectoryCredentialInTx(ctx, source)
	if !ok {
		return "", ErrConflict
	}
	return id, nil
}

// All 21 stored columns, as stored. Never decode and re-encode role_sources.
type splitDirectoryRow struct {
	version, active, updated, minutes                      int64
	tested                                                 sql.NullInt64
	tenant, client, local, secret, cert, pending, pendCert string
	testedSecret, redirect, subject, roles, protocol       string
	label, entity, signing                                 string
}

type splitMigrationDirectory struct {
	present bool
	row     splitDirectoryRow
	key     splitTransferRow // OIDC only
}

func (d *splitMigrationDirectory) clear() { d.key.clear() }

func (d *splitMigrationDirectory) oidc() bool {
	return d.present && d.row.protocol == SignInProtocolOIDC
}

// Rows changed by staging or removing the configuration: settings plus key.
func (d *splitMigrationDirectory) changes() int64 {
	switch {
	case !d.present:
		return 0
	case d.oidc():
		return 2
	}
	return 1
}

const splitDirectoryColumns = `r.version,r.tenant_id,r.client_id,r.local_sign_in,r.active,r.secret_id,r.certificate_pem,
	r.pending_secret_id,r.pending_certificate_pem,r.tested_secret_id,r.tested_redirect_uri,r.tested_subject,r.tested_ms,
	r.updated_ms,r.session_minutes,r.role_sources,r.protocol,r.login_label,r.saml_entity_id,r.saml_signing_certificate`

// Active OIDC with its key or active SAML without one. Pending keys, inactive
// configurations, LDAP and leftover OIDC material under SAML all refuse.
func splitDirectoryRead() string {
	return `SELECT ` + splitDirectoryColumns + ` FROM main.sign_in_settings r
	WHERE typeof(r.id)='integer' AND r.id=1 AND (SELECT count(*) FROM main.sign_in_settings)=1
	AND (SELECT count(*) FROM main.pragma_table_xinfo('sign_in_settings','main'))=21
	AND NOT EXISTS(SELECT 1 FROM main.ldap_sign_in)
	AND typeof(r.version)='integer' AND r.version>0 AND typeof(r.active)='integer' AND r.active=1
	AND typeof(r.updated_ms)='integer' AND typeof(r.session_minutes)='integer' AND r.session_minutes BETWEEN 5 AND 720
	AND (r.tested_ms IS NULL OR typeof(r.tested_ms)='integer')
	AND typeof(r.tenant_id)='text' AND r.tenant_id<>'' AND typeof(r.client_id)='text'
	AND typeof(r.local_sign_in)='text' AND r.local_sign_in IN ('` + LocalSignInAll + `','` + LocalSignInBreakGlass + `')
	AND typeof(r.secret_id)='text' AND typeof(r.certificate_pem)='text'
	AND typeof(r.pending_secret_id)='text' AND r.pending_secret_id=''
	AND typeof(r.pending_certificate_pem)='text' AND r.pending_certificate_pem=''
	AND typeof(r.tested_secret_id)='text' AND typeof(r.tested_redirect_uri)='text' AND typeof(r.tested_subject)='text'
	AND typeof(r.role_sources)='text' AND typeof(r.protocol)='text' AND typeof(r.login_label)='text'
	AND typeof(r.saml_entity_id)='text' AND typeof(r.saml_signing_certificate)='text'
	AND CASE r.protocol
		WHEN 'oidc' THEN ` + splitDirectoryMoved("r") + ` AND r.client_id<>'' AND r.certificate_pem<>''
		WHEN 'saml' THEN ` + splitDirectorySAML("r") + ` AND r.certificate_pem=''
			AND (r.tested_secret_id='' OR ` + splitSAMLMarker("r.tested_secret_id") + `)
		ELSE 0 END`
}

func (d *splitMigrationDirectory) read(ctx context.Context, tx *sql.Tx) bool {
	var settings, ldap int64
	if tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM main.sign_in_settings),(SELECT count(*) FROM main.ldap_sign_in)`).
		Scan(&settings, &ldap) != nil || ldap != 0 {
		return false
	}
	if settings == 0 {
		return ctx.Err() == nil
	}
	r := &d.row
	if tx.QueryRowContext(ctx, splitDirectoryRead()).Scan(&r.version, &r.tenant, &r.client, &r.local, &r.active, &r.secret, &r.cert,
		&r.pending, &r.pendCert, &r.testedSecret, &r.redirect, &r.subject, &r.tested, &r.updated, &r.minutes, &r.roles,
		&r.protocol, &r.label, &r.entity, &r.signing) != nil {
		return false
	}
	d.present = true
	if d.oidc() {
		return d.key.read(ctx, tx, r.secret) && d.key.ObjectID == splitDirectoryObject &&
			d.key.Purpose == splitDirectoryPurpose && ctx.Err() == nil
	}
	return r.protocol == SignInProtocolSAML && r.secret == "" && ctx.Err() == nil
}

// The full ownership graph of this snapshot must classify exactly this key
// as the moved credential, and nothing as one under SAML or without settings.
func (d *splitMigrationDirectory) owned(ctx context.Context, tx *sql.Tx, plan SplitSecretPlan) bool {
	id, ok := splitDirectoryCredentialInTx(ctx, tx)
	if !ok || plan == nil {
		return false
	}
	if !d.oidc() {
		return id == ""
	}
	return id == d.key.ID && plan[id] == SplitSecretPlatformPair
}

func (d *splitMigrationDirectory) same(o *splitMigrationDirectory) bool {
	if d.present != o.present || d.row != o.row {
		return false
	}
	if !d.oidc() {
		return true
	}
	a, b := &d.key, &o.key
	return a.ID == b.ID && a.ObjectID == b.ObjectID && a.Purpose == b.Purpose && a.created == b.created &&
		a.Sealed.KeyVersion == b.Sealed.KeyVersion &&
		subtle.ConstantTimeCompare(a.Sealed.WrappedDEK, b.Sealed.WrappedDEK) == 1 &&
		subtle.ConstantTimeCompare(a.Sealed.Ciphertext, b.Sealed.Ciphertext) == 1
}

func sameMigrationDirectory(ctx context.Context, want *splitMigrationDirectory, tx *sql.Tx) bool {
	var got splitMigrationDirectory
	defer got.clear()
	return got.read(ctx, tx) && got.same(want) && ctx.Err() == nil
}

// No consumer other than the settings row and discarded flows may name the
// key, and nothing else may claim its vault binding. Identifiers are compiled.
func splitDirectoryExclusive(ctx context.Context, tx *sql.Tx, d *splitMigrationDirectory) bool {
	want := 0
	if d.oidc() {
		want = 1
	}
	if !inactiveCheck(ctx, tx, `SELECT (SELECT count(*) FROM main.secrets WHERE CAST(object_id AS TEXT)=?
		OR CAST(purpose AS TEXT)=?)=?`, splitDirectoryObject, splitDirectoryPurpose, want) {
		return false
	}
	if !d.oidc() {
		return ctx.Err() == nil
	}
	for _, ref := range splitAuthorityOtherRefs() {
		if _, exempt := splitDirectoryExempt(ref.table + "." + ref.column); exempt {
			continue
		}
		if !inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.`+ref.table+` WHERE CAST(`+ref.column+` AS TEXT)=?)`, d.key.ID) {
			return false
		}
	}
	// Linux binding metadata: NULL in the other two slots never matches.
	var shared bool
	return inactiveCheck(ctx, tx, `SELECT NOT EXISTS(SELECT 1 FROM main.internal_ca WHERE CAST(key_secret_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.console_certificate WHERE CAST(key_secret_id AS TEXT)=?1)`, d.key.ID) &&
		tx.QueryRowContext(ctx, splitAuthorityBindingRefs, d.key.ID, nil, nil).Scan(&shared) == nil && !shared &&
		ctx.Err() == nil
}

// The preparing platform after StageSplitAuthority, StageSplitUpdates,
// StageSplitAccessPolicy and stageConsoleAddresses, before registry or audit.
func splitMigrationTargetReady(ctx context.Context, source, target *sql.Tx) bool {
	a, err := splitAuthorityPairing(ctx, source, target, true)
	if err != nil || !splitBeforeRegistryReady(ctx, source, target) {
		return false
	}
	for _, id := range a.pairIDs() {
		if !a.samePair(ctx, source, target, id) {
			return false
		}
	}
	var installation string
	if source.QueryRowContext(ctx, `SELECT instance_id FROM main.instance WHERE id=1`).Scan(&installation) != nil {
		return false
	}
	from, err := ReadSplitAccessPolicy(ctx, source, installation)
	to, targetErr := splitPolicySnapshot(ctx, target, installation, "platform", 1)
	if err != nil || targetErr != nil || from != to {
		return false
	}
	addresses, ok := readClearAddress(ctx, source)
	if staged, valid := readClearAddress(ctx, target); !ok || !valid || staged != addresses {
		return false
	}
	return inactiveCheck(ctx, target, `SELECT NOT EXISTS(SELECT 1 FROM main.sign_in_settings)
		AND NOT EXISTS(SELECT 1 FROM main.ldap_sign_in) AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows)
		AND NOT EXISTS(SELECT 1 FROM main.secrets WHERE CAST(object_id AS TEXT)=? OR CAST(purpose AS TEXT)=?)
		AND (SELECT count(*) FROM main.pragma_table_xinfo('sign_in_settings','main'))=21
		AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')
		AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger'
			AND lower(tbl_name) IN ('sign_in_settings','secrets','ldap_sign_in','sign_in_flows'))`,
		splitDirectoryObject, splitDirectoryPurpose) && ctx.Err() == nil
}

// StageMigrationDirectory copies the active directory configuration into the
// caller's fresh, unpublished platform writer after StageSplitAccessPolicy and
// stageConsoleAddresses, before registry or audit: OIDC with its sealed client
// key unchanged (still under the installation KEK), or SAML, which has no key.
// Without a configuration it writes nothing. LDAP, prepared keys, inactive or
// partial configurations refuse. The caller locks and verifies both files,
// schemas and keys, opens the key with the installation ring, binds users and
// audit, and rolls back the whole writer on any error. Use it instead of, never
// together with, StageSplitSAMLSettings. This neither commits nor enables sign-in.
func StageMigrationDirectory(ctx context.Context, source, target *sql.Tx) error {
	if ctx == nil || ctx.Err() != nil || source == nil || target == nil || source == target ||
		!splitSourceReady(ctx, source, "sign_in_settings", SplitMovePlatform) {
		return ErrConflict
	}
	var readOnly, foreignKeys int
	if target.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 ||
		target.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&foreignKeys) != nil || foreignKeys != 1 {
		return ErrConflict
	}
	var want splitMigrationDirectory
	defer want.clear()
	plan, err := ReadSplitSecretPlan(ctx, source)
	if err != nil || !want.read(ctx, source) || !want.owned(ctx, source, plan) ||
		!splitDirectoryExclusive(ctx, source, &want) || !splitMigrationTargetReady(ctx, source, target) {
		return ErrConflict
	}
	if !want.present {
		return nil
	}
	var before int64
	if target.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil {
		return ErrConflict
	}
	if want.oidc() {
		k := &want.key
		if platformChange(target.ExecContext(ctx, `INSERT INTO main.secrets
			(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES(?,?,?,?,?,?,?)`,
			k.ID, k.ObjectID, k.Purpose, k.Sealed.KeyVersion, k.Sealed.WrappedDEK, k.Sealed.Ciphertext, k.created)) != nil {
			return ErrConflict
		}
	}
	// Not PutSignInSettings: never upsert, normalize or rely on a default.
	r := want.row
	if platformChange(target.ExecContext(ctx, `INSERT INTO main.sign_in_settings(id,version,tenant_id,client_id,local_sign_in,
		active,secret_id,certificate_pem,pending_secret_id,pending_certificate_pem,tested_secret_id,tested_redirect_uri,
		tested_subject,tested_ms,updated_ms,session_minutes,role_sources,protocol,login_label,saml_entity_id,saml_signing_certificate)
		VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.version, r.tenant, r.client, r.local, r.active, r.secret, r.cert, r.pending, r.pendCert, r.testedSecret, r.redirect,
		r.subject, r.tested, r.updated, r.minutes, r.roles, r.protocol, r.label, r.entity, r.signing)) != nil {
		return ErrConflict
	}
	var after int64
	if target.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&after) != nil || after-before != want.changes() ||
		!sameMigrationDirectory(ctx, &want, target) || !splitDirectoryExclusive(ctx, target, &want) {
		return ErrConflict
	}
	if _, err := splitAuthorityPairing(ctx, source, target, true); err != nil || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// CheckMigrationDirectory compares the configuration and key of two
// query-only snapshots: the combined source and the platform it was staged
// into. Neither equality nor shape proves that the key opens or signs in.
func CheckMigrationDirectory(ctx context.Context, source, target *sql.Tx) error {
	if ctx == nil || ctx.Err() != nil || source == nil || target == nil || source == target ||
		!splitSourceReady(ctx, source, "sign_in_settings", SplitMovePlatform) ||
		!splitSourceReady(ctx, target, "sign_in_settings", SplitMovePlatform) {
		return ErrConflict
	}
	var want splitMigrationDirectory
	defer want.clear()
	plan, err := ReadSplitSecretPlan(ctx, source)
	if err != nil || !want.read(ctx, source) || !want.owned(ctx, source, plan) ||
		!splitDirectoryExclusive(ctx, source, &want) {
		return ErrConflict
	}
	var same bool
	if target.QueryRowContext(ctx, `SELECT t.instance_id=? FROM main.instance t,main.database_role r
		WHERE t.id=1 AND (SELECT count(*) FROM main.instance)=1 AND (SELECT count(*) FROM main.database_role)=1
		AND r.singleton=1 AND r.role='platform' AND r.tenant_id IS NULL AND r.platform_instance_id IS NULL`,
		sourceInstance(ctx, source)).Scan(&same) != nil || !same {
		return ErrConflict
	}
	if !sameMigrationDirectory(ctx, &want, target) || !splitDirectoryExclusive(ctx, target, &want) ||
		!inactiveCheck(ctx, target, `SELECT NOT EXISTS(SELECT 1 FROM main.ldap_sign_in)`) || ctx.Err() != nil {
		return ErrConflict
	}
	return nil
}

// An unreadable instance binds NULL, which matches nothing.
func sourceInstance(ctx context.Context, tx *sql.Tx) sql.NullString {
	var id sql.NullString
	if tx.QueryRowContext(ctx, `SELECT instance_id FROM main.instance WHERE id=1 AND typeof(instance_id)='text'
		AND instance_id<>'' AND (SELECT count(*) FROM main.instance)=1`).Scan(&id) != nil {
		return sql.NullString{}
	}
	return id
}

// The exact predecessor of the move. One hit for the settings row, then one
// for the key envelope, both after the references to the platform pairs.
func (d *splitMigrationDirectory) delete(ctx context.Context, tx *sql.Tx) bool {
	if !d.present {
		return true
	}
	r := d.row
	if platformChange(tx.ExecContext(ctx, `DELETE FROM main.sign_in_settings WHERE id=1 AND version=? AND tenant_id=?
		AND client_id=? AND local_sign_in=? AND active=? AND secret_id=? AND certificate_pem=? AND pending_secret_id=?
		AND pending_certificate_pem=? AND tested_secret_id=? AND tested_redirect_uri=? AND tested_subject=? AND tested_ms IS ?
		AND updated_ms=? AND session_minutes=? AND role_sources=? AND protocol=? AND login_label=? AND saml_entity_id=?
		AND saml_signing_certificate=?`,
		r.version, r.tenant, r.client, r.local, r.active, r.secret, r.cert, r.pending, r.pendCert, r.testedSecret, r.redirect,
		r.subject, r.tested, r.updated, r.minutes, r.roles, r.protocol, r.label, r.entity, r.signing)) != nil {
		return false
	}
	if !d.oidc() {
		return true
	}
	k := &d.key
	return platformChange(tx.ExecContext(ctx, `DELETE FROM main.secrets WHERE id=? AND object_id=? AND purpose=?
		AND key_version=? AND wrapped_dek=? AND ciphertext=? AND created_ms=?`,
		k.ID, k.ObjectID, k.Purpose, k.Sealed.KeyVersion, k.Sealed.WrappedDEK, k.Sealed.Ciphertext, k.created)) == nil
}
