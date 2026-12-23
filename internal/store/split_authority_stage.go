package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
)

// StageSplitAuthority inserts only the inventoried installation pairs. The
// caller must own a fresh, locked, unpublished target, verify both schemas and
// the installation KEK, and roll back the entire target transaction on error.
func StageSplitAuthority(ctx context.Context, source, target *sql.Tx) error {
	var readOnly int
	if target == nil || target.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly != 0 {
		return ErrConflict
	}
	inventory, err := splitAuthorityPairing(ctx, source, target, false)
	if err != nil {
		return ErrConflict
	}
	for _, id := range inventory.pairIDs() {
		if !inventory.insertPair(ctx, source, target, id) {
			return ErrConflict
		}
	}
	return nil
}

// CheckStagedSplitAuthority compares the exact stored projection in two
// query-only snapshots. Neither equality nor envelope shape proves usability.
func CheckStagedSplitAuthority(ctx context.Context, source, target *sql.Tx) error {
	if !splitSourceReady(ctx, target, "internal_ca", SplitMovePlatform) {
		return ErrConflict
	}
	inventory, err := splitAuthorityPairing(ctx, source, target, true)
	if err != nil {
		return ErrConflict
	}
	for _, id := range inventory.pairIDs() {
		if !inventory.samePair(ctx, source, target, id) {
			return ErrConflict
		}
	}
	return nil
}

func (a SplitAuthority) pairIDs() []string {
	if a.ConsoleSecretID == "" {
		return []string{a.InternalCASecretID}
	}
	return []string{a.InternalCASecretID, a.ConsoleSecretID}
}

// The target starts with its own KEK check. After staging the two exact
// singleton counts and the keyed reads below account for every additional
// secret, except the staged sign-in key and release token. Those are bound by
// their settings rows, and StageMigrationDirectory and StageSplitUpdates verify
// them exactly. Before staging neither may exist. Tenant wrapping envelopes live in
// tenant_keys, not secrets.
func splitAuthorityPairing(ctx context.Context, source, target *sql.Tx, staged bool) (SplitAuthority, error) {
	if target == nil || source == target {
		return SplitAuthority{}, ErrConflict
	}
	a, err := ReadSplitAuthority(ctx, source)
	if err != nil {
		return SplitAuthority{}, ErrConflict
	}
	ca, console := 0, 0
	if staged {
		ca = 1
		if a.ConsoleSecretID != "" {
			console = 1
		}
	}
	var installation string
	var probe sql.NullString
	if err := target.QueryRowContext(ctx, splitAuthorityTarget, ca, console, 1+ca+console, staged).Scan(&installation, &probe); err != nil || !probe.Valid {
		return SplitAuthority{}, ErrConflict
	}
	var matches bool
	err = source.QueryRowContext(ctx, `SELECT instance_id=? AND NOT EXISTS(
		SELECT 1 FROM main.secrets WHERE CAST(id AS TEXT)=?) FROM main.instance WHERE id=1`, installation, probe).Scan(&matches)
	if err != nil || !matches || !a.exclusive(ctx, target, probe) {
		return SplitAuthority{}, ErrConflict
	}
	return a, nil
}

// The current vault seals a 32-byte DEK with a 12-byte nonce and 16-byte
// tag; a non-empty payload must exceed the same framing overhead. Fail closed
// on other formats. Never return the probe's payload to the caller.
const splitEnvelopeShape = `typeof(s.key_version)='integer' AND s.key_version BETWEEN 1 AND 4294967295
	AND typeof(s.created_ms)='integer'
	AND typeof(s.wrapped_dek)='blob' AND length(s.wrapped_dek)=60
	AND typeof(s.ciphertext)='blob' AND length(s.ciphertext)>28`

const splitAuthorityTarget = `SELECT i.instance_id,s.id FROM main.instance i,main.database_role r,main.secrets s
WHERE (SELECT count(*) FROM main.instance)=1 AND i.id=1 AND typeof(i.instance_id)='text'
	AND (SELECT count(*) FROM main.database_role)=1 AND r.singleton=1 AND r.role='platform'
	AND r.preparing=1 AND r.tenant_id IS NULL AND r.platform_instance_id IS NULL
	AND (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name IN ('internal_ca','console_certificate','secrets'))=3
	AND (SELECT count(*) FROM pragma_table_xinfo('internal_ca','main'))=7
	AND (SELECT count(*) FROM pragma_table_xinfo('console_certificate','main'))=9
	AND (SELECT count(*) FROM pragma_table_xinfo('secrets','main'))=7
	AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger')
	AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name IN ('internal_ca','console_certificate','secrets'))
	AND (SELECT count(*) FROM main.internal_ca)=?1
	AND (SELECT count(*) FROM main.console_certificate)=?2
	AND (SELECT count(*) FROM main.secrets)=?3+CASE WHEN ?4 THEN (SELECT count(*) FROM main.sign_in_settings g
		JOIN main.secrets d ON d.id=g.secret_id WHERE g.id=1
		AND d.object_id='` + splitDirectoryObject + `' AND d.purpose='` + splitDirectoryPurpose + `')
		+(SELECT count(*) FROM main.platform_updates u JOIN main.secrets d ON d.id=u.token_id
		WHERE u.one=1 AND d.purpose='` + splitUpdatePurpose + `') ELSE 0 END
	AND (?4 OR (NOT EXISTS(SELECT 1 FROM main.sign_in_settings)
		AND NOT EXISTS(SELECT 1 FROM main.platform_updates WHERE token_id IS NOT NULL)))
	AND s.object_id='kek-check' AND s.purpose='kek-check'
	AND typeof(s.id)='text' AND length(s.id)=28 AND instr(s.id,char(0))=0
	AND substr(s.id,1,4)='sec_' AND substr(s.id,5) NOT GLOB '*[^0-9a-f]*'
	AND ` + splitEnvelopeShape

type splitAuthorityRecord struct {
	cert, fingerprint, hosts, serial string
	before, after, issued            int64
	object, purpose                  string
	version, created                 int64
}

type splitAuthorityPair struct {
	splitAuthorityRecord
	wrapped, ciphertext []byte
}

func (p *splitAuthorityPair) clear() {
	clear(p.wrapped)
	clear(p.ciphertext)
}

// Read the exact stored text (including hosts JSON), never a decoded and
// reserialized certificate model. Bind both the mapping and the envelope to
// the expected ID and purpose before selecting either sealed field.
func (a SplitAuthority) readPair(ctx context.Context, tx *sql.Tx, id string, p *splitAuthorityPair) bool {
	const common = ` AND typeof(c.cert_pem)='text' AND c.cert_pem<>''
		AND typeof(c.fingerprint)='text' AND c.fingerprint<>''
		AND typeof(c.not_before_ms)='integer' AND typeof(c.not_after_ms)='integer'
		AND c.not_before_ms<c.not_after_ms AND c.id=1 AND c.key_secret_id=? AND s.id=? AND ` + splitEnvelopeShape
	const fields = `SELECT c.cert_pem,c.fingerprint,c.not_before_ms,c.not_after_ms,
		s.object_id,s.purpose,s.key_version,s.created_ms,s.wrapped_dek,s.ciphertext,`
	const ca = fields + `c.created_ms,'','' FROM main.internal_ca c,main.secrets s
		WHERE s.object_id='internal-ca' AND s.purpose='internal-ca-key' AND typeof(c.created_ms)='integer'` + common
	const console = fields + `c.issued_ms,c.hosts,c.serial FROM main.console_certificate c,main.secrets s
		WHERE s.object_id='console-certificate' AND s.purpose='console-key' AND typeof(c.issued_ms)='integer'
		AND typeof(c.hosts)='text' AND json_type(c.hosts)='array' AND typeof(c.serial)='text' AND c.serial<>''` + common
	query := ca
	if id == a.ConsoleSecretID {
		query = console
	}
	err := tx.QueryRowContext(ctx, query, id, id).Scan(&p.cert, &p.fingerprint, &p.before, &p.after,
		&p.object, &p.purpose, &p.version, &p.created, &p.wrapped, &p.ciphertext, &p.issued, &p.hosts, &p.serial)
	return err == nil && ctx.Err() == nil
}

func (a SplitAuthority) insertPair(ctx context.Context, source, target *sql.Tx, id string) bool {
	var p splitAuthorityPair
	defer p.clear()
	if !a.readPair(ctx, source, id, &p) {
		return false
	}
	if platformChange(target.ExecContext(ctx, `INSERT INTO main.secrets
		(id,object_id,purpose,key_version,wrapped_dek,ciphertext,created_ms) VALUES(?,?,?,?,?,?,?)`,
		id, p.object, p.purpose, p.version, p.wrapped, p.ciphertext, p.created)) != nil {
		return false
	}
	var err error
	if id == a.InternalCASecretID {
		err = platformChange(target.ExecContext(ctx, `INSERT INTO main.internal_ca
			(id,cert_pem,fingerprint,key_secret_id,not_before_ms,not_after_ms,created_ms) VALUES(1,?,?,?,?,?,?)`,
			p.cert, p.fingerprint, id, p.before, p.after, p.issued))
	} else {
		err = platformChange(target.ExecContext(ctx, `INSERT INTO main.console_certificate
			(id,hosts,cert_pem,key_secret_id,serial,fingerprint,not_before_ms,not_after_ms,issued_ms) VALUES(1,?,?,?,?,?,?,?,?)`,
			p.hosts, p.cert, id, p.serial, p.fingerprint, p.before, p.after, p.issued))
	}
	return err == nil && ctx.Err() == nil
}

func (a SplitAuthority) samePair(ctx context.Context, source, target *sql.Tx, id string) bool {
	var from, to splitAuthorityPair
	defer from.clear()
	defer to.clear()
	return a.readPair(ctx, source, id, &from) && a.readPair(ctx, target, id, &to) &&
		from.splitAuthorityRecord == to.splitAuthorityRecord &&
		subtle.ConstantTimeCompare(from.wrapped, to.wrapped) == 1 &&
		subtle.ConstantTimeCompare(from.ciphertext, to.ciphertext) == 1 && ctx.Err() == nil
}
