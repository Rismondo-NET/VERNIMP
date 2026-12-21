package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

// Inert, randomly generated blobs of the current envelope shape. No keys,
// usable cryptographic records, or certificates are needed for store tests.
func splitAuthorityPairDBs(t *testing.T, console bool) (*DB, *DB) {
	t.Helper()
	source, target := open(t), open(t)
	setup := splitAuthorityCA + splitAuthorityOther
	if console {
		setup += splitAuthorityConsole + `UPDATE console_certificate SET hosts='[ "fixture.invalid" ]',cert_pem='console',fingerprint='second';`
	}
	migrationFixtures(t, source, setup+`UPDATE secrets SET wrapped_dek=randomblob(60),ciphertext=randomblob(73)
		WHERE purpose IN ('internal-ca-key','console-key');
		INSERT INTO secrets VALUES('sec_dddddddddddddddddddddddd','kek-check','kek-check',1,randomblob(60),randomblob(45),7);`)
	migrationFixtures(t, target, `INSERT INTO instance VALUES(1,'fixture',5);
		UPDATE database_role SET role='platform',preparing=1;
		INSERT INTO secrets VALUES('sec_eeeeeeeeeeeeeeeeeeeeeeee','kek-check','kek-check',2,zeroblob(60),zeroblob(45),8);`)
	return source, target
}

func checkAuthorityCounts(t *testing.T, q Querier, ca, console int) {
	t.Helper()
	var exact bool
	err := q.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM main.internal_ca)=?
		AND (SELECT count(*) FROM main.console_certificate)=? AND (SELECT count(*) FROM main.secrets)=?
		AND EXISTS(SELECT 1 FROM main.secrets WHERE id='sec_eeeeeeeeeeeeeeeeeeeeeeee' AND object_id='kek-check'
			AND purpose='kek-check' AND key_version=2 AND wrapped_dek=zeroblob(60) AND ciphertext=zeroblob(45) AND created_ms=8)`,
		ca, console, 1+ca+console).Scan(&exact)
	if err != nil || !exact {
		t.Fatal("unexpected staging counts or changed destination probe")
	}
}

func stageAuthorityFixture(t *testing.T, src *sql.Tx, target *DB) {
	t.Helper()
	platformOK(t, target.Tx(t.Context(), func(tx *sql.Tx) error {
		return StageSplitAuthority(t.Context(), src, tx)
	}))
}

func TestStageSplitAuthority(t *testing.T) {
	for _, tc := range []struct {
		name    string
		console int
	}{{"ca-only", 0}, {"both", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			source, target := splitAuthorityPairDBs(t, tc.console == 1)
			src := splitAuthorityReader(t, source)
			stageAuthorityFixture(t, src, target)
			to := splitAuthorityReader(t, target)
			checkAuthorityCounts(t, to, 1, tc.console)
			var exact bool
			err := to.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.internal_ca c JOIN main.secrets s ON s.id=c.key_secret_id
				WHERE c.id=1 AND c.cert_pem='fixture' AND c.fingerprint='fixture' AND c.not_before_ms=1 AND c.not_after_ms=10
				AND c.created_ms=2 AND s.id='sec_aaaaaaaaaaaaaaaaaaaaaaaa' AND s.created_ms=1 AND s.key_version=1)
				AND (SELECT count(*) FROM main.console_certificate c JOIN main.secrets s ON s.id=c.key_secret_id
				WHERE c.id=1 AND c.hosts='[ "fixture.invalid" ]' AND c.cert_pem='console' AND c.serial='01' AND c.fingerprint='second'
				AND c.not_before_ms=2 AND c.not_after_ms=9 AND c.issued_ms=3 AND s.id='sec_bbbbbbbbbbbbbbbbbbbbbbbb'
				AND s.created_ms=3 AND s.key_version=2)=?`, tc.console).Scan(&exact)
			if err != nil || !exact {
				t.Fatal("changed stored authority fields")
			}
			platformOK(t, CheckStagedSplitAuthority(ctx, src, to))
			if err := target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitAuthority(ctx, src, tx) }); err != ErrConflict {
				t.Fatal("accepted repeated staging")
			}
			platformOK(t, CheckStagedSplitAuthority(ctx, src, splitAuthorityReader(t, target)))
			var n int
			if source.SQL().QueryRowContext(ctx, `SELECT count(*) FROM secrets`).Scan(&n) != nil || n != 3+tc.console {
				t.Fatal("source inventory changed")
			}
		})
	}
}

func TestStageSplitAuthorityRefusals(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"wrong-source", `UPDATE database_role SET role='platform',preparing=1`, ""},
		{"no-ca", `DELETE FROM internal_ca`, ""},
		{"shared", `UPDATE platform_updates SET token_id=(SELECT key_secret_id FROM internal_ca)`, ""},
		{"wrong-purpose", `UPDATE secrets SET purpose='other' WHERE purpose='console-key'`, ""},
		{"empty-wrap", `UPDATE secrets SET wrapped_dek=zeroblob(0) WHERE purpose='internal-ca-key'`, ""},
		{"short", `UPDATE secrets SET ciphertext=zeroblob(28) WHERE purpose='console-key'`, ""},
		{"text-payload", `UPDATE secrets SET ciphertext=hex(randomblob(40)) WHERE purpose='console-key'`, ""},
		{"bad-time", `UPDATE secrets SET created_ms=1.1 WHERE purpose='console-key'`, ""},
		{"empty-cert", `UPDATE internal_ca SET cert_pem=''`, ""},
		{"invalid-hosts", `UPDATE console_certificate SET hosts='{'`, ""},
		{"invalid-range", `UPDATE console_certificate SET not_after_ms=not_before_ms`, ""},
		{"wrong-installation", "", `UPDATE instance SET instance_id='elsewhere'`},
		{"active", "", `UPDATE database_role SET preparing=0`},
		{"combined", "", `UPDATE database_role SET role='combined',preparing=0`},
		{"no-instance", "", `DELETE FROM instance`},
		{"no-probe", "", `DELETE FROM secrets`},
		{"probe-object", "", `UPDATE secrets SET object_id='other'`},
		{"probe-purpose", "", `UPDATE secrets SET purpose='other'`},
		{"probe-version", "", `UPDATE secrets SET key_version=0`},
		{"probe-blob", "", `UPDATE secrets SET ciphertext=zeroblob(0)`},
		{"probe-id", "", `UPDATE secrets SET id='wrong'`},
		{"probe-reused", "", `UPDATE secrets SET id='sec_dddddddddddddddddddddddd'`},
		{"probe-collision", "", `UPDATE secrets SET id='sec_bbbbbbbbbbbbbbbbbbbbbbbb'`},
		{"duplicate-probe", "", `INSERT INTO secrets VALUES('sec_ffffffffffffffffffffffff','kek-check','kek-check',2,zeroblob(60),zeroblob(45),9)`},
		{"other-secret", "", splitAuthorityOther},
		{"occupied-ca", "", `INSERT INTO internal_ca VALUES(1,'old','old','old',1,2,1)`},
		{"occupied-console", "", `INSERT INTO console_certificate VALUES(1,'[]','old','old','old','old',1,2,1)`},
		{"shared-target", "", `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,credential_id,created_ms,expires_ms)
			VALUES('flow',hex(randomblob(32)),hex(randomblob(32)),'sign_in',1,'pending','sec_aaaaaaaaaaaaaaaaaaaaaaaa',1,3)`},
		{"shared-probe", "", `UPDATE platform_updates SET token_id=(SELECT id FROM secrets)`},
		{"schema", "", `ALTER TABLE secrets ADD COLUMN other TEXT`},
		{"trigger", "", `CREATE TRIGGER unexpected AFTER INSERT ON internal_ca BEGIN SELECT 1; END`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			source, target := splitAuthorityPairDBs(t, true)
			if tc.from != "" {
				migrationFixtures(t, source, tc.from)
			}
			if tc.to != "" {
				migrationFixtures(t, target, tc.to)
			}
			src := splitAuthorityReader(t, source)
			err := target.Tx(ctx, func(tx *sql.Tx) error { return StageSplitAuthority(ctx, src, tx) })
			if err != ErrConflict {
				t.Fatal("expected sanitized refusal")
			}
			if tc.to == "" {
				checkAuthorityCounts(t, target.SQL(), 0, 0)
			}
		})
	}
}

func TestStageSplitAuthorityMain(t *testing.T) {
	ctx := t.Context()
	source, target := splitAuthorityPairDBs(t, true)
	src := splitAuthorityReader(t, source)
	platformOK(t, target.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `CREATE TEMP TABLE secrets(shadow); CREATE TEMP TABLE internal_ca(shadow);
			CREATE TEMP TABLE console_certificate(shadow); CREATE TEMP TABLE database_role(shadow)`)
		platformOK(t, err)
		if err := StageSplitAuthority(ctx, src, tx); err != nil {
			return err
		}
		checkAuthorityCounts(t, tx, 1, 1)
		return nil
	}))
	platformOK(t, CheckStagedSplitAuthority(ctx, src, splitAuthorityReader(t, target)))
}

func TestStageSplitAuthorityRollback(t *testing.T) {
	ctx := t.Context()
	source, target := splitAuthorityPairDBs(t, true)
	src := splitAuthorityReader(t, source)
	abort := errors.New("caller stopped preparation")
	err := target.Tx(ctx, func(tx *sql.Tx) error {
		platformOK(t, StageSplitAuthority(ctx, src, tx))
		checkAuthorityCounts(t, tx, 1, 1)
		return abort
	})
	if err != abort {
		t.Fatal("caller could not abort after successful staging")
	}
	checkAuthorityCounts(t, target.SQL(), 0, 0)
	// Inject an insert failure on the second envelope after the first pair.
	migrationFixtures(t, target, `CREATE UNIQUE INDEX synthetic_failure ON secrets(key_version)`)
	err = target.Tx(ctx, func(tx *sql.Tx) error {
		err := StageSplitAuthority(ctx, src, tx)
		checkAuthorityCounts(t, tx, 1, 0)
		return err
	})
	if err != ErrConflict {
		t.Fatal("late write failure not sanitized")
	}
	checkAuthorityCounts(t, target.SQL(), 0, 0)
}

func TestCheckStagedSplitAuthorityRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, change string }{
		{"installation", `UPDATE instance SET instance_id='elsewhere'`},
		{"role", `UPDATE database_role SET preparing=0`},
		{"missing-probe", `DELETE FROM secrets WHERE purpose='kek-check'`},
		{"source-probe", `UPDATE secrets SET id='sec_dddddddddddddddddddddddd' WHERE purpose='kek-check'`},
		{"extra-secret", splitAuthorityOther},
		{"missing-ca", `DELETE FROM internal_ca`},
		{"missing-console-pair", `DELETE FROM console_certificate; DELETE FROM secrets WHERE purpose='console-key'`},
		{"shared", `UPDATE platform_updates SET token_id=(SELECT key_secret_id FROM console_certificate)`},
		{"changed-id", `UPDATE internal_ca SET key_secret_id='sec_ffffffffffffffffffffffff'; UPDATE secrets SET id='sec_ffffffffffffffffffffffff' WHERE purpose='internal-ca-key'`},
		{"ca-pem", `UPDATE internal_ca SET cert_pem='different'`},
		{"ca-fingerprint", `UPDATE internal_ca SET fingerprint='different'`},
		{"ca-before", `UPDATE internal_ca SET not_before_ms=2`},
		{"ca-after", `UPDATE internal_ca SET not_after_ms=11`},
		{"ca-created", `UPDATE internal_ca SET created_ms=3`},
		{"console-hosts", `UPDATE console_certificate SET hosts='["fixture.invalid"]'`},
		{"console-pem", `UPDATE console_certificate SET cert_pem='different'`},
		{"console-fingerprint", `UPDATE console_certificate SET fingerprint='different'`},
		{"console-serial", `UPDATE console_certificate SET serial='1'`},
		{"console-before", `UPDATE console_certificate SET not_before_ms=3`},
		{"console-after", `UPDATE console_certificate SET not_after_ms=10`},
		{"console-issued", `UPDATE console_certificate SET issued_ms=4`},
		{"wrong-reference", `UPDATE console_certificate SET key_secret_id=(SELECT key_secret_id FROM internal_ca)`},
		{"object", `UPDATE secrets SET object_id='other' WHERE purpose='console-key'`},
		{"purpose", `UPDATE secrets SET purpose='other' WHERE object_id='internal-ca'`},
		{"version", `UPDATE secrets SET key_version=3 WHERE purpose='internal-ca-key'`},
		{"created", `UPDATE secrets SET created_ms=4 WHERE purpose='console-key'`},
		{"wrap", `UPDATE secrets SET wrapped_dek=zeroblob(60) WHERE purpose='console-key'`},
		{"payload", `UPDATE secrets SET ciphertext=zeroblob(73) WHERE purpose='internal-ca-key'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, target := splitAuthorityPairDBs(t, true)
			src := splitAuthorityReader(t, source)
			stageAuthorityFixture(t, src, target)
			migrationFixtures(t, target, tc.change)
			if CheckStagedSplitAuthority(t.Context(), src, splitAuthorityReader(t, target)) != ErrConflict {
				t.Fatal("accepted changed projection or returned unsanitized error")
			}
		})
	}
}

func TestCheckStagedSplitAuthoritySnapshots(t *testing.T) {
	ctx := t.Context()
	source, target := splitAuthorityPairDBs(t, false)
	src := splitAuthorityReader(t, source)
	stageAuthorityFixture(t, src, target)
	to := splitAuthorityReader(t, target)
	platformOK(t, CheckStagedSplitAuthority(ctx, src, to))
	migrationFixtures(t, source, `UPDATE platform_updates SET token_id=(SELECT key_secret_id FROM internal_ca)`)
	migrationFixtures(t, target, splitAuthorityConsole+`UPDATE secrets SET wrapped_dek=randomblob(60),ciphertext=randomblob(73) WHERE purpose='console-key'`)
	if CheckStagedSplitAuthority(ctx, src, splitAuthorityReader(t, target)) != ErrConflict ||
		CheckStagedSplitAuthority(ctx, splitAuthorityReader(t, source), to) != ErrConflict {
		t.Fatal("accepted extra console pair or conflicting fresh source")
	}
	platformOK(t, CheckStagedSplitAuthority(ctx, src, to))
}

func TestStageSplitAuthorityTransactions(t *testing.T) {
	ctx := t.Context()
	source, target := splitAuthorityPairDBs(t, true)
	src := splitAuthorityReader(t, source)
	writable := inventoryTx(t, source.SQL())
	tx := inventoryTx(t, target.SQL())
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if StageSplitAuthority(ctx, nil, tx) != ErrConflict || StageSplitAuthority(ctx, src, nil) != ErrConflict ||
		StageSplitAuthority(ctx, src, src) != ErrConflict || StageSplitAuthority(ctx, writable, tx) != ErrConflict ||
		StageSplitAuthority(cancelled, src, tx) != ErrConflict || StageSplitAuthority(ctx, src, splitAuthorityReader(t, target)) != ErrConflict {
		t.Fatal("accepted invalid transaction or cancellation")
	}
	_, err := tx.ExecContext(ctx, `CREATE TEMP TRIGGER unexpected BEFORE INSERT ON main.secrets BEGIN SELECT 1; END`)
	platformOK(t, err)
	if StageSplitAuthority(ctx, src, tx) != ErrConflict {
		t.Fatal("accepted temporary trigger")
	}
	checkAuthorityCounts(t, tx, 0, 0)
	platformOK(t, tx.Rollback())
	if StageSplitAuthority(ctx, src, tx) != ErrConflict {
		t.Fatal("accepted ended target")
	}
	stageAuthorityFixture(t, src, target)
	to := splitAuthorityReader(t, target)
	if CheckStagedSplitAuthority(ctx, writable, to) != ErrConflict || CheckStagedSplitAuthority(ctx, src, inventoryTx(t, target.SQL())) != ErrConflict ||
		CheckStagedSplitAuthority(ctx, nil, to) != ErrConflict || CheckStagedSplitAuthority(ctx, src, nil) != ErrConflict ||
		CheckStagedSplitAuthority(ctx, src, src) != ErrConflict || CheckStagedSplitAuthority(cancelled, src, to) != ErrConflict {
		t.Fatal("accepted invalid readback snapshots")
	}
	platformOK(t, CheckStagedSplitAuthority(ctx, src, to))
	platformOK(t, to.Rollback())
	if CheckStagedSplitAuthority(ctx, src, to) != ErrConflict {
		t.Fatal("accepted ended readback transaction")
	}
}
