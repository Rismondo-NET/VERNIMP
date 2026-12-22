package store

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestRewrapSplitSecretsTransactions(t *testing.T) {
	ctx := t.Context()
	f := newTransferFixture(t, false, 1)
	reader := splitAuthorityReader(t, f.db)
	tx := inventoryTx(t, f.db.SQL())
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	zero := transferVault(t, 1)
	zero.Zero()
	start := transientChanges(t, tx)
	for _, tc := range []struct {
		name           string
		ctx            context.Context
		tx             *sql.Tx
		installation   string
		source, target *vault.Vault
	}{
		{"nil", ctx, nil, f.installation, f.source, f.target},
		{"reader", ctx, reader, f.installation, f.source, f.target},
		{"cancelled", cancelled, tx, f.installation, f.source, f.target},
		{"wrong-file", ctx, tx, NewID("inst"), f.source, f.target},
		{"no-source", ctx, tx, f.installation, nil, f.target},
		{"no-target", ctx, tx, f.installation, f.source, nil},
		{"same-ring", ctx, tx, f.installation, f.source, f.source},
		{"wrong-source", ctx, tx, f.installation, transferVault(t, 1), f.target},
		{"empty-source", ctx, tx, f.installation, zero, f.target},
		{"empty-target", ctx, tx, f.installation, f.source, zero},
		{"later-cell-version", ctx, tx, f.installation, f.source, transferVault(t, 2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if RewrapSplitSecrets(tc.ctx, tc.tx, tc.installation, tc.source, tc.target) != ErrConflict || transientChanges(t, tx) != start {
				t.Fatal("expected refusal without any writes")
			}
		})
	}
	platformOK(t, tx.Rollback())
	if RewrapSplitSecrets(ctx, tx, f.installation, f.source, f.target) != ErrConflict {
		t.Fatal("accepted ended transaction")
	}
	conn, err := f.db.SQL().Conn(ctx)
	platformOK(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
	platformOK(t, err)
	tx, err = conn.BeginTx(ctx, nil)
	platformOK(t, err)
	defer tx.Rollback()
	start = transientChanges(t, tx)
	if RewrapSplitSecrets(ctx, tx, f.installation, f.source, f.target) != ErrConflict || transientChanges(t, tx) != start {
		t.Fatal("accepted disabled foreign key enforcement")
	}
}

func TestRewrapSplitSecretsWriterPlan(t *testing.T) {
	ctx := t.Context()
	f := newTransferFixture(t, true, 1)
	// A valid preflight cannot substitute for the writer's own reference graph.
	before := splitAuthorityReader(t, f.db)
	_, err := ReadSplitSecretPlan(ctx, before)
	platformOK(t, err)
	for _, tc := range []struct{ name, setup string }{
		{"tenant", `UPDATE database_role SET role='tenant',tenant_id='cell',platform_instance_id='other'`},
		{"platform", `UPDATE database_role SET role='platform'`},
		{"preparing", `UPDATE database_role SET role='platform',preparing=1`},
		{"missing-role", `DELETE FROM main.database_role; CREATE TEMP TABLE database_role AS SELECT 'combined' AS role`},
		{"wrong-instance", `UPDATE main.instance SET instance_id='fixture'`},
		{"absent-instance", `DELETE FROM main.instance`},
		{"bad-fk", `PRAGMA defer_foreign_keys=ON; UPDATE acmes_eab SET profile_id='missing'`},
		{"unknown-table", `CREATE TABLE future(id TEXT)`},
		{"unknown-reference", `ALTER TABLE bindings ADD COLUMN more_secret_id TEXT`},
		{"occupied", `INSERT INTO backup_sets VALUES('s','complete',1,1)`},
		{"missing-probe", `DELETE FROM secrets WHERE purpose='kek-check'`},
		{"duplicate-probe", splitAuthorityOther + `UPDATE secrets SET object_id='kek-check',purpose='kek-check' WHERE purpose='other-purpose'`},
		{"absent-pair", `DELETE FROM main.internal_ca`},
		{"shared-pair", `UPDATE dns_profiles SET credential_secret_id=(SELECT key_secret_id FROM internal_ca)`},
		{"unknown-purpose", splitAuthorityOther},
		{"wrong-owner", `UPDATE dns_profiles SET id='other'`},
		{"linux-ref", `UPDATE bindings SET params='{"password_secret_id":"missing"}'`},
		{"unsupported-slot", `UPDATE platform_updates SET token_id=(SELECT id FROM secrets WHERE purpose='dns-credential')`},
		{"before-discard", `INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,credential_id,created_ms,expires_ms)
			VALUES('fixture',hex(randomblob(32)),hex(randomblob(32)),'sign_in',1,'pending','sec_000000000000000000000003',1,2)`},
		{"version-overflow", `UPDATE secrets SET key_version=4294967297 WHERE purpose='dns-credential'`},
		{"wrong-type", `UPDATE secrets SET created_ms=1.5 WHERE purpose='dns-credential'`},
		{"wrap-text", `UPDATE secrets SET wrapped_dek=CAST(wrapped_dek AS TEXT) WHERE purpose='kek-check'`},
		{"cipher-text", `UPDATE secrets SET ciphertext=CAST(ciphertext AS TEXT) WHERE purpose='kek-check'`},
		{"wrong-wrap-length", `UPDATE secrets SET wrapped_dek=randomblob(59) WHERE purpose='kek-check'`},
		{"missing-key", `UPDATE secrets SET key_version=2 WHERE purpose='kek-check'`},
		{"wrong-binding", `UPDATE secrets SET wrapped_dek=(SELECT wrapped_dek FROM secrets WHERE purpose='dns-credential'),
			ciphertext=(SELECT ciphertext FROM secrets WHERE purpose='dns-credential') WHERE purpose='kek-check'`},
		{"main-trigger", `CREATE TRIGGER unwanted AFTER UPDATE ON secrets BEGIN UPDATE instance SET created_ms=42; END`},
		{"temp-trigger", `CREATE TEMP TRIGGER unwanted BEFORE UPDATE ON main.secrets BEGIN SELECT RAISE(IGNORE); END`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := inventoryTx(t, f.db.SQL())
			_, err := tx.ExecContext(ctx, tc.setup)
			platformOK(t, err)
			start := transientChanges(t, tx)
			if RewrapSplitSecrets(ctx, tx, f.installation, f.source, f.target) != ErrConflict || transientChanges(t, tx) != start {
				t.Fatal("did not refuse writer-local change before transfer")
			}
			platformOK(t, tx.Rollback())
		})
	}
	f.check(t, before, splitAuthorityReader(t, f.db), false)
}

func TestRewrapSplitSecretsLateRollback(t *testing.T) {
	for _, tc := range []struct {
		name, setup string
		writes      int64
	}{
		{"last-tenant", `UPDATE secrets SET ciphertext=randomblob(length(ciphertext)) WHERE object_id='job'`, 17},
		{"already-on-target", "", 17},
		{"broken-platform-ca", `UPDATE secrets SET wrapped_dek=randomblob(60) WHERE purpose='internal-ca-key'`, 18},
		{"broken-platform-console", `UPDATE secrets SET ciphertext=randomblob(length(ciphertext)) WHERE purpose='console-key'`, 18},
		{"caller-failure", "", 18},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newTransferFixture(t, true, 1)
			if tc.setup != "" {
				migrationFixtures(t, f.db, tc.setup)
			}
			if tc.name == "already-on-target" {
				sealTransferFixture(t, f.db.SQL(), transferLast, f.target)
			}
			before := splitAuthorityReader(t, f.db)
			_, err := ReadSplitSecretPlan(ctx, before)
			platformOK(t, err)
			err = f.db.Tx(ctx, func(tx *sql.Tx) error {
				start := transientChanges(t, tx)
				failure := RewrapSplitSecrets(ctx, tx, f.installation, f.source, f.target)
				if transientChanges(t, tx)-start != tc.writes {
					t.Fatal("did not reach the intended late failure")
				}
				f.checkRow(t, before, tx, transferProbe, true)
				if tc.name == "caller-failure" {
					platformOK(t, failure)
					f.check(t, before, tx, true)
					return ErrConflict
				}
				if failure != ErrConflict {
					t.Fatal("late transfer failure not sanitized")
				}
				return failure
			})
			if err != ErrConflict {
				t.Fatal("caller did not receive rollback signal")
			}
			f.check(t, before, splitAuthorityReader(t, f.db), false)
		})
	}
}

func TestRewrapSplitSecretsCAS(t *testing.T) {
	ctx := t.Context()
	f := newTransferFixture(t, false, 1)
	tx := inventoryTx(t, f.db.SQL())
	var stale splitTransferRow
	defer stale.clear()
	if !stale.read(ctx, tx, transferProbe) {
		t.Fatal("missing probe")
	}
	next, err := f.source.ResealTo(f.target, stale.ObjectID, stale.Purpose, stale.Sealed)
	platformOK(t, err)
	defer clear(next.WrappedDEK)
	defer clear(next.Ciphertext)
	// Exercise each part of the old-row predicate independently.
	for _, change := range []string{
		`id='sec_ffffffffffffffffffffffff'`, `object_id='other'`, `purpose='other'`,
		`created_ms=created_ms+1`, `key_version=key_version+1`,
		`wrapped_dek=randomblob(60)`, `ciphertext=randomblob(length(ciphertext))`,
	} {
		_, err := tx.ExecContext(ctx, `SAVEPOINT changed`)
		platformOK(t, err)
		_, err = tx.ExecContext(ctx, `UPDATE main.secrets SET `+change+` WHERE id=?`, transferProbe)
		platformOK(t, err)
		start := transientChanges(t, tx)
		if stale.replace(ctx, tx, next) || transientChanges(t, tx) != start {
			t.Fatal("accepted a changed predecessor field")
		}
		_, err = tx.ExecContext(ctx, `ROLLBACK TO changed; RELEASE changed`)
		platformOK(t, err)
	}
	// Same identity, binding, timestamp and version, different authentic boxes.
	sealTransferFixture(t, tx, transferProbe, f.source)
	start := transientChanges(t, tx)
	if stale.replace(ctx, tx, next) || transientChanges(t, tx) != start {
		t.Fatal("replaced a changed envelope using stale evidence")
	}
	platformOK(t, tx.Rollback())
}

func TestRewrapSplitSecretsMain(t *testing.T) {
	ctx := t.Context()
	f := newTransferFixture(t, false, 1)
	before := splitAuthorityReader(t, f.db)
	_, err := ReadSplitSecretPlan(ctx, before)
	platformOK(t, err)
	tx := inventoryTx(t, f.db.SQL())
	_, err = tx.ExecContext(ctx, `ATTACH ':memory:' AS other;
		CREATE TEMP TABLE database_role(role); CREATE TEMP TABLE instance(instance_id);
		CREATE TEMP TABLE secrets AS SELECT * FROM main.secrets;
		CREATE TABLE other.secrets AS SELECT * FROM main.secrets`)
	platformOK(t, err)
	platformOK(t, RewrapSplitSecrets(ctx, tx, f.installation, f.source, f.target))
	f.check(t, before, tx, true)
	var intact bool
	platformOK(t, tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM temp.secrets t JOIN other.secrets o USING(id)
		JOIN main.secrets m USING(id) WHERE t.id=? AND t.wrapped_dek=o.wrapped_dek AND t.ciphertext=o.ciphertext
		AND m.wrapped_dek<>t.wrapped_dek AND m.ciphertext<>t.ciphertext)`, transferProbe).Scan(&intact))
	if !intact {
		t.Fatal("shadow or attached envelope changed")
	}
	platformOK(t, tx.Rollback())
}

// The public writer rejects triggers up front. Exercise the private per-ID
// operation separately to inject a lost write and a changed readback.
func TestRewrapSplitSecretsWriteFault(t *testing.T) {
	for _, tc := range []struct{ name, trigger string }{
		{"ignored", `BEFORE UPDATE ON secrets BEGIN SELECT RAISE(IGNORE); END`},
		{"aborted", `BEFORE UPDATE ON secrets BEGIN SELECT RAISE(ABORT,'fixture'); END`},
		{"readback", `AFTER UPDATE OF wrapped_dek ON secrets BEGIN UPDATE secrets SET created_ms=created_ms+1 WHERE id=NEW.id; END`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := newTransferFixture(t, false, 1)
			tx := inventoryTx(t, f.db.SQL())
			_, err := tx.ExecContext(ctx, `CREATE TRIGGER fault `+tc.trigger)
			platformOK(t, err)
			if transferSplitSecret(ctx, tx, transferProbe, SplitSecretKEKProbe, f.source, f.target) {
				t.Fatal("accepted injected write or readback fault")
			}
			platformOK(t, tx.Rollback())
		})
	}
}
