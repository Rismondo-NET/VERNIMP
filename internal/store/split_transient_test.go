package store

import (
	"context"
	"database/sql"
	"testing"
)

// Random placeholders have no associated credentials. No session or response
// contents are inspected by the operation or printed in diagnostics.
const transientFixture = `INSERT INTO instance VALUES(1,'fixture',1);
	INSERT INTO users(id,username,password_hash,role,created_ms) VALUES('u','fixture','','viewer',1);
	INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) VALUES
		(hex(randomblob(32)),'u',hex(randomblob(32)),1,20,2), (hex(randomblob(32)),'u',hex(randomblob(32)),2,30,3);
	INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,config_version,state,created_ms,expires_ms) VALUES
		('a',hex(randomblob(32)),hex(randomblob(32)),'sign_in',1,'pending',1,20),
		('b',hex(randomblob(32)),hex(randomblob(32)),'test',1,'used',2,30);
	INSERT INTO bootstrap VALUES(1,hex(randomblob(32)),10,2);
	INSERT INTO idempotent_answers VALUES('u','fixture','one',hex(randomblob(32)),200,'{}',1),
		('u','fixture','two',hex(randomblob(32)),200,'{}',2);
	INSERT INTO audit_log(ts_ms,actor,action,outcome,prev_hash,hash) VALUES(1,'fixture','fixture','ok','','fixture');` + splitAuthorityOther

func transientDB(t *testing.T) *DB {
	t.Helper()
	db := open(t)
	migrationFixtures(t, db, transientFixture)
	return db
}

func checkTransientRows(t *testing.T, q Querier, present bool) {
	t.Helper()
	var got [4]int
	platformOK(t, q.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM main.sessions),
		(SELECT count(*) FROM main.sign_in_flows),(SELECT count(*) FROM main.bootstrap),
		(SELECT count(*) FROM main.idempotent_answers)`).Scan(&got[0], &got[1], &got[2], &got[3]))
	var want [4]int
	if present {
		want = [4]int{2, 2, 1, 2}
	}
	if got != want {
		t.Fatal("unexpected transient row counts")
	}
}

func checkTransientPreserved(t *testing.T, q Querier) {
	t.Helper()
	var intact bool
	platformOK(t, q.QueryRowContext(t.Context(), `SELECT
		(SELECT count(*) FROM main.users)=1 AND EXISTS(SELECT 1 FROM main.users WHERE id='u' AND disabled=0)
		AND (SELECT count(*) FROM main.audit_log)=1 AND EXISTS(SELECT 1 FROM main.audit_log WHERE seq=1 AND action='fixture')
		AND (SELECT count(*) FROM main.secrets)=1 AND EXISTS(SELECT 1 FROM main.secrets WHERE object_id='other' AND purpose='other-purpose')
		AND EXISTS(SELECT 1 FROM main.instance WHERE id=1 AND instance_id='fixture')
		AND EXISTS(SELECT 1 FROM main.database_role WHERE role='combined' AND preparing=0)
		AND EXISTS(SELECT 1 FROM main.sqlite_sequence WHERE name='audit_log' AND seq=1)`).Scan(&intact))
	if !intact {
		t.Fatal("unexpected change outside the four discard tables")
	}
}

func transientChanges(t *testing.T, tx *sql.Tx) int64 {
	t.Helper()
	var n int64
	platformOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n))
	return n
}

func TestDiscardSplitTransient(t *testing.T) {
	ctx := t.Context()
	db := transientDB(t)
	writer, err := OpenExisting(ctx, db.Path())
	platformOK(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	tx := inventoryTx(t, writer.SQL())
	checkTransientRows(t, tx, true)
	before := transientChanges(t, tx)
	platformOK(t, DiscardSplitTransient(ctx, tx, "fixture"))
	checkTransientRows(t, tx, false)
	checkTransientPreserved(t, tx)
	// An empty source is also supported and has no further side effects.
	platformOK(t, DiscardSplitTransient(ctx, tx, "fixture"))
	if transientChanges(t, tx)-before != 7 {
		t.Fatal("unexpected number of changed rows")
	}
	checkTransientRows(t, db.SQL(), true)
	platformOK(t, tx.Commit())
	checkTransientRows(t, db.SQL(), false)
	checkTransientPreserved(t, db.SQL())
}

func TestDiscardSplitTransientRollback(t *testing.T) {
	ctx := t.Context()
	db := transientDB(t)
	var reached bool
	err := db.Tx(ctx, func(tx *sql.Tx) error {
		if err := DiscardSplitTransient(ctx, tx, "fixture"); err != nil {
			return err
		}
		checkTransientRows(t, tx, false)
		reached = true
		// Simulate a later failed step in the same caller-owned transaction.
		_, err := tx.ExecContext(ctx, `INSERT INTO instance VALUES(1,'duplicate',2)`)
		return err
	})
	if !reached || err == nil {
		t.Fatal("did not reach the caller's failing step")
	}
	checkTransientRows(t, db.SQL(), true)
	checkTransientPreserved(t, db.SQL())
}

// Exercise the private write loop directly: the public entry point must reject
// this synthetic trigger before the first write, not rely on the rollback.
func TestDiscardSplitTransientPartialRollback(t *testing.T) {
	db := transientDB(t)
	tx := inventoryTx(t, db.SQL())
	_, err := tx.ExecContext(t.Context(), `CREATE TRIGGER fail_third BEFORE DELETE ON bootstrap
		BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	platformOK(t, err)
	before := transientChanges(t, tx)
	if DiscardSplitTransient(t.Context(), tx, "fixture") != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("did not block the trigger before writing")
	}
	if discardSplitTransientRows(t.Context(), tx) != ErrConflict || transientChanges(t, tx)-before != 4 {
		t.Fatal("did not stop on injected third statement failure")
	}
	checkTransientPreserved(t, tx)
	platformOK(t, tx.Rollback())
	checkTransientRows(t, db.SQL(), true)
	checkTransientPreserved(t, db.SQL())
}

func TestDiscardSplitTransientTransactions(t *testing.T) {
	ctx := t.Context()
	db := transientDB(t)
	tx := inventoryTx(t, db.SQL())
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if DiscardSplitTransient(ctx, nil, "fixture") != ErrConflict || DiscardSplitTransient(cancelled, tx, "fixture") != ErrConflict {
		t.Fatal("accepted nil transaction or cancelled context")
	}
	checkTransientRows(t, tx, true)
	platformOK(t, tx.Rollback())
	if DiscardSplitTransient(ctx, tx, "fixture") != ErrConflict || DiscardSplitTransient(ctx, splitAuthorityReader(t, db), "fixture") != ErrConflict {
		t.Fatal("accepted ended or read-only transaction")
	}
	checkTransientRows(t, db.SQL(), true)
}

func TestDiscardSplitTransientForeignKeysOff(t *testing.T) {
	ctx := t.Context()
	db := transientDB(t)
	// Keep the modified connection reserved until the fixture is closed.
	conn, err := db.SQL().Conn(ctx)
	platformOK(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`)
	platformOK(t, err)
	tx, err := conn.BeginTx(ctx, nil)
	platformOK(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	before := transientChanges(t, tx)
	if DiscardSplitTransient(ctx, tx, "fixture") != ErrConflict || transientChanges(t, tx) != before {
		t.Fatal("accepted disabled foreign key enforcement")
	}
	checkTransientRows(t, tx, true)
}

func TestDiscardSplitTransientRefusals(t *testing.T) {
	for _, tc := range []struct{ name, expected, setup string }{
		{"empty", "", ""},
		{"different", "other", ""},
		{"case", "FIXTURE", ""},
		{"whitespace", " fixture", `UPDATE instance SET instance_id=' fixture'`},
		{"nul", "fixture\x00", `UPDATE instance SET instance_id='fixture'||char(0)`},
		{"no-instance", "fixture", `DELETE FROM instance; CREATE TEMP TABLE instance AS SELECT 1 AS id,'fixture' AS instance_id`},
		{"blob-instance", "fixture", `UPDATE instance SET instance_id=CAST(instance_id AS BLOB)`},
		{"extra-instance", "fixture", `PRAGMA ignore_check_constraints=ON; INSERT INTO instance VALUES(2,'other',1)`},
		{"missing-role", "fixture", `DELETE FROM database_role`},
		{"extra-role", "fixture", `PRAGMA ignore_check_constraints=ON; INSERT INTO database_role(singleton,role) VALUES(2,'combined')`},
		{"platform", "fixture", `UPDATE database_role SET role='platform'`},
		{"preparing", "fixture", `UPDATE database_role SET role='platform', preparing=1`},
		{"tenant", "fixture", `UPDATE database_role SET role='tenant',tenant_id='cell',platform_instance_id='other'`},
		{"linked-combined", "fixture", `PRAGMA ignore_check_constraints=ON; UPDATE database_role SET tenant_id='cell'`},
		{"split-state", "fixture", `INSERT INTO backup_sets VALUES('s','complete',1,1)`},
		{"missing-table", "fixture", `DROP TABLE idempotent_answers; CREATE TEMP TABLE idempotent_answers(x)`},
		{"view", "fixture", `DROP TABLE bootstrap; CREATE VIEW bootstrap AS SELECT 1 AS id`},
		{"new-column", "fixture", `ALTER TABLE idempotent_answers ADD COLUMN future TEXT`},
		{"renamed-column", "fixture", `ALTER TABLE sign_in_flows RENAME COLUMN result TO future`},
		{"main-trigger", "fixture", `CREATE TRIGGER fixture AFTER DELETE ON IDEMPOTENT_ANSWERS BEGIN UPDATE users SET disabled=1; END`},
		{"temp-trigger", "fixture", `CREATE TEMP TRIGGER fixture AFTER DELETE ON main.bootstrap BEGIN UPDATE users SET disabled=1; END`},
		{"ignore-trigger", "fixture", `CREATE TRIGGER fixture BEFORE DELETE ON sign_in_flows BEGIN SELECT RAISE(IGNORE); END`},
		{"cascade", "fixture", `ALTER TABLE access_policy ADD COLUMN flow TEXT REFERENCES SIGN_IN_FLOWS(id) ON DELETE CASCADE;
			UPDATE access_policy SET flow='a'`},
		{"set-null", "fixture", `ALTER TABLE access_policy ADD COLUMN boot INTEGER REFERENCES bootstrap(id) ON DELETE SET NULL;
			UPDATE access_policy SET boot=1`},
		{"empty-incoming", "fixture", `ALTER TABLE access_policy ADD COLUMN session TEXT REFERENCES sessions(id_hash)`},
		{"extra-outgoing", "fixture", `DROP TABLE bootstrap; CREATE TABLE bootstrap(id INTEGER PRIMARY KEY,token_hash TEXT,expires_ms INTEGER,used_ms INTEGER REFERENCES users(id))`},
		{"dangling-session", "fixture", `PRAGMA defer_foreign_keys=ON; UPDATE sessions SET user_id='missing'`},
		{"unknown-table", "fixture", `CREATE TABLE unexpected(x)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			db := transientDB(t)
			tx := inventoryTx(t, db.SQL())
			if tc.setup != "" {
				_, err := tx.ExecContext(ctx, tc.setup)
				platformOK(t, err)
			}
			before := transientChanges(t, tx)
			if DiscardSplitTransient(ctx, tx, tc.expected) != ErrConflict || transientChanges(t, tx) != before {
				t.Fatal("expected refusal before any row changes")
			}
			platformOK(t, tx.Rollback())
			checkTransientRows(t, db.SQL(), true)
			checkTransientPreserved(t, db.SQL())
		})
	}
}

func TestDiscardSplitTransientMain(t *testing.T) {
	ctx := t.Context()
	tx := inventoryTx(t, transientDB(t).SQL())
	_, err := tx.ExecContext(ctx, `ATTACH ':memory:' AS other;
		CREATE TEMP TABLE database_role(role); CREATE TEMP TABLE instance(instance_id);`)
	platformOK(t, err)
	for _, name := range []string{"sessions", "sign_in_flows", "bootstrap", "idempotent_answers"} {
		_, err := tx.ExecContext(ctx, `CREATE TEMP TABLE `+name+` AS SELECT 1 AS x;
			CREATE TABLE other.`+name+` AS SELECT 1 AS x`)
		platformOK(t, err)
	}
	platformOK(t, DiscardSplitTransient(ctx, tx, "fixture"))
	checkTransientRows(t, tx, false)
	for _, name := range []string{"sessions", "sign_in_flows", "bootstrap", "idempotent_answers"} {
		var intact bool
		platformOK(t, tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM temp.`+name+`)=1 AND (SELECT count(*) FROM other.`+name+`)=1`).Scan(&intact))
		if !intact {
			t.Fatal("changed a shadow table")
		}
	}
}
