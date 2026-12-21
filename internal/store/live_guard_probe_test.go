package store

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"modernc.org/sqlite"
)

func TestLiveGuardProbe(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "synthetic.db")
	original, err := Open(ctx, path)
	if err != nil {
		t.Fatal("setup failed")
	}
	_, err = original.SQL().ExecContext(ctx, `CREATE TABLE guard_control(id INTEGER PRIMARY KEY, payload BLOB);
		INSERT INTO guard_control VALUES(1,zeroblob(524288)); DELETE FROM guard_control`)
	if original.Close() != nil || err != nil {
		t.Fatal("setup not committed")
	}
	var calls atomic.Int32
	writer, err := OpenGuardedExisting(ctx, path, func() bool { calls.Add(1); return false })
	if err != nil {
		t.Fatal("guard refused setup")
	}
	db := writer.SQL()
	db.SetMaxOpenConns(1)
	defer db.Close()
	var before, after, rows int
	if db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&before) != nil || before < 1 {
		t.Fatal("missing free pages")
	}
	_, err = db.ExecContext(ctx, `INSERT INTO guard_control VALUES(2,zeroblob(16))`)
	if err == nil || calls.Swap(0) != 1 || db.QueryRowContext(ctx, `SELECT count(*) FROM guard_control`).Scan(&rows) != nil || rows != 0 {
		t.Fatal("DML control failed")
	}
	for _, mode := range []string{"DEFERRED", "IMMEDIATE"} {
		_, err = db.ExecContext(ctx, "BEGIN "+mode+"; SELECT 1; COMMIT")
		n := calls.Swap(0)
		if mode == "DEFERRED" && (err != nil || n != 0) || mode == "IMMEDIATE" && (err == nil || n != 1) {
			t.Fatal("unexpected empty commit behavior")
		}
	}
	_, err = db.ExecContext(ctx, `VACUUM main`)
	if db.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&after) != nil {
		t.Fatal("readback failed")
	}
	if after != before || err == nil || calls.Load() != 0 {
		t.Fatal("unguarded VACUUM")
	}
	copyPath := filepath.Join(t.TempDir(), "copy.db")
	for _, stmt := range []string{"VACUUM INTO ?", "ATTACH DATABASE ? AS extra"} {
		if _, err := db.ExecContext(ctx, stmt, copyPath); err == nil {
			t.Fatal("uncontrolled database copy")
		}
		if _, err := os.Stat(copyPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("created an extra file")
		}
	}
	for _, stmt := range []string{"PRAGMA main.journal_mode=DELETE", "PRAGMA main.writable_schema=ON", "PRAGMA foreign_keys=OFF"} {
		if _, err := db.ExecContext(ctx, stmt); err == nil {
			t.Fatal("unsafe setting accepted")
		}
	}
	for _, stmt := range []string{"PRAGMA main.integrity_check(1)", "PRAGMA main.journal_mode", "PRAGMA main.synchronous",
		"PRAGMA main.foreign_keys", "PRAGMA main.schema_version", "PRAGMA main.trusted_schema", "PRAGMA main.secure_delete",
		"SELECT count(*) FROM pragma_foreign_key_check", "SELECT count(*) FROM pragma_integrity_check"} {
		var got any
		if db.QueryRowContext(ctx, stmt).Scan(&got) != nil {
			t.Fatalf("refused inspection %s", stmt)
		}
	}
}

func TestLiveGuardStatements(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "statements.db")
	var calls atomic.Int32
	var allowed atomic.Bool
	guard := func() bool { calls.Add(1); return allowed.Load() }
	if db, err := OpenGuardedExisting(ctx, path, guard); err == nil || db != nil {
		t.Fatal("created a missing database")
	}
	base, err := Open(ctx, path)
	if err != nil {
		t.Fatal("setup failed")
	}
	_, err = base.SQL().ExecContext(ctx, `CREATE TABLE checked(id INTEGER PRIMARY KEY, n INTEGER);INSERT INTO checked VALUES(1,1),(2,2)`)
	if base.Close() != nil || err != nil {
		t.Fatal("setup not committed")
	}
	if db, err := OpenGuardedExisting(ctx, path, nil); err == nil || db != nil {
		t.Fatal("accepted nil veto")
	}
	db, err := OpenGuardedExisting(ctx, path, guard)
	if err != nil {
		t.Fatal("guard failed")
	}
	defer db.Close()
	pool := db.SQL()
	pool.SetMaxIdleConns(0)
	for range 2 {
		var slots []*sql.Conn
		for range 4 {
			c, err := pool.Conn(ctx)
			if err != nil {
				t.Fatal("pool exhausted")
			}
			slots = append(slots, c)
		}
		for _, c := range slots {
			if err := c.Raw(func(raw any) error {
				_, hooks := raw.(sqlite.HookRegisterer)
				_, authorize := raw.(sqlite.AuthorizerRegisterer)
				_, restore := raw.(interface{ Deserialize([]byte) error })
				if hooks || authorize || restore {
					return ErrConflict
				}
				return nil
			}); err != nil {
				t.Fatal("raw connection exposed guard replacement")
			}
			if _, err := c.ExecContext(ctx, `INSERT INTO checked VALUES(3,3)`); err == nil || calls.Swap(0) != 1 {
				t.Fatal("missing guard on a physical slot")
			}
			if c.Close() != nil {
				t.Fatal("slot did not close")
			}
		}
		if pool.Stats().OpenConnections != 0 {
			t.Fatal("old connection survived")
		}
	}
	pool.SetMaxIdleConns(1)
	check := func() {
		t.Helper()
		var ok bool
		if calls.Swap(0) != 1 || pool.QueryRowContext(ctx, `SELECT count(*)=2 AND sum(n)=3 AND max(id)=2 FROM checked`).Scan(&ok) != nil || !ok {
			t.Fatal("missing veto or partial effect")
		}
	}
	for _, stmt := range []string{
		"CREATE TABLE blocked(x INTEGER)",
		"UPDATE checked SET n=42 WHERE id=2",
		"DELETE FROM checked WHERE id=1",
		"DELETE FROM checked",
		"INSERT INTO checked VALUES(3,3);DELETE FROM checked",
		"BEGIN IMMEDIATE; INSERT INTO checked VALUES(3,3); UPDATE checked SET n=0; COMMIT",
		"SAVEPOINT batch; DELETE FROM checked; RELEASE batch",
		"INSERT INTO checked VALUES(4,4)",
	} {
		if _, err := pool.ExecContext(ctx, stmt); err == nil {
			t.Errorf("successful statement %s hooks=%d", stmt, calls.Load())
		}
		check()
	}
	stmt, err := pool.PrepareContext(ctx, `INSERT INTO checked VALUES(3,?)`)
	if err != nil {
		t.Fatal("preparation failed")
	}
	if _, err = stmt.ExecContext(ctx, 3); err == nil {
		t.Fatal("prepared write accepted")
	}
	check()
	if err = db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM checked`); err != nil {
			return err
		}
		_, err := tx.StmtContext(ctx, stmt).ExecContext(ctx, 3)
		return err
	}); err == nil {
		t.Fatal("transaction accepted")
	}
	check()
	var id int
	if err := pool.QueryRowContext(ctx, `INSERT INTO checked VALUES(3,3) RETURNING id`).Scan(&id); err == nil {
		t.Fatal("returning reported success despite veto")
	}
	check()
	allowed.Store(true)
	if _, err := stmt.ExecContext(ctx, 3); err != nil || stmt.Close() != nil || calls.Swap(0) != 1 {
		t.Fatal("authorized write lost")
	}
	if pool.QueryRowContext(ctx, `SELECT count(*) FROM checked`).Scan(&id) != nil || id != 3 {
		t.Fatal("missing authorized row")
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "SAVEPOINT candidate; DELETE FROM checked; ROLLBACK TO candidate; RELEASE candidate")
		return err
	}); err != nil || calls.Swap(0) != 1 {
		t.Fatal("inner savepoint did not preserve outer transaction")
	}
	panicking, err := OpenGuardedExisting(ctx, path, func() bool { panic("guard unavailable") })
	if err != nil {
		t.Fatal("second guarded pool failed")
	}
	_, err = panicking.SQL().ExecContext(ctx, "DELETE FROM checked")
	if panicking.Close() != nil || err == nil || calls.Load() != 0 || pool.QueryRowContext(ctx, "SELECT count(*) FROM checked").Scan(&id) != nil || id != 3 {
		t.Fatal("panic, pool isolation or nested rollback failed")
	}
}
