package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"modernc.org/sqlite"
)

const noteQuery = `SELECT * FROM notes ORDER BY id`

func notesDB(t *testing.T) *DB {
	t.Helper()
	db := open(t)
	notesExec(t, db, `CREATE TABLE notes(id INTEGER PRIMARY KEY, note TEXT); INSERT INTO notes VALUES(1,'one'),(2,'two')`)
	return db
}

func notesExec(t *testing.T, db *DB, q string) {
	t.Helper()
	if _, err := db.SQL().ExecContext(t.Context(), q); err != nil {
		t.Fatal(err)
	}
}

// table is all columns and rows, as "id,note;1,one;2,two".
func table(ctx context.Context, q Querier) (string, error) {
	rows, err := q.QueryContext(ctx, noteQuery)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		return "", err
	}
	out := []string{strings.Join(names, ",")}
	for rows.Next() {
		row, into := make([]string, len(names)), make([]any, len(names))
		for i := range row {
			into[i] = &row[i]
		}
		if err := rows.Scan(into...); err != nil {
			return "", err
		}
		out = append(out, strings.Join(row, ","))
	}
	return strings.Join(out, ";"), rows.Err()
}

func wantTable(t *testing.T, q Querier, want string) {
	t.Helper()
	if got, err := table(t.Context(), q); err != nil || got != want {
		t.Fatalf("read %q, %v, want %q", got, err, want)
	}
}

// kept lists the statements that wait on one idle connection, last used first.
func kept(t *testing.T, db *DB) (all []*keptStmt) {
	t.Helper()
	c, err := db.SQL().Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Raw(func(raw any) error {
		k, ok := raw.(*keptConn)
		if live, guarded := raw.(*liveConn); guarded {
			k, ok = live.keptConn, true
		}
		if !ok || len(k.idle) != k.order.Len() {
			return fmt.Errorf("connection %T, %d texts, %d statements", raw, len(k.idle), k.order.Len())
		}
		for e := k.order.Front(); e != nil; e = e.Next() {
			all = append(all, e.Value.(*keptStmt))
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return all
}

// handle is the one statement that is kept for a text.
func handle(t *testing.T, db *DB, query string) (found *keptStmt) {
	t.Helper()
	for _, s := range kept(t, db) {
		if s.text == query {
			if found != nil {
				t.Fatalf("%q is kept twice", query)
			}
			found = s
		}
	}
	if found == nil {
		t.Fatalf("%q is not kept", query)
	}
	return found
}

func TestStatementsAreKeptAndResultsAreNot(t *testing.T) {
	db := notesDB(t)
	db.SQL().SetMaxOpenConns(1)
	wantTable(t, db.SQL(), "id,note;1,one;2,two")
	first := handle(t, db, noteQuery)

	notesExec(t, db, `UPDATE notes SET note='changed' WHERE id=1`)
	wantTable(t, db.SQL(), "id,note;1,changed;2,two")
	// The same statement serves a transaction and sees its writes.
	if err := db.Tx(t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `DELETE FROM notes WHERE id=2`); err != nil {
			return err
		}
		wantTable(t, tx, "id,note;1,changed")
		return ErrConflict
	}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	wantTable(t, db.SQL(), "id,note;1,changed;2,two")
	if handle(t, db, noteQuery) != first {
		t.Error("the query was prepared again")
	}
	for _, s := range kept(t, db) {
		if !isKept(s.text) {
			t.Errorf("kept %q", s.text)
		}
	}
	for q, want := range map[string]bool{"SELECT 1": true, "\n\t with x AS (SELECT 1) SELECT * FROM x": true, "select\n1": true,
		"PRAGMA journal_mode": false, "INSERT INTO notes VALUES(3,'x') RETURNING id": false, "": false, "SELECT '" + strings.Repeat("x", keptText) + "'": false,
		"SELECT ?" + strings.Repeat(",?", keptValues-1): true, "SELECT ?" + strings.Repeat(",?", keptValues): false} {
		if isKept(q) != want {
			t.Errorf("isKept(%.40q) = %t", q, !want)
		}
	}
}

// The rows of a query are still open when the same query runs again.
func TestTheSameQueryInsideItself(t *testing.T) {
	db := notesDB(t)
	db.SQL().SetMaxOpenConns(1)
	for range 3 {
		if err := db.Read(t.Context(), func(tx *sql.Tx) error {
			rows, err := tx.QueryContext(t.Context(), noteQuery)
			if err != nil {
				return err
			}
			defer rows.Close()
			var seen []string
			for rows.Next() {
				var id, note string
				if err := rows.Scan(&id, &note); err != nil {
					return err
				}
				seen = append(seen, note)
				wantTable(t, tx, "id,note;1,one;2,two")
			}
			if got := strings.Join(seen, ","); got != "one,two" {
				t.Errorf("the outer rows are %q", got)
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
	}
	kept(t, db) // one statement for each text
}

func TestKeptStatementsAreBounded(t *testing.T) {
	db := notesDB(t)
	db.SQL().SetMaxOpenConns(1)
	for n := range 2 * keptStatements {
		q := `SELECT count(*) FROM notes WHERE id IN (1` + strings.Repeat(",0", n) + `)`
		var count int
		if err := db.SQL().QueryRowContext(t.Context(), q).Scan(&count); err != nil || count != 1 {
			t.Fatalf("%d more values: %d, %v", n, count, err)
		}
		wantTable(t, db.SQL(), "id,note;1,one;2,two") // used each time, so it stays
	}
	all := kept(t, db)
	if len(all) != keptStatements || all[0].text != noteQuery || strings.Count(all[1].text, ",0") != 2*keptStatements-1 {
		t.Fatalf("%d statements kept, last used %.60q and %.60q", len(all), all[0].text, all[1].text)
	}
}

func TestKeptStatementsFollowTheSchema(t *testing.T) {
	db := notesDB(t)
	// A second pool on the same file changes the schema behind the first one.
	other, err := OpenExisting(t.Context(), db.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	for _, step := range []struct{ change, want string }{
		{`SELECT 1`, "id,note;1,one;2,two"},
		{`ALTER TABLE notes ADD COLUMN by TEXT NOT NULL DEFAULT 'me'`, "id,note,by;1,one,me;2,two,me"},
		{`CREATE INDEX notes_note ON notes(note)`, "id,note,by;1,one,me;2,two,me"},
		{`DROP TABLE notes; CREATE TABLE notes(note TEXT, id INTEGER); INSERT INTO notes VALUES('new',7)`, "note,id;new,7"},
	} {
		notesExec(t, other, step.change)
		wantTable(t, db.SQL(), step.want)
		wantTable(t, other.SQL(), step.want)
	}
	// Then on the same connection, inside a transaction that is given up.
	if err := db.Tx(t.Context(), func(tx *sql.Tx) error {
		wantTable(t, tx, "note,id;new,7")
		if _, err := tx.ExecContext(t.Context(), `ALTER TABLE notes ADD COLUMN x TEXT NOT NULL DEFAULT 'y'`); err != nil {
			return err
		}
		wantTable(t, tx, "note,id,x;new,7,y")
		return ErrConflict
	}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	wantTable(t, db.SQL(), "note,id;new,7")
	notesExec(t, other, `DROP TABLE notes`)
	if got, err := table(t.Context(), db.SQL()); err == nil {
		t.Fatalf("read %q from a table that is gone", got)
	}
}

// Each tenant has a guarded database of its own. Its image is written back
// under statements that were prepared for another schema.
func TestKeptStatementsOfTenants(t *testing.T) {
	ctx := t.Context()
	var tenants []*DB
	for _, name := range []string{"red", "blue"} {
		base := notesDB(t)
		notesExec(t, base, `UPDATE notes SET note='`+name+`'`)
		if err := SetDatabaseRole(ctx, base.SQL(), DatabaseRole{Role: "combined"},
			DatabaseRole{Role: "tenant", TenantID: "cell-" + name, PlatformInstanceID: NewID("inst")}); err != nil {
			t.Fatal(err)
		}
		if err := base.Close(); err != nil {
			t.Fatal(err)
		}
		db, err := OpenGuardedExisting(ctx, base.Path(), func() bool { return true })
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		tenants = append(tenants, db)
	}
	red, blue := tenants[0], tenants[1]
	for range 2 {
		wantTable(t, red.SQL(), "id,note;1,red;2,red")
		wantTable(t, blue.SQL(), "id,note;1,blue;2,blue")
	}
	if len(kept(t, red)) == 0 {
		t.Fatal("a guarded connection keeps nothing")
	}
	sum, err := red.CaptureTenantImage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	other, err := OpenExisting(ctx, red.Path())
	if err != nil {
		t.Fatal(err)
	}
	notesExec(t, other, `ALTER TABLE notes ADD COLUMN stray TEXT NOT NULL DEFAULT 'x'; DELETE FROM notes WHERE id=1`)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	wantTable(t, red.SQL(), "id,note,stray;2,red,x")
	if err := red.RestoreTenantImage(ctx, sum); err != nil {
		t.Fatal(err)
	}
	wantTable(t, red.SQL(), "id,note;1,red;2,red")
	wantTable(t, blue.SQL(), "id,note;1,blue;2,blue")
}

// A kept statement must hold no snapshot, or the write-ahead log would grow.
func TestKeptStatementsHoldNothing(t *testing.T) {
	db := notesDB(t)
	wantTable(t, db.SQL(), "id,note;1,one;2,two")
	var id int // rows that are left before their end
	if err := db.SQL().QueryRowContext(t.Context(), `SELECT id FROM notes`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	other, err := OpenExisting(t.Context(), db.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	notesExec(t, other, `INSERT INTO notes VALUES(3,'three')`)
	var busy, left, done int
	if err := other.SQL().QueryRowContext(t.Context(), `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &left, &done); err != nil || busy != 0 || left != 0 {
		t.Fatalf("checkpoint: busy %d, %d pages left, %v", busy, left, err)
	}
	// While another writer holds the database, readers go on and writers wait.
	if err := other.Tx(t.Context(), func(tx *sql.Tx) error {
		if err := db.TxSoon(t.Context(), func(*sql.Tx) error { return nil }); !errors.Is(err, ErrBusy) {
			t.Errorf("second writer: %v", err)
		}
		wantTable(t, db.SQL(), "id,note;1,one;2,two;3,three")
		_, err := tx.ExecContext(t.Context(), `DELETE FROM notes WHERE id<3`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.TxSoon(t.Context(), func(tx *sql.Tx) error { wantTable(t, tx, "id,note;3,three"); return nil }); err != nil {
		t.Fatal(err)
	}
}

// A statement that found the database busy runs again with other values.
func TestAKeptStatementThatWasBusy(t *testing.T) {
	db := notesDB(t)
	db.SQL().SetMaxOpenConns(1)
	notesExec(t, db, `PRAGMA busy_timeout=`+soonWait)
	other, err := OpenExisting(t.Context(), db.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	const add = `WITH n(id,note) AS (SELECT ?,?) INSERT INTO notes SELECT id,note FROM n RETURNING note`
	insert := func(id int, note string) error {
		var got string
		err := db.SQL().QueryRowContext(t.Context(), add, id, note).Scan(&got)
		if err == nil && got != note {
			t.Errorf("wrote %q, want %q", got, note)
		}
		return err
	}
	if err := insert(3, "three"); err != nil {
		t.Fatal(err)
	}
	first := handle(t, db, add)
	if err := other.Tx(t.Context(), func(*sql.Tx) error {
		var fault *sqlite.Error
		if err := insert(4, "lost"); !errors.As(err, &fault) || fault.Code()&0xff != 5 { // SQLITE_BUSY
			t.Errorf("beside another writer: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := insert(5, "five"); err != nil {
		t.Fatal(err)
	}
	if handle(t, db, add) != first {
		t.Error("the statement was prepared again")
	}
	wantTable(t, db.SQL(), "id,note;1,one;2,two;3,three;5,five")
}

func TestKeptStatementsAfterACancelledQuery(t *testing.T) {
	db := notesDB(t)
	const count = `WITH RECURSIVE n(i) AS (SELECT ? UNION ALL SELECT i+1 FROM n WHERE i<?) SELECT i FROM n`
	for from := range 3 {
		ctx, cancel := context.WithCancel(t.Context())
		rows, err := db.SQL().QueryContext(ctx, count, 1, 1_000_000_000)
		if err != nil || !rows.Next() {
			t.Fatalf("no first row: %v", err)
		}
		cancel()
		for rows.Next() {
		}
		if err := rows.Err(); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled query: %v", err)
		}
		rows.Close()
		if rows, err = db.SQL().QueryContext(t.Context(), count, 10*from+5, 10*from+7); err != nil {
			t.Fatal(err)
		}
		var got []int
		for rows.Next() {
			var i int
			if err := rows.Scan(&i); err != nil {
				t.Fatal(err)
			}
			got = append(got, i)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil || !slices.Equal(got, []int{10*from + 5, 10*from + 6, 10*from + 7}) {
			t.Fatalf("the next query: %d, %v", got, err)
		}
		if _, err := db.SQL().QueryContext(ctx, count, 1, 1); !errors.Is(err, context.Canceled) {
			t.Fatalf("a query after its end: %v", err)
		}
	}
}

// Four connections, readers beside a writer, and a close while they work.
func TestKeptStatementsOnSeveralConnections(t *testing.T) {
	db := notesDB(t)
	stop := make(chan struct{})
	var ready, wg sync.WaitGroup
	for i := range 6 {
		ready.Add(1)
		wg.Go(func() {
			first := sync.OnceFunc(ready.Done)
			defer first()
			for n := 0; ; n++ {
				var err error
				if i == 0 {
					err = db.Tx(context.Background(), func(tx *sql.Tx) error {
						_, err := tx.ExecContext(context.Background(), `UPDATE notes SET note=?`, fmt.Sprint(n))
						return err
					})
				} else {
					var a, b string
					err = db.SQL().QueryRowContext(context.Background(), `SELECT a.note,b.note FROM notes a, notes b WHERE a.id=? AND b.id=?`, 1, 2).Scan(&a, &b)
					if err == nil && a != b && a != "one" {
						t.Errorf("a torn read: %q and %q", a, b)
					}
				}
				if n == 20 {
					first()
				}
				select {
				case <-stop:
					return
				default:
				}
				if err != nil {
					t.Errorf("query %d: %v", n, err)
					return
				}
			}
		})
	}
	ready.Wait()
	close(stop)
	if err := db.Close(); err != nil {
		t.Error(err)
	}
	wg.Wait()
	// Windows refuses this while a connection or statement still has the file.
	if err := os.Remove(db.Path()); err != nil {
		t.Error(err)
	}
}
