package store

import (
	"context"
	"database/sql"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func TestCurrentSchemaNeedsNoMigrationTransactions(t *testing.T) {
	db := open(t)
	ctx := t.Context()
	commits := 0
	db.AfterCommit(func(context.Context) { commits++ })
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if commits != 0 {
		t.Errorf("current schema committed %d migration transactions", commits)
	}
	if _, err := db.SQL().ExecContext(ctx, "INSERT INTO schema_migrations(version,name,applied_ms) VALUES(999999,'future',0)"); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(ctx); err == nil || !strings.Contains(err.Error(), "newer than this release") {
		t.Fatalf("future schema: %v", err)
	}
}

func TestMigrationRejectsTextVersion(t *testing.T) {
	h, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.SetMaxOpenConns(1)
	if _, err := h.ExecContext(t.Context(), "CREATE TABLE schema_migrations(version TEXT PRIMARY KEY); INSERT INTO schema_migrations VALUES('01')"); err != nil {
		t.Fatal(err)
	}
	if err := (&DB{sql: h}).migrate(t.Context()); err == nil || !strings.Contains(err.Error(), "integer schema version") {
		t.Fatalf("malformed history: %v", err)
	}
}

func TestConcurrentMigrationOfOlderSchema(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "upgrade.db")
	seedReferenceFile(t, 69, path)
	// Prepare the journal mode once, before racing two real upgrade opens.
	seed, err := openSQLite(ctx, path, url.Values{"_pragma": {"journal_mode(WAL)"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Close(); err != nil {
		t.Fatal(err)
	}
	want, err := migrationList()
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	type result struct {
		db  *DB
		err error
	}
	done := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			db, err := Open(ctx, path)
			done <- result{db, err}
		}()
	}
	close(start)
	for range 2 {
		r := <-done
		if r.err != nil {
			t.Error(r.err)
			continue
		}
		defer r.db.Close()
		var n int
		if err := r.db.SQL().QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&n); err != nil || n != len(want) {
			t.Errorf("installed %d migrations, want %d: %v", n, len(want), err)
		}
	}
}

func BenchmarkReopenCurrentSchema(b *testing.B) {
	path := filepath.Join(b.TempDir(), "current.db")
	reopen := func() {
		db, err := Open(b.Context(), path)
		if err != nil {
			b.Fatal(err)
		}
		if err := db.Close(); err != nil {
			b.Fatal(err)
		}
	}
	reopen()
	b.ReportAllocs()
	for b.Loop() {
		reopen()
	}
}
