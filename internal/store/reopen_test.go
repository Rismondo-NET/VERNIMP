package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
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

func TestOpenUpgradingNeverMakesADatabase(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "missing.db")
	if db, err := OpenUpgrading(t.Context(), missing); err == nil {
		t.Fatal("opened", db.Path())
	}
	if _, err := os.Lstat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("made a file:", err)
	}
	other := filepath.Join(t.TempDir(), "other.db")
	h, err := sql.Open("sqlite", other)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.ExecContext(t.Context(), "CREATE TABLE other(x)"); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenUpgrading(t.Context(), other); err == nil || !strings.Contains(err.Error(), "not a database of VERNIMP") {
		t.Fatalf("a database of another program: %v", err)
	}
}

// What stands at the path can have changed since a caller looked. A link is not
// followed, and a file that is no database of VERNIMP keeps every byte.
func TestOpenUpgradingLeavesOtherFilesAlone(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	real := filepath.Join(dir, "real.db")
	db, err := Open(t.Context(), real)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	link, empty, other := filepath.Join(dir, "link.db"), filepath.Join(dir, "empty.db"), filepath.Join(dir, "other.db")
	files := []string{empty, other}
	if runtime.GOOS != "windows" { // an ordinary account cannot make these there
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		files = append(files, link)
	}
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := sql.Open("sqlite", other)
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.ExecContext(t.Context(), "CREATE TABLE other(x)")
	if err = errors.Join(err, h.Close()); err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		before, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if db, err := OpenUpgrading(t.Context(), name); err == nil {
			t.Errorf("%s was opened: %v", filepath.Base(name), db.Close())
		}
		if after, err := os.ReadFile(name); err != nil || !bytes.Equal(before, after) {
			t.Errorf("%s changed from %d to %d bytes: %v", filepath.Base(name), len(before), len(after), err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(files)+1 {
		t.Errorf("left beside them: %v, %v", entries, err)
	}
}

// A database that is not in WAL mode, as a restore leaves it, gets it.
func TestOpenUpgradingSetsTheJournalMode(t *testing.T) {
	t.Parallel()
	source, path := filepath.Join(t.TempDir(), "source.db"), filepath.Join(t.TempDir(), "copy.db")
	db, err := Open(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.SQL().ExecContext(t.Context(), "VACUUM INTO ?", path)
	if err = errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	if db, err = OpenUpgrading(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var mode string
	if err := db.SQL().QueryRowContext(t.Context(), "PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Error(mode, err)
	}
}
