package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The database can go between the first look and the moment SQLite opens it.
func TestADatabaseThatDisappearsIsNotMadeAgain(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	database := filepath.Join(dir, "vernimp.db")
	if db, err := openCombined(t.Context(), database, false); !errors.Is(err, ErrNoDatabase) || db != nil {
		t.Fatalf("it says %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("it left %v, %v", entries, err)
	}
	db, err := openCombined(t.Context(), database, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if db, err = openCombined(t.Context(), database, false); err != nil {
		t.Fatal("the existing database does not open:", err)
	}
	if version, err := store.SchemaVersion(t.Context(), db.SQL()); err != nil || version == 0 {
		t.Error(version, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}
