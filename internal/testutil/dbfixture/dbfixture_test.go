package dbfixture

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSeedIsCurrentEmptyAndIndependent(t *testing.T) {
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "second"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "test.db")
			Seed(t, path)
			// Inspect before store.Open can apply any missing migrations.
			db, err := store.OpenExisting(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			version, err := store.SchemaVersion(t.Context(), db.SQL())
			if err != nil || version != latest {
				t.Fatalf("seed schema %d, want %d: %v", version, latest, err)
			}
			var rows int
			if err := db.SQL().QueryRow(`SELECT (SELECT count(*) FROM users) +
				(SELECT count(*) FROM secrets) + (SELECT count(*) FROM instance)`).Scan(&rows); err != nil || rows != 0 {
				t.Fatalf("unexpected installation state: %d rows, %v", rows, err)
			}
			if _, err := db.SQL().Exec("CREATE TABLE private_to_this_test (id INTEGER)"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSeedRefusesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := seed(path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected file exists error, got %v", err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "keep" {
		t.Fatalf("existing file changed: %v", err)
	}
}
