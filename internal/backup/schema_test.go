package backup

import (
	"maps"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestAuthenticatedBackupRestoresAcrossKnownMigrationGaps(t *testing.T) {
	limitBackup(t)
	// Build an older subset as a package branch would: migration 3 is absent
	// but 4 has already run. No migration or schema SQL is edited in the test.
	ref, err := store.OpenMigrationReference(t.Context(), 4, map[int]string{1: "0001_init.sql", 2: "0002_notify.sql", 4: "0004_backup.sql"})
	must(t, err)
	dst := filepath.Join(t.TempDir(), "gapped.db")
	_, err = ref.SQL().Exec(`VACUUM INTO ?`, dst)
	must(t, err)
	must(t, ref.Close())
	db, err := store.OpenSnapshot(t.Context(), dst)
	must(t, err)
	defer db.Close()
	must(t, verifySchema(t.Context(), db.SQL(), 4, true))
	if err := verifySchema(t.Context(), db.SQL(), 4, false); cause.Of(err).Code != "backup_schema_invalid" {
		t.Fatalf("an unauthenticated migration gap was accepted: %v", err)
	}
}

func TestReferenceSchemaReuse(t *testing.T) {
	limitBackup(t)
	var cache schemaCache
	history := map[int]string{1: "0001_init.sql", 2: "0002_notify.sql", 4: "0004_backup.sql"}
	first, err := cache.expected(t.Context(), 4, history, true)
	must(t, err)
	again, err := cache.expected(t.Context(), 4, maps.Clone(history), true)
	must(t, err)
	if len(first) == 0 || len(again) == 0 || &first[0] != &again[0] {
		t.Fatal("identical migration histories rebuilt the reference")
	}
	history[2] = "changed.sql"
	if _, err := cache.expected(t.Context(), 4, history, true); cause.Of(err).Code != "backup_schema_invalid" {
		t.Fatalf("changed migration name accepted: %v", err)
	}
	history[2] = "0002_notify.sql"
	if _, err := cache.expected(t.Context(), 2, history, true); cause.Of(err).Code != "backup_schema_invalid" {
		t.Fatalf("changed version accepted: %v", err)
	}
	if _, err := cache.expected(t.Context(), 4, history, false); cause.Of(err).Code != "backup_schema_invalid" {
		t.Fatalf("legacy archive reused an authenticated gap: %v", err)
	}
}

func TestReferenceSchemaCompleteReuse(t *testing.T) {
	limitBackup(t)
	var cache schemaCache
	history := map[int]string{1: "0001_init.sql", 2: "0002_notify.sql", 3: "0003_renewal.sql", 4: "0004_backup.sql"}
	first, err := cache.expected(t.Context(), 4, history, false)
	must(t, err)
	complete := maps.Clone(history)
	delete(history, 3)
	_, err = cache.expected(t.Context(), 4, history, true)
	must(t, err)
	if _, err := cache.expected(t.Context(), 4, history, false); cause.Of(err).Code != "backup_schema_invalid" {
		t.Fatal("authenticated gap or caller mutation contaminated strict reference")
	}
	again, err := cache.expected(t.Context(), 4, complete, false)
	must(t, err)
	if len(first) == 0 || len(again) == 0 || &first[0] != &again[0] {
		t.Fatal("strict reference rebuilt after authenticated verification")
	}
}

func TestReferenceSchemaAlwaysReadsSnapshot(t *testing.T) {
	limitBackup(t)
	db, err := store.OpenMigrationReference(t.Context(), 4, nil)
	must(t, err)
	defer db.Close()
	must(t, verifySchema(t.Context(), db.SQL(), 4, true))
	must(t, verifySchema(t.Context(), db.SQL(), 4, false))
	_, err = db.SQL().Exec("CREATE TABLE unexpected (id INTEGER)")
	must(t, err)
	if err := verifySchema(t.Context(), db.SQL(), 4, false); cause.Of(err).Code != "backup_schema_invalid" {
		t.Fatal("strict verification missed snapshot drift after warmup")
	}
	if err := verifySchema(t.Context(), db.SQL(), 4, true); cause.Of(err).Code != "backup_schema_invalid" {
		t.Fatalf("snapshot schema change accepted after warmup: %v", err)
	}
}
