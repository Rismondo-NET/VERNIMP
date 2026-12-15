package backup

import (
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
