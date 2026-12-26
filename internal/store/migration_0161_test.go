package store

import (
	"strings"
	"testing"
)

// Release 0.1.49 ends at 160. It must not open a database that can hold a
// profile with names managed by Intune.
func TestMigration0161KeepsEarlierReleasesOut(t *testing.T) {
	t.Parallel()
	db := openReferenceAt(t, t.Context(), 160)
	defer db.Close()
	if _, err := installedVersions(t.Context(), db.SQL(), 160); err != nil {
		t.Fatal(err)
	}
	platformOK(t, db.migrate(t.Context()))
	if _, err := installedVersions(t.Context(), db.SQL(), 160); err == nil || !strings.Contains(err.Error(), "newer than this release") {
		t.Fatalf("release 0.1.49 opens the database: %v", err)
	}
}
