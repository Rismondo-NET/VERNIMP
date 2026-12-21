package store

import (
	"database/sql"
	"testing"
)

// Test-only bridge: the real audit package imports store. No live handles or
// mutable state are shared between callers.
func GuestViewerFixture(t *testing.T) (*DB, *DB, SplitCellDirectoryBinding, func(*testing.T, *sql.Tx)) {
	t.Helper()
	owner := cellDirectoryBinding("operator")
	cell, peer := cellMCPFixture(t, owner, false)
	platform := open(t)
	preparing := DatabaseRole{Role: "platform", Preparing: true}
	platformOK(t, SetDatabaseRole(t.Context(), platform.SQL(), DatabaseRole{Role: "combined"}, preparing))
	platformOK(t, SetDatabaseRole(t.Context(), platform.SQL(), preparing, DatabaseRole{Role: "platform"}))
	platformOK(t, CreateInstance(t.Context(), platform.SQL(), owner.PlatformInstanceID, T(1)))
	return cell, platform, missingCellIdentity(owner), func(t *testing.T, tx *sql.Tx) {
		t.Helper()
		checkCellDirectory(t, tx, owner, peer, false, 2)
		checkCellMCP(t, tx, owner, peer, false)
	}
}

func GuestViewerReader(t *testing.T, db *DB) *sql.Tx { return splitUsersReader(t, db) }

func GuestViewerCopies(t *testing.T, db *DB) func(*testing.T) *DB {
	image := takeSplitImage(t, inactiveFixture{}, db)
	return func(t *testing.T) *DB { return openStoreImage(t, image.data) }
}
