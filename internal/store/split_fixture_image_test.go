package store

import (
	"os"
	"testing"
)

// One parent test owns the image. Keep only the IDs and the physical bytes of
// one committed file, not the paired DB, vaults, readers or a testing context.
// These copies are for structural checks only: never flip or rewrap a copy.
type splitFixtureImage struct {
	installation, attempt, approval, cell string
	data                                  []byte
}

// The builder has already rolled back the readers for F and C. Release the
// platform reader for Q and A before checkpointing. No VACUUM: in particular
// the freelist of the flipped cell must survive unchanged.
func splitPlatformImage(t *testing.T, f inactiveFixture) splitFixtureImage {
	t.Helper()
	platformOK(t, f.platform.Rollback())
	platformOK(t, f.source.Rollback())
	return takeSplitImage(t, f, f.staged)
}

func takeSplitImage(t *testing.T, f inactiveFixture, db *DB) splitFixtureImage {
	t.Helper()
	var result [3]int
	platformOK(t, db.SQL().QueryRowContext(t.Context(), `PRAGMA main.wal_checkpoint(TRUNCATE)`).Scan(&result[0], &result[1], &result[2]))
	if result != [3]int{} {
		t.Fatal("incomplete split fixture checkpoint")
	}
	platformOK(t, db.Close())
	if compactExitWAL(t, db.Path()) > 0 {
		t.Fatal("split fixture still has WAL data")
	}
	data, err := os.ReadFile(db.Path())
	platformOK(t, err)
	return splitFixtureImage{f.installation, f.attempt, f.approval, f.cell, data}
}

func (img splitFixtureImage) identities() inactiveFixture {
	f := inactiveFixture{attempt: img.attempt, approval: img.approval, cell: img.cell}
	f.installation = img.installation
	return f
}

func (img splitFixtureImage) openPlatform(t *testing.T) inactiveFixture {
	t.Helper()
	f := img.identities()
	f.staged = openStoreImage(t, img.data)
	return f
}

func (img splitFixtureImage) openCell(t *testing.T) inactiveFixture {
	t.Helper()
	f := img.identities()
	f.db = openStoreImage(t, img.data)
	return f
}

func TestSplitFixturePlatformIsolation(t *testing.T) {
	seed := newInactiveFixture(t)
	audit := trialAudit(t, seed.platform)
	img := splitPlatformImage(t, seed)
	left, right := img.openPlatform(t), img.openPlatform(t)
	if left.staged.Path() == right.staged.Path() || left.staged.SQL() == right.staged.SQL() {
		t.Fatal("shared platform fixture")
	}
	tx := inventoryTx(t, left.staged.SQL())
	platformOK(t, finishPlatformFixture(t.Context(), tx, left))
	left.activationEvent().appendTo(t, tx)
	platformOK(t, tx.Commit())
	left.checkActive(t, splitUsersReader(t, left.staged), nil)
	fresh := splitUsersReader(t, right.staged)
	right.checkPublishSource(t, fresh, nil)
	if trialAudit(t, fresh) != audit {
		t.Fatal("changed audit in another platform copy")
	}
}

func TestSplitFixtureImageIsolation(t *testing.T) {
	seed := compactCellFixture(t)
	reader, closeReader := trialReader(t, seed.db.Path())
	audit := trialAudit(t, reader)
	seed.checkCompact(t, reader, nil)
	closeReader()
	img := takeSplitImage(t, seed, seed.db)
	left, right := completionFor(img.openCell(t)), completionFor(img.openCell(t))
	if left.db.Path() == right.db.Path() || left.db.SQL() == right.db.SQL() {
		t.Fatal("shared split fixture")
	}
	tx := left.finish(t)
	left.appendCompletion(t, tx, nil)
	platformOK(t, tx.Commit())
	checkCompleted(t, splitUsersReader(t, left.db), left.terminal, left.tag, nil)
	left.tag[0]++
	if right.tag[0] != 4 {
		t.Fatal("shared completion tag")
	}
	for _, f := range []inactiveFixture{right.inactiveFixture, img.openCell(t)} {
		fresh := splitUsersReader(t, f.db)
		f.check(t, fresh, f.tenant(), nil)
		f.checkCompact(t, fresh, nil)
		if trialAudit(t, fresh) != audit {
			t.Fatal("changed audit in another copy")
		}
	}
}
