package app

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func testPlatformCopy(t *testing.T, a splitBackupAttempt, src string, w splitrecovery.FlipWitness, dir string, compact splitClosedSource, crash splitCrashPoint) {
	t.Helper()
	ctx := t.Context()
	p := w.Ref.Prepared
	verify := func(path string) splitAnchorPin {
		db, err := store.OpenReadOnly(ctx, path)
		splitCheck(t, err)
		var anchor splitAnchorPin
		err = db.Tx(ctx, func(tx *sql.Tx) error {
			snap := inspectSplitDatabase(ctx, tx, path, a.keys)
			if !snap.Verified || snap.InstanceID != p.Intent.InstallationID || snap.Role != (store.DatabaseRole{Role: "platform", Preparing: true}) || snap.SchemaVersion != w.Ref.Plan.SchemaVersion {
				return errors.New("unexpected preparing platform")
			}
			i := p.Intent
			if err := store.CheckSplitPublishSource(ctx, tx, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID); err != nil {
				return err
			}
			mac, err := splitrecovery.PlatformInventoryMAC(ctx, tx, a.keys.Vault, p)
			if err != nil || !hmac.Equal(mac[:], w.PlatformInventoryMAC[:]) {
				return errors.New("copy inventory mismatch")
			}
			anchor, err = pinSplitAnchor(ctx, tx, path)
			if err != nil || anchor.seq != p.PlatformHead.Seq || anchor.hash != p.PlatformHead.Hash {
				return errAnchorRefused
			}
			return nil
		})
		if err == nil {
			err = verifySplitPlatformPairs(ctx, db, a.keys)
		}
		splitCheck(t, errors.Join(err, db.Close()))
		return anchor
	}
	stage := verify(src)
	main, err := os.Lstat(src)
	splitCheck(t, err)
	pair, err := splitClosedPair(src, main, &stage)
	splitCheck(t, err)
	dst := filepath.Join(t.TempDir(), "platform.db")
	lock, err := instancelock.AcquireOffline(dst+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, lock.Release()) }()
	splitCheck(t, copySplitFile(src+".audit-anchor", dst+".audit-anchor", stage.file, pair[1]))
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("partial set has a database")
	}
	splitCheck(t, copySplitFile(src, dst, main, pair[0]))
	if err := copySplitFile(src, dst, main, pair[0]); !errors.Is(err, os.ErrExist) {
		t.Fatal("destination not exclusive")
	}
	copied := verify(dst)
	copyInfo, err := os.Lstat(dst)
	splitCheck(t, err)
	got, err := splitClosedPair(dst, copyInfo, &copied)
	splitCheck(t, err)
	if got != pair || !splitCanonicalVacant(filepath.Dir(a.path)) {
		t.Fatal("isolated copy changed bytes or published platform")
	}

	// A distinct publication in the synthetic installation only, still preparing.
	base := filepath.Dir(a.path)
	canonical := filepath.Join(base, "platform.db")
	if sha256.Sum256([]byte(canonical)) != w.Ref.PlatformPathSHA256 || sha256.Sum256([]byte(src)) != w.Ref.StagedPathSHA256 || sha256.Sum256([]byte(a.path)) != w.Ref.OriginalPathSHA256 {
		t.Fatal("publication path mismatch")
	}
	readCompact := func() [2][32]byte {
		t.Helper()
		if !compact.matches(a.path) {
			t.Fatal("compacted source changed")
		}
		splitCheck(t, splitrecovery.CheckCompactReceipt(ctx, dir, a.keys.Vault, w, compact.pair[0], compact.pair[1]))
		return compact.pair
	}
	cell := readCompact()
	prepared := splitClosedSource{main, &stage, pair}
	refuse := func(c, q splitClosedSource) {
		t.Helper()
		lock, err := a.publishSplitPlatform(ctx, dir, w, c, q)
		if lock != nil || err == nil || !splitCanonicalVacant(base) {
			_ = lock.release()
			t.Fatal("invalid source reserved or published a platform")
		}
	}
	wrong := compact
	wrong.pair[1][0] ^= 1
	refuse(wrong, prepared)
	wrong = prepared
	wrong.pair[0][0] ^= 1
	refuse(compact, wrong)
	wrong = prepared
	wrong.main = copyInfo // byte-identical, physically different
	refuse(compact, wrong)
	publication, err := a.publishSplitPlatform(ctx, dir, w, compact, prepared)
	splitCheck(t, err)
	defer func() { splitCheck(t, publication.release()) }()
	if other, err := a.publishSplitPlatform(ctx, dir, w, compact, prepared); other != nil || err == nil {
		_ = other.release()
		t.Fatal("copy repeated")
	}
	if splitrecovery.CheckPublishReceipt(ctx, dir, a.keys.Vault, w, cell[0], cell[1], pair[0], pair[1]) == nil {
		t.Fatal("copy without independent readback accepted")
	}
	splitCheck(t, splitClosedSidecars(canonical))
	published := verify(canonical)
	publishedMain, err := os.Lstat(canonical)
	splitCheck(t, err)
	actual, err := splitClosedPair(canonical, publishedMain, &published)
	splitCheck(t, err)
	unchanged, err := splitClosedPair(src, main, &stage)
	splitCheck(t, err)
	if actual != pair || unchanged != pair || readCompact() != cell {
		t.Fatal("publication drift")
	}
	confirmed, err := publication.confirm(ctx)
	splitCheck(t, err)
	if confirmed.pair != actual || !os.SameFile(confirmed.main, publishedMain) || !os.SameFile(confirmed.anchor.file, published.file) {
		t.Fatal("publication readback differed from independent reader")
	}
	if _, err := publication.confirm(ctx); err == nil {
		t.Fatal("publication confirmation reused")
	}
	splitCheck(t, splitrecovery.CheckPublishReceipt(ctx, dir, a.keys.Vault, w, cell[0], cell[1], actual[0], actual[1]))
	testPlatformRollback(t, a, canonical, w)
	fresh, err := splitClosedPair(canonical, publishedMain, &published)
	splitCheck(t, err)
	if fresh != actual {
		t.Fatal("activation rehearsal changed published bytes")
	}
	cell = readCompact()
	splitCheck(t, splitrecovery.CheckPublishReceipt(ctx, dir, a.keys.Vault, w, cell[0], cell[1], fresh[0], fresh[1]))
	pub := splitPublishedTest{path: canonical, dir: dir, main: publishedMain, anchor: published, cell: cell, platform: fresh, crash: crash}
	if crash.Point == "lostAck" {
		copyOfPublication := *publication
		stop := errors.New("supervisor did not acknowledge")
		var expected splitStartExpectation
		ack := func(first splitStartExpectation) error {
			if expected != (splitStartExpectation{}) {
				t.Fatal("retried after refusal")
			}
			expected = first
			return stop
		}
		if !errors.Is(publication.finish(ctx, ack), stop) || expected.Plan != w.Ref.Digest ||
			copyOfPublication.finish(ctx, ack) == nil || readCompact() != cell {
			t.Fatal("supervisor refusal did not stop completion")
		}
		for path, want := range map[string]audit.Head{canonical: expected.Platform, a.path: w.FlipHead} {
			reader, err := store.OpenReadOnly(ctx, path)
			splitCheck(t, err)
			err = reader.Tx(ctx, func(tx *sql.Tx) error {
				h, err := splitSnapshotHead(ctx, tx)
				if err != nil || h != want || audit.CheckSnapshot(ctx, tx, want.Seq, want.Hash) != nil {
					return errors.New("unexpected head after lost acknowledgement")
				}
				pin, err := pinSplitAnchor(ctx, tx, path)
				if err != nil || pin.seq != want.Seq || pin.hash != want.Hash {
					return errAnchorRefused
				}
				return nil
			})
			splitCheck(t, errors.Join(err, reader.Close()))
		}
		pub.freshReader(t, a, w.Ref, splitrecovery.Blocked)
		return
	}

	pub.activate(t, a, w, readCompact)
	if crash.Point == "beforeA" {
		return
	}
	pub.complete(t, a, w, readCompact, compact.anchor)
}
