package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type splitClosedSource struct {
	main   os.FileInfo
	anchor *splitAnchorPin
	pair   [2][32]byte
}

func (s splitClosedSource) matches(path string) bool {
	got, err := splitClosedPair(path, s.main, s.anchor)
	return err == nil && got == s.pair
}

// The coordinator holds the original and stage locks and supplies the verified
// compacted cell and staged platform. Only a new reservation may copy. Keep
// partial files on any failure. A successful copy still requires independent
// database and anchor readback before recording the receipt or activating.
func (a splitBackupAttempt) publishSplitPlatform(ctx context.Context, dir string, w splitrecovery.FlipWitness, cell, stage splitClosedSource) (*splitPublication, error) {
	base := filepath.Dir(a.path)
	src := filepath.Join(base, splitStageDir, "platform.db")
	dst := filepath.Join(base, "platform.db")
	if ctx == nil || ctx.Err() != nil || a.keys == nil || a.keys.Vault == nil ||
		!filepath.IsAbs(a.path) || filepath.Clean(a.path) != a.path || a.ref != w.Ref.Prepared.Intent.IntentRef ||
		sha256.Sum256([]byte(a.path)) != w.Ref.OriginalPathSHA256 || sha256.Sum256([]byte(src)) != w.Ref.StagedPathSHA256 ||
		sha256.Sum256([]byte(dst)) != w.Ref.PlatformPathSHA256 || !splitCanonicalVacant(base) ||
		!cell.matches(a.path) || !stage.matches(src) || os.SameFile(cell.main, stage.main) ||
		cell.anchor.seq != w.FlipHead.Seq || cell.anchor.hash != w.FlipHead.Hash ||
		stage.anchor.seq != w.Ref.Prepared.PlatformHead.Seq || stage.anchor.hash != w.Ref.Prepared.PlatformHead.Hash {
		return nil, errSplitClosed
	}
	key := a.keys.Vault
	got, err := splitrecovery.ReadFlipWitness(ctx, a.dir, key, w.Ref)
	if err != nil || got != w || splitrecovery.CheckCompactReceipt(ctx, dir, key, w, cell.pair[0], cell.pair[1]) != nil {
		return nil, errSplitClosed
	}
	staged, err := a.readPreparing(ctx, w, false)
	if err != nil || staged.pair != stage.pair || !stage.matches(src) || !cell.matches(a.path) || !splitCanonicalVacant(base) {
		return nil, errSplitClosed
	}
	c, q := cell.pair, stage.pair
	if err := splitrecovery.WritePublishReservation(ctx, dir, key, w, c[0], c[1], q[0], q[1]); err != nil {
		return nil, err
	}
	if splitrecovery.CheckPublishReservation(ctx, dir, key, w, c[0], c[1], q[0], q[1]) != nil || !splitCanonicalVacant(base) {
		return nil, errSplitClosed
	}
	var created os.FileInfo
	lock, err := instancelock.AcquireOffline(dst+".lock", func(file *os.File) error {
		info, err := file.Stat()
		created = info
		return err
	})
	if err != nil {
		return nil, err
	}
	owned := func() bool {
		info, err := os.Lstat(dst + ".lock")
		return err == nil && created != nil && os.SameFile(created, info) && ctx.Err() == nil
	}
	confirm := func() error {
		if !owned() || !cell.matches(a.path) {
			return errSplitClosed
		}
		return splitrecovery.CheckPublishReservation(ctx, dir, key, w, c[0], c[1], q[0], q[1])
	}
	if err := stage.copyTo(src, dst, confirm); err != nil {
		return nil, errors.Join(err, lock.Release())
	}
	if runtime.GOOS != "windows" {
		folder, err := os.Open(base)
		if err != nil {
			return nil, errors.Join(err, lock.Release())
		}
		if err := errors.Join(folder.Sync(), folder.Close()); err != nil {
			return nil, errors.Join(err, lock.Release())
		}
	}
	if !owned() || !splitSidecarsVacant(dst) || !cell.matches(a.path) || !stage.matches(src) {
		return nil, errors.Join(errSplitClosed, lock.Release())
	}
	main, err := os.Lstat(dst)
	if err != nil || !main.Mode().IsRegular() || os.SameFile(main, stage.main) || os.SameFile(main, cell.main) {
		return nil, errors.Join(errSplitClosed, lock.Release())
	}
	return &splitPublication{lock: lock, attempt: a, dir: dir, witness: w, cell: cell, stage: stage, main: main, lockFile: created}, nil
}

// Only the coordinator holding the fresh copy and its lock can acknowledge
// publication. A receipt permits inspection, never another copy or activation.
type splitPublication struct {
	lock           *instancelock.Lock
	attempt        splitBackupAttempt
	dir            string
	witness        splitrecovery.FlipWitness
	cell, stage    splitClosedSource
	main, lockFile os.FileInfo
	consumed       bool
	ready          *splitFinish
}

func (p *splitPublication) release() error {
	if p == nil {
		return nil
	}
	p.consumed = true
	if p.ready != nil {
		p.ready.used.Store(true)
	}
	return p.lock.Release()
}

func (p *splitPublication) confirm(ctx context.Context) (splitClosedSource, error) {
	var zero splitClosedSource
	if p == nil || p.lock == nil || p.consumed || ctx == nil || ctx.Err() != nil {
		return zero, errSplitClosed
	}
	p.consumed = true
	a, w := p.attempt, p.witness
	base := filepath.Dir(a.path)
	dst := filepath.Join(base, "platform.db")
	unchanged := func() bool {
		lock, err := os.Lstat(dst + ".lock")
		if err != nil || !os.SameFile(p.lockFile, lock) || ctx.Err() != nil {
			return false
		}
		main, err := os.Lstat(dst)
		return err == nil && os.SameFile(p.main, main) && p.cell.matches(a.path) &&
			p.stage.matches(filepath.Join(base, splitStageDir, "platform.db"))
	}
	c, q, key := p.cell.pair, p.stage.pair, a.keys.Vault
	if !unchanged() || splitrecovery.CheckPublishReservation(ctx, p.dir, key, w, c[0], c[1], q[0], q[1]) != nil {
		return zero, errSplitClosed
	}
	result, err := a.readPreparing(ctx, w, true)
	if err != nil || result.pair != q || os.SameFile(result.anchor.file, p.stage.anchor.file) ||
		!unchanged() || !result.matches(dst) {
		return zero, errSplitClosed
	}
	if err := splitrecovery.WritePublishReceipt(ctx, p.dir, key, w, c[0], c[1], q[0], q[1]); err != nil {
		return zero, err
	}
	if splitrecovery.CheckPublishReceipt(ctx, p.dir, key, w, c[0], c[1], q[0], q[1]) != nil ||
		!unchanged() || !result.matches(dst) {
		return zero, errSplitClosed
	}
	p.ready = &splitFinish{platform: result}
	return result, nil
}

type splitFinish struct {
	platform splitClosedSource
	used     atomic.Bool
}

// Reopen only the two known locations under their respective offline locks.
// Check the logical snapshot and keys, then hash the same closed file pair.
func (a splitBackupAttempt) readPreparing(ctx context.Context, w splitrecovery.FlipWitness, canonical bool) (splitClosedSource, error) {
	var zero splitClosedSource
	base := filepath.Dir(a.path)
	path, expected := filepath.Join(base, splitStageDir, "platform.db"), w.Ref.StagedPathSHA256
	if canonical {
		path, expected = filepath.Join(base, "platform.db"), w.Ref.PlatformPathSHA256
	}
	main, err := os.Lstat(path)
	if err != nil || !main.Mode().IsRegular() || sha256.Sum256([]byte(path)) != expected || splitClosedSidecars(path) != nil {
		return zero, errSplitClosed
	}
	db, err := store.OpenReadOnly(ctx, path)
	if err != nil {
		return zero, err
	}
	var anchor splitAnchorPin
	p, i := w.Ref.Prepared, w.Ref.Prepared.Intent
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		snap := inspectSplitDatabase(ctx, tx, path, a.keys)
		if !snap.Verified || snap.InstanceID != i.InstallationID || snap.Role != (store.DatabaseRole{Role: "platform", Preparing: true}) || snap.SchemaVersion != w.Ref.Plan.SchemaVersion {
			return errSplitClosed
		}
		if err := store.CheckSplitPublishSource(ctx, tx, i.InstallationID, i.AttemptID, i.ApprovalID, i.TenantID, i.AdminID); err != nil {
			return err
		}
		mac, err := splitrecovery.PlatformInventoryMAC(ctx, tx, a.keys.Vault, p)
		if err != nil || !hmac.Equal(mac[:], w.PlatformInventoryMAC[:]) {
			return errSplitClosed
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
	if err := errors.Join(err, db.Close(), ctx.Err()); err != nil {
		return zero, err
	}
	pair, err := splitClosedPair(path, main, &anchor)
	if err != nil {
		return zero, err
	}
	return splitClosedSource{main, &anchor, pair}, nil
}

// Reconfirm the reservation between files. Stop at the first uncertain
// outcome and leave the partial set in place for offline inspection.
func (s splitClosedSource) copyTo(src, dst string, confirm func() error) error {
	if confirm == nil || !splitCopyVacant(dst) || !s.matches(src) {
		return errSplitClosed
	}
	if err := confirm(); err != nil {
		return err
	}
	if err := copySplitFile(src+".audit-anchor", dst+".audit-anchor", s.anchor.file, s.pair[1]); err != nil {
		return err
	}
	anchor, err := os.Lstat(dst + ".audit-anchor")
	if err != nil {
		return errSplitClosed
	}
	if err := confirm(); err != nil {
		return err
	}
	current := func() bool {
		got, err := splitClosedHash(dst+".audit-anchor", anchor)
		return err == nil && got == s.pair[1] && s.matches(src)
	}
	if !splitCopyVacant(dst) || !current() {
		return errSplitClosed
	}
	if err := copySplitFile(src, dst, s.main, s.pair[0]); err != nil {
		return err
	}
	if !current() || !splitSidecarsVacant(dst) {
		return errSplitClosed
	}
	return nil
}

// The lock and then the anchor are created before the database. Refuse even
// empty SQLite sidecars or an erasure ledger at a previously vacant target.
func splitCopyVacant(dst string) bool {
	_, err := os.Lstat(dst)
	return errors.Is(err, os.ErrNotExist) && splitSidecarsVacant(dst)
}

func splitSidecarsVacant(dst string) bool {
	for _, suffix := range []string{"-wal", "-shm", "-journal", ".erasures"} {
		if _, err := os.Lstat(dst + suffix); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func splitClosedPair(path string, original os.FileInfo, anchor *splitAnchorPin) ([2][32]byte, error) {
	var zero [2][32]byte
	if anchor == nil || splitClosedSidecars(path) != nil {
		return zero, errSplitClosed
	}
	main, err := splitClosedHash(path, original)
	if err != nil {
		return zero, err
	}
	external, err := splitClosedHash(path+".audit-anchor", anchor.file)
	if err != nil || external != anchor.digest || splitClosedSidecars(path) != nil {
		return zero, errSplitClosed
	}
	return [2][32]byte{main, external}, nil
}

func copySplitFile(src, dst string, info os.FileInfo, want [32]byte) error {
	if got, err := splitClosedHash(src, info); err != nil || got != want {
		return errSplitClosed
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	actual, err := in.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(actual, info) || actual.Size() != info.Size() || actual.Size() <= 0 {
		return errors.Join(errSplitClosed, in.Close())
	}
	if !splitSpaceFor(filepath.Dir(dst), actual.Size()) {
		return errors.Join(errSplitClosed, in.Close())
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.Join(err, in.Close())
	}
	target, statErr := out.Stat()
	n, copyErr := io.Copy(out, io.LimitReader(in, actual.Size()+1))
	if err := errors.Join(statErr, copyErr, out.Sync(), out.Close(), in.Close()); err != nil {
		return err
	}
	if n != info.Size() || os.SameFile(info, target) {
		return errSplitClosed
	}
	dstHash, err := splitClosedHash(dst, target)
	if err != nil || dstHash != want {
		return errSplitClosed
	}
	srcHash, err := splitClosedHash(src, info)
	if err != nil || srcHash != want {
		return errSplitClosed
	}
	return nil
}
