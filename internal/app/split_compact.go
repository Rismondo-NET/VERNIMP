package app

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The coordinator retains both offline locks, the verified flip and the
// original file identities. Only the successful new reservation writer may
// compact. On any failure preserve the files for inspection and never retry.
func (a splitBackupAttempt) compactOriginal(ctx context.Context, dir string, w splitrecovery.FlipWitness, original os.FileInfo, anchor *splitAnchorPin) (splitClosedSource, error) {
	var zero splitClosedSource
	base := filepath.Dir(a.path)
	stage := filepath.Join(base, splitStageDir, "platform.db")
	i := w.Ref.Prepared.Intent
	if ctx == nil || ctx.Err() != nil || a.keys == nil || a.keys.Vault == nil || a.ref != i.IntentRef ||
		original == nil || anchor == nil || anchor.file == nil || !filepath.IsAbs(a.path) || filepath.Clean(a.path) != a.path ||
		sha256.Sum256([]byte(a.path)) != w.Ref.OriginalPathSHA256 || sha256.Sum256([]byte(stage)) != w.Ref.StagedPathSHA256 ||
		!splitCanonicalVacant(base) || anchor.seq != w.FlipHead.Seq || anchor.hash != w.FlipHead.Hash {
		return zero, errSplitClosed
	}
	key := a.keys.Vault
	got, err := splitrecovery.ReadFlipWitness(ctx, a.dir, key, w.Ref)
	if err != nil || got != w || splitrecovery.CheckFlipConfirmation(ctx, dir, key, w) != nil {
		return zero, errSplitClosed
	}
	staged, err := os.Lstat(stage)
	if err != nil || !staged.Mode().IsRegular() || os.SameFile(staged, original) {
		return zero, errSplitClosed
	}
	ledger, ok := pinSplitLedger(a.path)
	if !ok {
		return zero, errSplitClosed
	}
	intact := func() bool {
		for path, want := range map[string]os.FileInfo{a.path: original, stage: staged, a.path + ".audit-anchor": anchor.file} {
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || !os.SameFile(want, info) {
				return false
			}
		}
		if platform, ok := splitLedgerFile(stage); !ok || platform != nil {
			return false
		}
		return ledger.same(a.path) && ctx.Err() == nil && splitCanonicalVacant(base)
	}
	if !intact() || a.checkCompactSources(ctx, stage, w, anchor, false) != nil || !intact() {
		return zero, errSplitClosed
	}
	if err := splitrecovery.WriteCompactReservation(ctx, dir, key, w); err != nil {
		return zero, err
	}
	if splitrecovery.CheckCompactReservation(ctx, dir, key, w) != nil || !intact() {
		return zero, errSplitClosed
	}
	writer, err := store.OpenExisting(ctx, a.path)
	if err != nil {
		return zero, err
	}
	role := store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}
	if !intact() {
		return zero, errors.Join(errSplitClosed, writer.Close())
	}
	err = store.CompactSplitCell(ctx, writer, role, i.CellInstanceID, i.AttemptID, i.ApprovalID)
	if err := errors.Join(err, writer.Close()); err != nil {
		return zero, err
	}
	before, err := splitClosedPair(a.path, original, anchor)
	if err != nil || !intact() || a.checkCompactSources(ctx, stage, w, anchor, true) != nil {
		return zero, errSplitClosed
	}
	source := splitClosedSource{original, anchor, before}
	if !intact() || !source.matches(a.path) {
		return zero, errSplitClosed
	}
	if err := splitrecovery.WriteCompactReceipt(ctx, dir, key, w, before[0], before[1]); err != nil {
		return zero, err
	}
	if splitrecovery.CheckCompactReceipt(ctx, dir, key, w, before[0], before[1]) != nil || !intact() || !source.matches(a.path) {
		return zero, errSplitClosed
	}
	return source, nil
}

func (a splitBackupAttempt) checkCompactSources(ctx context.Context, stage string, w splitrecovery.FlipWitness, anchor *splitAnchorPin, compacted bool) (err error) {
	p := w.Ref.Prepared
	i := p.Intent
	role := store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}
	db, err := store.OpenReadOnly(ctx, a.path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	platform, err := store.OpenReadOnly(ctx, stage)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, platform.Close()) }()
	return db.Tx(ctx, func(tx *sql.Tx) error {
		pin, err := pinSplitAnchor(ctx, tx, a.path)
		if err != nil || !os.SameFile(anchor.file, pin.file) || !anchor.same(pin) ||
			pin.seq != w.FlipHead.Seq || pin.hash != w.FlipHead.Hash || backup.VerifyCurrentSchema(ctx, tx) != nil {
			return errSplitClosed
		}
		mac, err := splitrecovery.CellInventoryMAC(ctx, tx, a.keys.Vault, p)
		if err != nil || !hmac.Equal(mac[:], w.CellInventoryMAC[:]) {
			return errSplitClosed
		}
		if compacted {
			if err := store.CheckSplitCompact(ctx, tx, role, i.CellInstanceID, i.AttemptID, i.ApprovalID); err != nil {
				return err
			}
		} else if err := store.CheckSplitInactive(ctx, tx, role, i.InstallationID, i.AttemptID, i.ApprovalID); err != nil {
			return err
		}
		return platform.Tx(ctx, func(target *sql.Tx) error {
			q, err := splitrecovery.PlatformInventoryMAC(ctx, target, a.keys.Vault, p)
			if err != nil || !ownsPlatformTx(ctx, target, stage) || !hmac.Equal(q[:], w.PlatformInventoryMAC[:]) {
				return errSplitClosed
			}
			ring, err := a.keys.LoadPreparedTenantVault(ctx, target, i.TenantID, p.CellEnvelopeSHA256)
			if err != nil {
				return err
			}
			defer ring.Zero()
			return checkRetainedSplitDigest(ctx, tx, ring, w.RetainedCount, w.RetainedSHA256)
		})
	})
}
