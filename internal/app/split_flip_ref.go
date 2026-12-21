package app

import (
	"crypto/sha256"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Assemble only from the locked, verified pre-flip snapshots and publication
// readbacks. This is not a substitute for the independent recovery coordinator.
func (a splitBackupAttempt) flipRef(progress splitProgress, p splitrecovery.Prepared, evidence backup.CombinedEvidence, keyPath string, keyDigest [32]byte) (splitrecovery.FlipRef, error) {
	var invalid splitrecovery.FlipRef
	spent := progress.order.Spent
	if p.Intent != progress.order.Intent || p.Intent.IntentRef != a.ref || progress.phase.Phase != "staging_started" || progress.phase.Revision != 3 ||
		spent.Plan.CheckIntent(p.Intent, spent.Digest, p.Intent.ChainHead) != nil || filepath.Dir(evidence.ArchivePath) != filepath.Join(a.dir, "backup") ||
		filepath.Base(keyPath) != "cell.key" || keyDigest == ([32]byte{}) || progress.orderSHA256 == ([32]byte{}) ||
		evidence.ReceiptSHA256 == ([32]byte{}) || evidence.ArchiveSHA256 == ([32]byte{}) {
		return invalid, tenancy.ErrUnavailable
	}
	base := filepath.Dir(a.path)
	paths := [...]string{a.path, filepath.Join(base, splitStageDir, "platform.db"), filepath.Join(base, "platform.db"), evidence.ArchivePath, keyPath}
	var sums [len(paths)][32]byte
	for n, path := range paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return invalid, tenancy.ErrUnavailable
		}
		sums[n] = sha256.Sum256([]byte(path))
	}
	return splitrecovery.FlipRef{Plan: spent.Plan, Digest: spent.Digest, Prepared: p, OrderSHA256: progress.orderSHA256,
		OriginalPathSHA256: sums[0], StagedPathSHA256: sums[1], PlatformPathSHA256: sums[2], ArchivePathSHA256: sums[3], RedundantKeyPathSHA256: sums[4],
		ReceiptSHA256: evidence.ReceiptSHA256, ArchiveSHA256: evidence.ArchiveSHA256, RedundantKeySHA256: keyDigest}, nil
}
