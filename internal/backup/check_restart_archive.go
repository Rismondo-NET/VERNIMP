package backup

import (
	"context"
	"crypto/sha256"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// CheckRestartArchive rechecks only the historical Combined backup at H after
// coordinator loss. Under exclusive offline locks, supply the original binding
// and all three digests from an independently authenticated reference. The path
// digest covers the absolute native archive path, both file digests include
// their trailers. Only the disposable rehearsal copy is restored. This neither
// observes the current source nor proves publication history, commit or progress.
func CheckRestartArchive(ctx context.Context, opt CombinedReceiptOptions, pathSHA256, receiptSHA256, archiveSHA256 [32]byte) error {
	if ctx == nil {
		return errCombinedReceipt
	}
	refuse := func() error { return receiptResult(ctx, errCombinedReceipt) }
	if ctx.Err() != nil || !opt.valid() || pathSHA256 == ([32]byte{}) || receiptSHA256 == ([32]byte{}) || archiveSHA256 == ([32]byte{}) ||
		pathSHA256 == receiptSHA256 || pathSHA256 == archiveSHA256 || receiptSHA256 == archiveSHA256 {
		return refuse()
	}
	pair := opt.pinCombinedPair()
	if pair == nil || sha256.Sum256([]byte(pair.evidence.ArchivePath)) != pathSHA256 ||
		pair.evidence.ReceiptSHA256 != receiptSHA256 || pair.evidence.ArchiveSHA256 != archiveSHA256 {
		return refuse()
	}
	// The pin authenticates the published digest, not the bytes now on disk.
	version, err := store.LatestSchemaVersion()
	if err != nil || pair.publication.checkArchive(ctx, version) != nil || !pair.unchanged() {
		return refuse()
	}
	b := opt.Expected
	if RehearseCombined(ctx, RehearseCombinedOptions{From: pair.evidence.ArchivePath, InstanceID: b.InstanceID,
		ServerVersion: b.ServerVersion, ChainHead: b.ChainHead, ArchiveSHA256: pair.publication.ArchiveSHA256,
		Installation: opt.Installation, Clock: opt.Clock}) != nil || !pair.confirm(ctx) {
		return refuse()
	}
	return ctx.Err()
}
