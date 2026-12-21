package splitrecovery

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	compactReservationFile    = "migration.compact-reserved"
	compactReservationPending = ".migration.compact-reserved.pending"
	compactReservationPurpose = "offline combined to split coordinator compact reservation v1"
	compactReceiptFile        = "migration.compact-receipt"
	compactReceiptPending     = ".migration.compact-receipt.pending"
	compactReceiptPurpose     = "offline combined to split coordinator compact receipt v1"
)

var (
	errCompactReservation = errors.New("offline compaction reservation unconfirmed; inspect the coordinator without repeating compaction")
	errCompactReceipt     = errors.New("offline compaction receipt unconfirmed; inspect the coordinator without repeating compaction")
)

// WriteCompactReservation consumes the one compaction slot after confirmed F.
// Only the invocation returning nil may begin the effect once, under continuous
// offline locks and independent progress and source checks. On any error stop:
// even a lost reply can leave a complete reservation. Never retry or replace it.
func WriteCompactReservation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) error {
	return compactReservation().check(ctx, dir, installation, w, true)
}

// CheckCompactReservation is inspection only. A reservation without a verified
// receipt means an unknown outcome, never permission to start or resume.
func CheckCompactReservation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness) error {
	return compactReservation().check(ctx, dir, installation, w, false)
}

// WriteCompactReceipt records the caller's independently verified result, not
// the effect itself. First verify the closed main file and F anchor, stable full
// hashes across fresh logical readback, sidecars and file identities under the
// same offline locks. Never infer success from a reservation or retry a write.
func WriteCompactReceipt(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, mainSHA256, anchorSHA256 [32]byte) error {
	return compactReceipt(mainSHA256, anchorSHA256).check(ctx, dir, installation, w, true)
}

// CheckCompactReceipt compares independently supplied complete file digests.
// It does not open either file, prove freshness or authorize any new effect.
func CheckCompactReceipt(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, mainSHA256, anchorSHA256 [32]byte) error {
	return compactReceipt(mainSHA256, anchorSHA256).check(ctx, dir, installation, w, false)
}

type compactPair struct {
	MainSHA256, AnchorSHA256 [32]byte
}

func compactReservation() forwardRecord {
	return forwardRecord{step: reserveCompact, failure: errCompactReservation}
}

func compactReceipt(main, anchor [32]byte) forwardRecord {
	return forwardRecord{step: finishCompact, failure: errCompactReceipt, cell: compactPair{main, anchor}}
}

func compactReservationBody(version uint32, confirmed [32]byte) ([]byte, error) {
	return json.Marshal(struct {
		Format             string
		KeyVersion         uint32
		ConfirmationSHA256 [32]byte
	}{"offline-split-compact-reservation-v1", version, confirmed})
}

func compactReceiptBody(version uint32, digest [32]byte, cell compactPair) ([]byte, error) {
	return json.Marshal(struct {
		Format            string
		KeyVersion        uint32
		ReservationSHA256 [32]byte
		compactPair
	}{"offline-split-compact-receipt-v1", version, digest, cell})
}
