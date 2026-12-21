package splitrecovery

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	publishReservationFile    = "migration.publish-reserved"
	publishReservationPending = ".migration.publish-reserved.pending"
	publishReservationPurpose = "offline combined to split coordinator publish reservation v1"
	publishReceiptFile        = "migration.publish-receipt"
	publishReceiptPending     = ".migration.publish-receipt.pending"
	publishReceiptPurpose     = "offline combined to split coordinator publish receipt v1"
)

var (
	errPublishReservation = errors.New("offline platform publication reservation unconfirmed; inspect the coordinator without repeating the copy")
	errPublishReceipt     = errors.New("offline platform publication receipt unconfirmed; inspect the coordinator without repeating the copy")
)

// WritePublishReservation binds the compacted cell and the closed, verified
// staged Q pair before any destination effect. Under continuous offline locks
// first check the actual paths against w, source identities and vacant target.
// Only the successful new writer may begin one copy. Never retry on error.
func WritePublishReservation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, cellMain, cellAnchor, platformMain, platformAnchor [32]byte) error {
	return publishReservation(cellMain, cellAnchor, platformMain, platformAnchor).check(ctx, dir, installation, w, true)
}

// CheckPublishReservation inspects an existing reservation. It neither proves
// that the target is complete nor permits starting or resuming a copy.
func CheckPublishReservation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, cellMain, cellAnchor, platformMain, platformAnchor [32]byte) error {
	return publishReservation(cellMain, cellAnchor, platformMain, platformAnchor).check(ctx, dir, installation, w, false)
}

// WritePublishReceipt records an independently verified canonical Q copy. Supply
// full hashes of the unchanged cell and the closed destination after verifying
// distinct file identities, unchanged stage, sidecars, Q inventory and anchor.
// The destination bytes must match the reserved source. This does not activate Q.
func WritePublishReceipt(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, cellMain, cellAnchor, platformMain, platformAnchor [32]byte) error {
	return publishReceipt(cellMain, cellAnchor, platformMain, platformAnchor).check(ctx, dir, installation, w, true)
}

// CheckPublishReceipt compares the caller's independent observations with the
// whole authenticated chain. It opens no database or anchor and grants no retry.
func CheckPublishReceipt(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, cellMain, cellAnchor, platformMain, platformAnchor [32]byte) error {
	return publishReceipt(cellMain, cellAnchor, platformMain, platformAnchor).check(ctx, dir, installation, w, false)
}

func publishReservation(cellMain, cellAnchor, platformMain, platformAnchor [32]byte) forwardRecord {
	return forwardRecord{step: reservePublish, failure: errPublishReservation,
		cell: compactPair{cellMain, cellAnchor}, platform: compactPair{platformMain, platformAnchor}}
}

func publishReceipt(cellMain, cellAnchor, platformMain, platformAnchor [32]byte) forwardRecord {
	return forwardRecord{step: finishPublish, failure: errPublishReceipt,
		cell: compactPair{cellMain, cellAnchor}, platform: compactPair{platformMain, platformAnchor}}
}

// The compact receipt already commits to the entire witness and both cell
// hashes. Name the source and destination roles explicitly in the copy contract.
func (c forwardRecord) publishReservationBody(version uint32, compact [32]byte, ref FlipRef) ([]byte, error) {
	return json.Marshal(struct {
		Format               string
		KeyVersion           uint32
		CompactReceiptSHA256 [32]byte
		OriginalPathSHA256   [32]byte
		StagedPathSHA256     [32]byte
		PlatformPathSHA256   [32]byte
		CellMainSHA256       [32]byte
		CellAnchorSHA256     [32]byte
		PlatformMainSHA256   [32]byte
		PlatformAnchorSHA256 [32]byte
	}{"offline-split-publish-reservation-v1", version, compact,
		ref.OriginalPathSHA256, ref.StagedPathSHA256, ref.PlatformPathSHA256,
		c.cell.MainSHA256, c.cell.AnchorSHA256, c.platform.MainSHA256, c.platform.AnchorSHA256})
}

// The complete reservation was matched against the observed destination pair
// before computing this digest. There is no second, independent set of Q bytes.
func publishReceiptBody(version uint32, reserved [32]byte) ([]byte, error) {
	return json.Marshal(struct {
		Format            string
		KeyVersion        uint32
		ReservationSHA256 [32]byte
	}{"offline-split-publish-receipt-v1", version, reserved})
}
