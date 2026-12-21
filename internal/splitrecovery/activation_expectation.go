package splitrecovery

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	activationExpectationFile    = "migration.activation-expected"
	activationExpectationPending = ".migration.activation-expected.pending"
	activationExpectationPurpose = "offline combined to split coordinator activation expectation v1"
)

var errActivationExpectation = errors.New("offline activation expectation unconfirmed; inspect the coordinator without repeating activation")

// WriteActivationExpectation records the intended A before requesting commit
// of the canonical platform writer. Under continuous offline locks verify Q and
// publication first, then obtain the exact platform.activated head, event time
// and ActivePlatformInventoryMAC from that same uncommitted writer. The four
// file digests are the published cell and Q pairs, not new hashes of A.
// On error do not commit, retry or replace this record.
func WriteActivationExpectation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, cellMain, cellAnchor, platformMain, platformAnchor [32]byte, active audit.Head, activeMAC [32]byte, activeMS int64) error {
	return activationExpectation(cellMain, cellAnchor, platformMain, platformAnchor, active, activeMAC, activeMS).check(ctx, dir, installation, w, true)
}

// CheckActivationExpectation compares independently supplied facts with the
// precommit record and exact PublishReceipt chain. A match is not evidence of
// commit, monotonic progress or permission to repeat activation or start up.
func CheckActivationExpectation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, cellMain, cellAnchor, platformMain, platformAnchor [32]byte, active audit.Head, activeMAC [32]byte, activeMS int64) error {
	return activationExpectation(cellMain, cellAnchor, platformMain, platformAnchor, active, activeMAC, activeMS).check(ctx, dir, installation, w, false)
}

type activationTarget struct {
	Active    audit.Head
	ActiveMAC [32]byte
	ActiveMS  int64
}

func activationExpectation(cellMain, cellAnchor, platformMain, platformAnchor [32]byte, active audit.Head, activeMAC [32]byte, activeMS int64) forwardRecord {
	return forwardRecord{step: expectActivation, failure: errActivationExpectation,
		cell: compactPair{cellMain, cellAnchor}, platform: compactPair{platformMain, platformAnchor},
		activation: activationTarget{active, activeMAC, activeMS}}
}

// A succeeds Q in the platform chain, not F in the cell chain.
func validActivationHead(w FlipWitness, h audit.Head) bool {
	p := w.Ref.Prepared
	return validHead(h) && h.Seq-1 == p.PlatformHead.Seq &&
		h.Hash != p.PlatformHead.Hash && h.Hash != w.FlipHead.Hash && h.Hash != p.CombinedHead.Hash &&
		h.Hash != p.Intent.ChainHead.Hash && h.Hash != w.Ref.Plan.H0.Hash
}

func (a activationTarget) valid(w FlipWitness) bool {
	// The historical preview deadline is not a post-flip recovery deadline.
	if !validActivationHead(w, a.Active) || a.ActiveMS < w.FlipMS {
		return false
	}
	return distinctFromFlipMACs(w, a.ActiveMAC)
}

func distinctFromFlipMACs(w FlipWitness, mac [32]byte) bool {
	return mac != w.PlatformInventoryMAC && mac != w.CellInventoryMAC &&
		mac != w.CombinedProjectionMAC && mac != w.CellUsersMAC && mac != w.CellReferencesMAC
}

func (a activationTarget) body(version uint32, publication [32]byte) ([]byte, error) {
	return json.Marshal(struct {
		Format               string
		KeyVersion           uint32
		PublishReceiptSHA256 [32]byte
		activationTarget
	}{"offline-split-activation-expectation-v1", version, publication, a})
}
