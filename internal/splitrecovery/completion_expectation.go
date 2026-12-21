package splitrecovery

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	// Keep the same exclusive slot: a v1 record blocks publication, never upgrade it.
	completionExpectationFile    = "migration.completion-expected"
	completionExpectationPending = ".migration.completion-expected.pending"
	completionExpectationPurpose = "offline combined to split coordinator completion expectation v2"
)

var errCompletionExpectation = errors.New("offline completion expectation unconfirmed; inspect the coordinator without repeating completion")

// WriteCompletionExpectation records the intended C before requesting the
// terminal cell commit. Under continuous offline locks independently verify
// committed A, then verify the cell writer's register and migration.completed
// event. Supply the head, event time and CompletedCellInventoryMAC from that
// same uncommitted writer, retaining the historical F and Q file digests.
// On error do not commit, retry or replace the record.
func WriteCompletionExpectation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, cellMain, cellAnchor, platformMain, platformAnchor [32]byte, active audit.Head, activeMAC [32]byte, activeMS int64, completed audit.Head, completedMS int64, completedMAC [32]byte) error {
	return completionExpectation(cellMain, cellAnchor, platformMain, platformAnchor, active, activeMAC, activeMS, completed, completedMS, completedMAC).check(ctx, dir, installation, w, true)
}

// CheckCompletionExpectation compares independent facts, including a fresh
// CompletedCellInventoryMAC, with the intended C and full activation chain.
// A match proves neither commit, monotonic progress nor permission to resume,
// repeat an effect or start up.
func CheckCompletionExpectation(ctx context.Context, dir string, installation *vault.Vault, w FlipWitness, cellMain, cellAnchor, platformMain, platformAnchor [32]byte, active audit.Head, activeMAC [32]byte, activeMS int64, completed audit.Head, completedMS int64, completedMAC [32]byte) error {
	return completionExpectation(cellMain, cellAnchor, platformMain, platformAnchor, active, activeMAC, activeMS, completed, completedMS, completedMAC).check(ctx, dir, installation, w, false)
}

type completionTarget struct {
	Completed    audit.Head
	CompletedMS  int64
	CompletedMAC [32]byte
}

func completionExpectation(cellMain, cellAnchor, platformMain, platformAnchor [32]byte, active audit.Head, activeMAC [32]byte, activeMS int64, completed audit.Head, completedMS int64, completedMAC [32]byte) forwardRecord {
	r := activationExpectation(cellMain, cellAnchor, platformMain, platformAnchor, active, activeMAC, activeMS)
	r.step, r.failure = expectCompletion, errCompletionExpectation
	r.completion = completionTarget{completed, completedMS, completedMAC}
	return r
}

func (c completionTarget) valid(w FlipWitness, a activationTarget) bool {
	// C follows F in the cell chain but cannot predate platform activation.
	p, h := w.Ref.Prepared, c.Completed
	return validHead(h) && h.Seq-1 == w.FlipHead.Seq && c.CompletedMS >= a.ActiveMS &&
		h.Hash != w.FlipHead.Hash && h.Hash != a.Active.Hash && h.Hash != p.PlatformHead.Hash &&
		h.Hash != p.CombinedHead.Hash && h.Hash != p.Intent.ChainHead.Hash && h.Hash != w.Ref.Plan.H0.Hash &&
		distinctFromFlipMACs(w, c.CompletedMAC)
}

func (c completionTarget) body(version uint32, activation [32]byte) ([]byte, error) {
	return json.Marshal(struct {
		Format                      string
		KeyVersion                  uint32
		ActivationExpectationSHA256 [32]byte
		completionTarget
	}{"offline-split-completion-expectation-v2", version, activation, c})
}
