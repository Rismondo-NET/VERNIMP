package approval

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	splitPhaseFormat  = "offline-split-phase-v1"
	splitPhasePurpose = "offline combined to split register phase v1"
)

// SplitPhase is one register snapshot. AdmittedMS is fixed at booking, not
// the authentication time, grant use time or a claimed commit timestamp.
type SplitPhase struct {
	Phase                           string
	Revision, AdmittedMS, ChangedMS int64
}

// The caller must also check the third audit timestamp and the previous
// snapshot. Neither is present in the order. No current-clock check here:
// completing recovery or recording an abort may outlive the plan window.
func (p SplitPhase) valid(order SplitOrder) bool {
	if p.AdmittedMS < order.Spent.UsedMS || p.AdmittedMS >= order.Spent.Plan.DeadlineMS || p.ChangedMS < p.AdmittedMS {
		return false
	}
	switch p.Phase {
	case "admitted":
		return p.Revision == 0 && p.ChangedMS == p.AdmittedMS
	case "publishing_intent":
		return p.Revision == 1
	case "backup_started":
		return p.Revision == 2
	case "staging_started":
		return p.Revision == 3
	case "completed":
		return p.Revision == 4
	case "aborted":
		return p.Revision >= 1 && p.Revision <= 4
	default:
		return false
	}
}

// SealSplitPhase authenticates a snapshot against the caller's verified order.
// It neither reseals the order nor performs a transition. The caller owns the
// returned tag and must Zero it after use.
func SealSplitPhase(installation *vault.Vault, order SplitOrder, phase SplitPhase) (vault.Secret, error) {
	if installation == nil || installation.CurrentVersion() == 0 || !phase.valid(order) || !order.validate(phase.Phase == "completed") {
		return vault.Secret{}, ErrInvalid
	}
	version := installation.CurrentVersion()
	// Use the same typed v1 envelope as SealSplitOrder, including its format
	// and key version, not just the plan digest or a subset of SQL columns.
	body, err := json.Marshal(splitOrderEnvelope{splitOrderFormat, version, order})
	if err != nil || len(body) > maxSplitOrderSize {
		return vault.Secret{}, ErrInvalid
	}
	data, err := json.Marshal(struct {
		Format     string
		KeyVersion uint32
		splitrecovery.IntentRef
		OrderSHA256 [sha256.Size]byte
		SplitPhase
	}{splitPhaseFormat, version, order.Intent.IntentRef, sha256.Sum256(body), phase})
	if err != nil {
		return vault.Secret{}, ErrInvalid
	}
	tag, err := installation.MAC(splitPhasePurpose, data)
	defer clear(tag)
	if err != nil || len(tag) != sha256.Size {
		return vault.Secret{}, ErrInvalid
	}
	return vault.NewSecret(tag), nil
}

// CheckSplitPhase borrows tag and verifies integrity only. An older authentic
// snapshot can still verify. This is not a CAS, freshness proof or permission
// to execute (or repeat) a step.
func CheckSplitPhase(installation *vault.Vault, order SplitOrder, phase SplitPhase, tag vault.Secret) error {
	if tag.Len() != sha256.Size {
		return ErrInvalid
	}
	want, err := SealSplitPhase(installation, order, phase)
	if err != nil {
		return ErrInvalid
	}
	defer want.Zero()
	if !hmac.Equal(want.Reveal(), tag.Reveal()) {
		return ErrInvalid
	}
	return nil
}
