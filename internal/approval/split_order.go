package approval

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	splitOrderFormat  = "offline-split-admission-v1"
	splitOrderPurpose = "offline combined to split admission order v1"
	maxSplitOrderSize = 16 << 10
)

// SplitOrder contains only immutable admission facts. Mutable phase and
// recovery state do not belong in the authenticated order.
type SplitOrder struct {
	Spent           SpentSplit
	AuthenticatedMS int64
	Intent          splitrecovery.Intent
}

// SplitOrderRef must come from an independently protected handover, never
// from the candidate record. ChainHead is H after all three admission events.
type SplitOrderRef struct {
	splitrecovery.IntentRef
	Digest    string
	ChainHead audit.Head
}

type splitOrderEnvelope struct {
	Format     string
	KeyVersion uint32
	Order      SplitOrder
}

func (o SplitOrder) valid() bool {
	return o.validate(false)
}

func (o SplitOrder) validate(historical bool) bool {
	s := o.Spent
	p := s.Plan
	// Validate the plan, recompute D and match every intent field, including
	// the shape and distance of H from H0. Neither head is read from a journal.
	check := p.CheckIntent
	if historical {
		check = p.CheckHistoricalIntent
	}
	if check(o.Intent, s.Digest, o.Intent.ChainHead) != nil ||
		s.Actor != p.AdminID || s.AttemptID != p.AttemptID {
		return false
	}
	// Keep subtractions after the positive ordered bounds. The issuer uses
	// a fixed grant lifetime distinct from the execution deadline.
	return p.PreviewMS <= o.AuthenticatedMS && o.AuthenticatedMS <= s.CreatedMS &&
		s.CreatedMS <= s.UsedMS && s.UsedMS < p.DeadlineMS && s.UsedMS < s.ExpiresMS &&
		s.ExpiresMS-s.CreatedMS == splitApprovalTTL.Milliseconds() &&
		s.UsedMS-o.AuthenticatedMS <= InitializeConfirmationMaxAge.Milliseconds()
}

// SealSplitOrder authenticates the caller's verified admission facts, not
// their provenance. Store the exact body and separate tag; the caller owns
// the tag and must Zero it. The body is not encrypted. No commit or grant.
func SealSplitOrder(installation *vault.Vault, order SplitOrder) ([]byte, vault.Secret, error) {
	if installation == nil || installation.CurrentVersion() == 0 || !order.valid() {
		return nil, vault.Secret{}, ErrInvalid
	}
	body, err := json.Marshal(splitOrderEnvelope{splitOrderFormat, installation.CurrentVersion(), order})
	if err != nil || len(body) > maxSplitOrderSize {
		return nil, vault.Secret{}, ErrInvalid
	}
	tag, err := installation.MAC(splitOrderPurpose, body)
	defer clear(tag)
	if err != nil || len(tag) != sha256.Size {
		return nil, vault.Secret{}, ErrInvalid
	}
	return body, vault.NewSecret(tag), nil
}

// OpenSplitOrder borrows body and tag. Authenticate before decoding and
// accept only the exact canonical representation under the current key.
// Integrity alone does not prove freshness, authorization or a committed
// transaction. The caller must verify the source, history and attempt state.
func OpenSplitOrder(installation *vault.Vault, expected SplitOrderRef, body []byte, tag vault.Secret) (SplitOrder, error) {
	if installation == nil || installation.CurrentVersion() == 0 || len(body) == 0 ||
		len(body) > maxSplitOrderSize || tag.Len() != sha256.Size {
		return SplitOrder{}, ErrInvalid
	}
	want, err := installation.MAC(splitOrderPurpose, body)
	defer clear(want)
	if err != nil || !hmac.Equal(want, tag.Reveal()) {
		return SplitOrder{}, ErrInvalid
	}
	var env splitOrderEnvelope
	if json.Unmarshal(body, &env) != nil || env.Format != splitOrderFormat || env.KeyVersion != installation.CurrentVersion() ||
		env.Order.Intent.IntentRef != expected.IntentRef || env.Order.Spent.Digest != expected.Digest ||
		env.Order.Intent.ChainHead != expected.ChainHead || !env.Order.validate(true) {
		return SplitOrder{}, ErrInvalid
	}
	canonical, err := json.Marshal(env)
	if err != nil || !bytes.Equal(body, canonical) {
		return SplitOrder{}, ErrInvalid
	}
	return env.Order, nil
}
