package splitrecovery

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const previewPurpose = "offline combined to split plan preview v1"

var errPreview = errors.New("the migration preview could not be confirmed")

// NewPreview binds a server-built plan to the authenticated actor, who must
// be the named admin. Supply now from the injected clock. The caller owns the
// returned MAC and must Zero it after use. It is not a grant or a fresh login.
func NewPreview(installation *vault.Vault, plan Plan, actorID string, now time.Time) (vault.Secret, error) {
	if installation == nil || installation.CurrentVersion() == 0 || actorID != plan.AdminID || plan.CheckWindow(now) != nil {
		return vault.Secret{}, errPreview
	}
	digest, err := plan.Digest()
	if err != nil {
		return vault.Secret{}, errPreview
	}
	body, err := json.Marshal(struct {
		KeyVersion uint32
		ActorID    string
		PlanSHA256 string
	}{installation.CurrentVersion(), actorID, digest})
	if err != nil {
		return vault.Secret{}, errPreview
	}
	tag, err := installation.MAC(previewPurpose, body)
	defer clear(tag)
	if err != nil || len(tag) != sha256.Size {
		return vault.Secret{}, errPreview
	}
	return vault.NewSecret(tag), nil
}

// CheckPreview requires the independently reconstructed server plan, current
// authenticated actor and injected time. The borrowed proof supplies no fields.
// A match neither authorizes nor consumes an attempt. Never gate post-flip
// recovery on a preview.
func CheckPreview(installation *vault.Vault, expected Plan, actorID string, now time.Time, proof vault.Secret) error {
	if proof.Len() != sha256.Size {
		return errPreview
	}
	want, err := NewPreview(installation, expected, actorID, now)
	if err != nil {
		return errPreview
	}
	defer want.Zero()
	if !hmac.Equal(want.Reveal(), proof.Reveal()) {
		return errPreview
	}
	return nil
}
