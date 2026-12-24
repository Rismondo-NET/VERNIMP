package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"time"
)

// Replaced is a certificate that a delivery replaces and cannot bring back,
// because VERNIMP has no key for it. It is read from the system, never written
// by a person.
type Replaced struct {
	ConnectionID string `json:"connectionId"`
	Key          string `json:"key"` // of the place
	// Current are the selections there, sorted, and Fingerprint their certificate.
	Current     []string `json:"current"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	// Notice is what the adapter says that a rollback can do instead.
	Notice string `json:"notice"`

	// For the person. Empty where the place has no readable certificate.
	Issuer     string    `json:"issuer,omitempty"`
	Names      []string  `json:"names,omitempty"`
	NotAfter   time.Time `json:"notAfter,omitzero"`
	SelfSigned bool      `json:"selfSigned,omitempty"`

	// Actor agreed to it. Empty: nobody has yet.
	Actor string `json:"actor,omitempty"`
}

// Token stands for exactly this place with exactly this content. Agreeing to one
// token is no agreement to any other.
func (r *Replaced) Token() string {
	if r == nil {
		return ""
	}
	current := slices.Clone(r.Current)
	slices.Sort(current)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(jsonString([]any{r.ConnectionID, r.Key, current, r.Fingerprint, r.Notice}))))
}

func (r *Replaced) stored() string {
	if r == nil {
		return ""
	}
	return jsonString(r)
}

// SetReplaced records what a person agreed to lose at a pairing; nil ends it.
func SetReplaced(ctx context.Context, q Querier, bindingID string, r *Replaced) error {
	_, err := q.ExecContext(ctx, `UPDATE bindings SET replaced=? WHERE id=?`, r.stored(), bindingID)
	return err
}
