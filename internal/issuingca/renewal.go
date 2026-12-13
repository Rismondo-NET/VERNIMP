package issuingca

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var (
	ErrRenewalConflict  = errors.New("CA renewal conflicts with the current generation")
	ErrRenewalPolicy    = errors.New("CA renewal policy refused")
	ErrPreviouslyActive = errors.New("the signed certificate belongs to an earlier CA generation")
)

// Renewal uses the active generation as a precondition. Publication URLs left
// empty use the new generation's built-in paths.
type Renewal struct {
	ExpectedGeneration int    `json:"expectedGeneration"`
	ReuseKey           bool   `json:"reuseKey,omitempty"`
	IssuerURL          string `json:"issuerUrl,omitempty"`
	CRLURL             string `json:"crlUrl,omitempty"`
	Fingerprint        string `json:"fingerprint,omitempty"`
}

// Renew prepares the next CSR for a subordinate and signs a new certificate
// for a root. Root renewal spends the activation approval before signing.
func (a *Authority) Renew(ctx context.Context, q store.Querier, id string, in Renewal, prepared PreparedCAKey, admit func() error) (string, error) {
	kind, err := store.IssuingCAKind(ctx, q, id)
	if err != nil {
		return "", err
	}
	active, err := store.ActiveIssuingCAGeneration(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return "", fmt.Errorf("%w: activate the first CA certificate", ErrRenewalConflict)
	}
	if err != nil {
		return "", err
	}
	if in.ExpectedGeneration != active.Generation {
		return "", fmt.Errorf("%w: the active generation is %d", ErrRenewalConflict, active.Generation)
	}
	if kind == store.IssuingSubordinate {
		pending, err := store.IssuingCARequestGeneration(ctx, q, id)
		if err != nil {
			return "", err
		}
		if pending > active.Generation {
			return "", fmt.Errorf("%w: generation %d is already waiting for its signed certificate", ErrRenewalConflict, pending)
		}
	}
	policy, err := loadPolicy(ctx, q, id)
	if err != nil {
		return "", err
	}
	policy.CRLURL, policy.IssuerURL = in.CRLURL, in.IssuerURL
	if err := a.ValidatePolicy(policy); err != nil {
		return "", fmt.Errorf("%w: %v", ErrRenewalPolicy, err)
	}
	g := newGeneration(id, active.Generation+1, "")
	if _, _, err := a.publicationURLs(ctx, q, g.ID, policy, a.Clock.Now()); err != nil {
		return "", err
	}
	if kind == store.IssuingRoot {
		if err := admit(); err != nil {
			return "", err
		}
	}
	key, keyID, err := a.renewalKey(ctx, q, active, policy, prepared, in.ReuseKey)
	if err != nil {
		return "", err
	}
	g.KeySecretID = keyID
	if kind == store.IssuingSubordinate {
		return kind, saveCARequest(ctx, q, g, policy, key)
	}
	return kind, a.signRoot(ctx, q, g, policy, key)
}

func (a *Authority) renewalKey(ctx context.Context, q store.Querier, active store.IssuingCAGeneration, p Policy,
	prepared PreparedCAKey, reuse bool) (crypto.Signer, string, error) {
	if !reuse {
		id, err := a.sealCAKey(ctx, q, active.CAProfileID, prepared, p.KeyPolicy)
		return prepared.signer, id, err
	}
	issuer, err := x509.ParseCertificate(active.CertDER)
	if err != nil {
		return nil, "", err
	}
	key, err := a.signer(ctx, q, active, issuer)
	return key, active.KeySecretID, err
}
