package issuingca

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var (
	ErrActivationDraft = errors.New("prepare and review the current CA certificate before activation")
	// ErrDraftMayHaveBeenActive keeps the key of a prepared certificate that the
	// server may have activated in the time that a restore lost. Only Discard,
	// which asks a person about that time, deletes such a key.
	ErrDraftMayHaveBeenActive = errors.New("this server was restored from a backup, or an update was undone, after this CA certificate was prepared, so the certificate may have been active. Discard it first. That asks what VERNIMP can't know")
)

func rootActivationTarget(draft store.IssuingCARootDraft, cert *x509.Certificate) approval.CAActivation {
	key := "new"
	if draft.ReuseKey {
		key = "reuse"
	}
	return approval.CAActivation{Fingerprint: pki.Fingerprint(cert), Generation: draft.Generation, KeyChoice: key,
		IssuerURL: draft.IssuerURL, CRLURL: draft.CRLURL}
}

func RootActivationPreview(ctx context.Context, q store.Querier, id, fingerprint string) (approval.CAActivation, error) {
	draft, err := store.GetIssuingCARootDraft(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return approval.CAActivation{}, ErrActivationDraft
	}
	if err != nil {
		return approval.CAActivation{}, err
	}
	cert, err := x509.ParseCertificate(draft.CertDER)
	if err != nil {
		return approval.CAActivation{}, err
	}
	target := rootActivationTarget(draft, cert)
	if fingerprint != "" && target.Fingerprint != fingerprint {
		return approval.CAActivation{}, ErrActivationDraft
	}
	return target, nil
}

func (a *Authority) rootDraftInputs(ctx context.Context, q store.Querier, id string, in Renewal) (
	store.IssuingCAGeneration, Policy, store.IssuingCARootDraft, error,
) {
	var draft store.IssuingCARootDraft
	var p Policy
	active, err := store.ActiveIssuingCAGeneration(ctx, q, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return active, p, draft, err
	}
	if active.Generation != in.ExpectedGeneration {
		return active, p, draft, fmt.Errorf("%w: the active generation is %d", ErrRenewalConflict, active.Generation)
	}
	p, err = loadPolicy(ctx, q, id)
	if err != nil {
		return active, p, draft, err
	}
	switch {
	case active.Generation > 0:
		p.IssuerURL, p.CRLURL = in.IssuerURL, in.CRLURL
	case in.ReuseKey || in.IssuerURL != "" || in.CRLURL != "":
		return active, p, draft, fmt.Errorf("%w: first activation uses the CA profile's key policy and publication URLs", ErrRenewalPolicy)
	}
	if err := a.ValidatePolicy(p); err != nil {
		return active, p, draft, fmt.Errorf("%w: %v", ErrRenewalPolicy, err)
	}
	g := newGeneration(id, active.Generation+1, "")
	draft = store.IssuingCARootDraft{CAProfileID: id, Generation: g.Generation, ReuseKey: in.ReuseKey}
	draft.IssuerURL, draft.CRLURL = a.resolvePublicationURLs(g.ID, p)
	return active, p, draft, nil
}

func sameRootDraft(d, want store.IssuingCARootDraft) bool {
	return d.Generation == want.Generation && d.ReuseKey == want.ReuseKey &&
		d.IssuerURL == want.IssuerURL && d.CRLURL == want.CRLURL
}

// PrepareRootActivation signs and stores a certificate for review. Until
// activation the draft has no publication, trust, or leaf-signing effect.
func (a *Authority) PrepareRootActivation(ctx context.Context, q store.Querier, id string, in Renewal, prepared PreparedCAKey) (approval.CAActivation, error) {
	now := a.Clock.Now().UTC().Truncate(time.Second)
	active, policy, want, err := a.rootDraftInputs(ctx, q, id, in)
	if err != nil {
		return approval.CAActivation{}, err
	}
	if _, _, err := a.publicationURLs(ctx, q, newGeneration(id, want.Generation, "").ID, policy, now); err != nil {
		return approval.CAActivation{}, err
	}
	previous, err := store.GetIssuingCARootDraft(ctx, q, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return approval.CAActivation{}, err
	}
	if sameRootDraft(previous, want) {
		cert, err := x509.ParseCertificate(previous.CertDER)
		if err != nil {
			return approval.CAActivation{}, err
		}
		if !now.Before(cert.NotBefore) && now.Add(time.Duration(policy.LeafValidityDays)*day).Before(cert.NotAfter) {
			return rootActivationTarget(previous, cert), nil
		}
	}
	replacesKey := previous.KeySecretID != "" && !previous.ReuseKey
	if replacesKey {
		past, err := store.GetIssuingCADraftPast(ctx, q, id)
		if err != nil {
			return approval.CAActivation{}, err
		}
		if len(past.Restores) != 0 {
			return approval.CAActivation{}, ErrDraftMayHaveBeenActive
		}
	}
	// Unlike a renewal there is no active row from which to get the profile
	// ID on first activation. renewalKey only needs it to seal a fresh key.
	active.CAProfileID = id
	key, keyID, err := a.renewalKey(ctx, q, active, policy, prepared, want.ReuseKey)
	if err != nil {
		return approval.CAActivation{}, err
	}
	cert, err := rootCertificate(newGeneration(id, want.Generation, keyID), policy, key, now)
	if err != nil {
		return approval.CAActivation{}, err
	}
	want.KeySecretID, want.CertDER = keyID, cert.Raw
	if err := store.SaveIssuingCARootDraft(ctx, q, want); err != nil {
		return approval.CAActivation{}, err
	}
	if replacesKey {
		if err := store.DeleteSecret(ctx, q, previous.KeySecretID); err != nil {
			return approval.CAActivation{}, err
		}
	}
	return rootActivationTarget(want, cert), nil
}

func (a *Authority) ActivatePreparedRoot(ctx context.Context, q store.Querier, id string, in Renewal, admit func(approval.CAActivation) error) error {
	if in.Fingerprint == "" {
		return approval.ErrRequired
	}
	now := a.Clock.Now().UTC().Truncate(time.Second)
	_, policy, want, err := a.rootDraftInputs(ctx, q, id, in)
	if err != nil {
		return err
	}
	draft, err := store.GetIssuingCARootDraft(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !sameRootDraft(draft, want)) {
		return ErrActivationDraft
	}
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(draft.CertDER)
	if err != nil {
		return err
	}
	target := rootActivationTarget(draft, cert)
	if in.Fingerprint != target.Fingerprint || now.Before(cert.NotBefore) ||
		!now.Add(time.Duration(policy.LeafValidityDays)*day).Before(cert.NotAfter) {
		return ErrActivationDraft
	}
	if err := admit(target); err != nil {
		return err
	}
	g := newGeneration(id, draft.Generation, draft.KeySecretID)
	key, err := a.signer(ctx, q, g, cert)
	if err != nil {
		return err
	}
	if err := a.publishGeneration(ctx, q, g, policy, cert, nil, key, now); err != nil {
		return err
	}
	return store.DeleteIssuingCARootDraft(ctx, q, id)
}
