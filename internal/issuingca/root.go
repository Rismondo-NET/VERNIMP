package issuingca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	keyPurpose = "issuing-ca-key"
	day        = 24 * time.Hour
)

var (
	ErrAlreadyActive               = errors.New("the issuing CA already has an active certificate")
	ErrSubordinateNeedsCertificate = errors.New("upload the signed certificate and its chain to activate a subordinate CA")
	ErrPublicationInUse            = errors.New("a publication URL is still in use by another CA certificate")
)

// Authority stores CA material and signs with keys opened only for that generation.
type Authority struct {
	DB                *store.DB
	Keys              *keystore.Keystore
	Clock             clock.Clock
	Audit             *audit.Writer
	Approvals         *approval.Service
	Environments      authz.Environments
	PublicationOrigin string // configured console origin over plain HTTP
	GenerateKey       func(pki.KeyPolicy) (crypto.Signer, error)
	crlMu             sync.Mutex
}

func (a *Authority) generateSigner(p pki.KeyPolicy) (crypto.Signer, error) {
	if a.GenerateKey != nil {
		return a.GenerateKey(p)
	}
	return pki.GenerateCAKey(p)
}

func (a *Authority) ValidatePolicy(p Policy) error {
	if (p.CRLURL == "" || p.IssuerURL == "") && a.PublicationOrigin == "" {
		return errors.New("set both publication URLs or configure the console's public URL")
	}
	return p.Validate()
}

func (a *Authority) CreateRoot(ctx context.Context, q store.Querier, ca store.CAProfile, p Policy) error {
	return createProfile(ctx, q, ca, store.IssuingRoot, p)
}

func createProfile(ctx context.Context, q store.Querier, ca store.CAProfile, kind string, p Policy) error {
	if err := store.CreateCAProfile(ctx, q, ca); err != nil {
		return err
	}
	if err := store.CreateIssuingCAProfile(ctx, q, ca.ID, kind, store.JSONString(p)); err != nil {
		return err
	}
	return store.SeedCertificateTemplates(ctx, q, ca.ID, "")
}

func loadPolicy(ctx context.Context, q store.Querier, id string) (Policy, error) {
	var p Policy
	raw, err := store.IssuingCAPolicy(ctx, q, id)
	if err != nil {
		return p, err
	}
	err = json.Unmarshal([]byte(raw), &p)
	return p, err
}

func (a *Authority) Policy(ctx context.Context, id string) (Policy, error) {
	return loadPolicy(ctx, a.DB.SQL(), id)
}

// ActivateRoot creates the key, certificate, initial CRL and trust roots in the
// caller's transaction, after approval admission. Nothing is published until commit.
func (a *Authority) ActivateRoot(ctx context.Context, q store.Querier, caID string, prepared PreparedCAKey) error {
	kind, err := store.IssuingCAKind(ctx, q, caID)
	if err != nil {
		return err
	}
	if kind != store.IssuingRoot {
		return ErrSubordinateNeedsCertificate
	}
	if _, err := store.ActiveIssuingCAGeneration(ctx, q, caID); !errors.Is(err, store.ErrNotFound) {
		if err == nil {
			return ErrAlreadyActive
		}
		return err
	}
	p, err := loadPolicy(ctx, q, caID)
	if err != nil {
		return err
	}
	keyID, err := a.sealCAKey(ctx, q, caID, prepared, p.KeyPolicy)
	if err != nil {
		return err
	}
	return a.signRoot(ctx, q, newGeneration(caID, 1, keyID), p, prepared.signer)
}

func (a *Authority) signRoot(ctx context.Context, q store.Querier, g store.IssuingCAGeneration, p Policy, key crypto.Signer) error {
	now := a.Clock.Now().UTC().Truncate(time.Second)
	cert, err := rootCertificate(g, p, key, now)
	if err != nil {
		return err
	}
	return a.publishGeneration(ctx, q, g, p, cert, nil, key, now)
}

func rootCertificate(g store.IssuingCAGeneration, p Policy, key crypto.Signer, now time.Time) (*x509.Certificate, error) {
	serial, err := pki.RandomSerial()
	if err != nil {
		return nil, err
	}
	template := caTemplate(p)
	if g.Generation > 1 {
		template.Subject.SerialNumber = g.ID
	}
	template.SerialNumber = serial
	template.NotBefore, template.NotAfter = now.Add(-5*time.Minute), now.Add(time.Duration(p.CAValidityDays)*day)
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// PreparedCAKey holds a newly generated key until the caller can seal it in the
// transaction that creates its CA generation or CSR.
type PreparedCAKey struct {
	signer crypto.Signer
	policy pki.KeyPolicy
}

func (a *Authority) PrepareCAKey(policy pki.KeyPolicy) (PreparedCAKey, error) {
	key, err := a.generateSigner(policy)
	return PreparedCAKey{signer: key, policy: policy}, err
}

func (a *Authority) sealCAKey(ctx context.Context, q store.Querier, caID string, key PreparedCAKey, policy pki.KeyPolicy) (string, error) {
	if key.signer == nil || key.policy != policy {
		return "", errors.New("the prepared CA key does not match the current key policy")
	}
	secret, err := pki.MarshalPKCS8(key.signer)
	if err != nil {
		return "", err
	}
	defer secret.Zero()
	return a.Keys.Put(ctx, q, caID, keyPurpose, secret)
}

func newGeneration(caID string, generation int, keyID string) store.IssuingCAGeneration {
	return store.IssuingCAGeneration{ID: fmt.Sprintf("%s-g%d", caID, generation), CAProfileID: caID, Generation: generation, KeySecretID: keyID}
}

func caTemplate(p Policy) *x509.Certificate {
	return &x509.Certificate{
		Subject: pkix.Name{CommonName: p.Subject},
		IsCA:    true, BasicConstraintsValid: true, MaxPathLen: p.PathLength, MaxPathLenZero: p.PathLength == 0,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: p.PermittedDNSDomains, ExcludedDNSDomains: p.ExcludedDNSDomains,
	}
}

func (a *Authority) publishGeneration(ctx context.Context, q store.Querier, g store.IssuingCAGeneration, p Policy,
	cert *x509.Certificate, parents []*x509.Certificate, key crypto.Signer, now time.Time) error {
	g.CertDER, g.NotAfter = cert.Raw, cert.NotAfter
	g.ChainPEM = string(pki.EncodeCertificatesPEM(parents...))
	var err error
	g.IssuerURL, g.CRLURL, err = a.publicationURLs(ctx, q, g.ID, p, now)
	if err != nil {
		return err
	}
	number, err := store.NextIssuingCRLNumber(ctx, q, g.KeySecretID, now)
	if err != nil {
		return err
	}
	if err := signCRL(&g, cert, key, now, p.CRLValidityDays, number, nil); err != nil {
		return err
	}
	if err := store.RetireIssuingCAGeneration(ctx, q, g.CAProfileID, now, time.Duration(p.CRLValidityDays)*day); err != nil {
		return err
	}
	older, err := store.IssuingCRLGenerations(ctx, q, g.KeySecretID, now)
	if err != nil {
		return err
	}
	if err := updateGenerationCRLs(ctx, q, older, key, now, p.CRLValidityDays, number); err != nil {
		return err
	}
	if err := store.CreateIssuingCAGeneration(ctx, q, g); err != nil {
		return err
	}
	if err := store.CompleteIssuingCRLPublication(ctx, q, g.KeySecretID); err != nil {
		return err
	}
	if a.Audit != nil {
		if err := a.Audit.CloseAlert(ctx, q, "ca_profile", g.CAProfileID, cause.IssuingCAExpiring); err != nil {
			return err
		}
	}
	root := cert
	if len(parents) > 0 {
		root = parents[len(parents)-1]
	}
	return addTrustRoot(ctx, q, g.CAProfileID, root)
}

func (a *Authority) publicationURLs(ctx context.Context, q store.Querier, generationID string, p Policy, now time.Time) (string, string, error) {
	issuerURL, crlURL := a.resolvePublicationURLs(generationID, p)
	inUse, err := store.IssuingCAURLsInUse(ctx, q, issuerURL, crlURL, now)
	if err != nil {
		return "", "", err
	}
	if inUse || store.PublicationAddress(issuerURL) == store.PublicationAddress(crlURL) {
		return "", "", ErrPublicationInUse
	}
	return issuerURL, crlURL, nil
}

func (a *Authority) resolvePublicationURLs(generationID string, p Policy) (string, string) {
	issuerURL, crlURL := p.IssuerURL, p.CRLURL
	base := a.PublicationOrigin + "/pki/" + generationID
	if issuerURL == "" {
		issuerURL = base + ".crt"
	}
	if crlURL == "" {
		crlURL = base + ".crl"
	}
	return issuerURL, crlURL
}

func addTrustRoot(ctx context.Context, q store.Querier, caID string, root *x509.Certificate) error {
	profile, err := store.GetCAProfile(ctx, q, caID)
	if err != nil {
		return err
	}
	var roots []*x509.Certificate
	if profile.IssuerRootsPEM != "" {
		roots, err = pki.ParseCertificatesPEM([]byte(profile.IssuerRootsPEM))
		if err != nil {
			return err
		}
	}
	if slices.ContainsFunc(roots, root.Equal) {
		return nil
	}
	return store.SetIssuingCARoots(ctx, q, caID, string(pki.EncodeCertificatesPEM(append(roots, root)...)))
}

func (a *Authority) signer(ctx context.Context, q store.Querier, g store.IssuingCAGeneration, issuer *x509.Certificate) (crypto.Signer, error) {
	secret, err := a.Keys.Get(ctx, q, g.KeySecretID, g.CAProfileID, keyPurpose)
	if err != nil {
		return nil, errors.New("cannot open the issuing CA key")
	}
	defer secret.Zero()
	key, err := pki.ParsePKCS8(secret)
	if err != nil || pki.KeyMatchesCertificate(key, issuer) != nil {
		return nil, errors.New("the issuing CA key does not match the stored certificate")
	}
	return key, nil
}
