package issuingca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var (
	ErrSignedCertificate = errors.New("signed CA certificate refused")
	ErrSubordinateOnly   = errors.New("this operation requires a subordinate CA profile")
	ErrNoRequest         = errors.New("this CA has no request that waits for a certificate. To get one, renew the CA certificate")
)

// SignedCertificate carries the issuing CA's PEM certificate and its parents.
// The chain is ordered from the immediate parent to the self-signed root.
type SignedCertificate struct {
	CertificatePEM string `json:"certificatePem"`
	ChainPEM       string `json:"chainPem"`
}

func (a *Authority) CreateSubordinate(ctx context.Context, q store.Querier, ca store.CAProfile, policy Policy, prepared PreparedCAKey) error {
	if err := createProfile(ctx, q, ca, store.IssuingSubordinate, policy); err != nil {
		return err
	}
	keyID, err := a.sealCAKey(ctx, q, ca.ID, prepared, policy.KeyPolicy)
	if err != nil {
		return err
	}
	return saveCARequest(ctx, q, newGeneration(ca.ID, 1, keyID), policy, prepared.signer)
}

func saveCARequest(ctx context.Context, q store.Querier, g store.IssuingCAGeneration, policy Policy, key crypto.Signer) error {
	template := caTemplate(policy)
	if g.Generation > 1 {
		template.Subject.SerialNumber = g.ID
	}
	csr, err := pki.NewCACSR(key, template)
	if err != nil {
		return err
	}
	return store.SetIssuingCARequest(ctx, q, g.CAProfileID, store.IssuingCARequest{
		Generation: g.Generation, CSR: csr, KeySecretID: g.KeySecretID,
		IssuerURL: policy.IssuerURL, CRLURL: policy.CRLURL,
	})
}

func (a *Authority) CSR(ctx context.Context, id string) ([]byte, error) {
	request, err := store.GetIssuingCARequest(ctx, a.DB.SQL(), id)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request.CSR}), nil
}

// PutSignedCertificate checks a signed answer and publishes it in the caller's
// transaction. admit spends the required approval after validation. The return
// value says whether this call activated the certificate.
func (a *Authority) PutSignedCertificate(ctx context.Context, q store.Querier, id string, in SignedCertificate, admit func(approval.CAActivation) error) (bool, error) {
	kind, err := store.IssuingCAKind(ctx, q, id)
	if err != nil {
		return false, err
	}
	if kind != store.IssuingSubordinate {
		return false, ErrSubordinateOnly
	}
	cert, parents, err := readSignedAnswer(in)
	if err != nil {
		return false, err
	}
	active, err := store.ActiveIssuingCAGeneration(ctx, q, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if bytes.Equal(active.CertDER, cert.Raw) && active.ChainPEM == string(pki.EncodeCertificatesPEM(parents...)) {
		return false, nil
	}
	request, err := store.GetIssuingCARequest(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return false, ErrNoRequest
	}
	if err != nil {
		return false, err
	}
	if request.Generation != active.Generation+1 {
		return false, ErrAlreadyActive
	}
	if used, err := store.HasIssuedCACertificate(ctx, q, id, cert.Raw); err != nil || used {
		if err != nil {
			return false, err
		}
		return false, ErrPreviouslyActive
	}
	csr, err := x509.ParseCertificateRequest(request.CSR)
	if err != nil || csr.CheckSignature() != nil {
		return false, errors.New("the stored CA request could not be verified")
	}
	policy, err := loadPolicy(ctx, q, id)
	if err != nil {
		return false, err
	}
	policy.IssuerURL, policy.CRLURL = request.IssuerURL, request.CRLURL
	now := a.Clock.Now().UTC().Truncate(time.Second)
	if err := checkSignedSubordinate(cert, csr, policy); err != nil {
		return false, fmt.Errorf("%w: %v", ErrSignedCertificate, err)
	}
	if err := checkParentChain(cert, parents, policy, now); err != nil {
		return false, fmt.Errorf("%w: %v", ErrSignedCertificate, err)
	}
	profile, err := store.GetCAProfile(ctx, q, id)
	if err != nil {
		return false, err
	}
	anchorPEM := pki.EncodeCertificatesPEM(parents[len(parents)-1])
	environment, err := a.Environments.IssuingCAEnvironment(ctx, q, profile.IssuerRootsPEM+string(anchorPEM))
	if err != nil {
		return false, err
	}
	if err := store.SetIssuingCAEnvironment(ctx, q, id, environment); err != nil {
		return false, err
	}
	if err := admit(signedActivation(request.Generation, cert, parents)); err != nil {
		return false, err
	}
	g := newGeneration(id, request.Generation, request.KeySecretID)
	key, err := a.signer(ctx, q, g, cert)
	if err != nil {
		return false, err
	}
	if err := a.publishGeneration(ctx, q, g, policy, cert, parents, key, now); err != nil {
		return false, err
	}
	return true, nil
}

func readSignedAnswer(in SignedCertificate) (*x509.Certificate, []*x509.Certificate, error) {
	certs, err := readUploadedCerts(in.CertificatePEM)
	if err != nil || len(certs) != 1 {
		return nil, nil, fmt.Errorf("%w: certificatePem must contain one PEM certificate", ErrSignedCertificate)
	}
	parents, err := readUploadedCerts(in.ChainPEM)
	if err != nil || len(parents) == 0 {
		return nil, nil, fmt.Errorf("%w: chainPem must contain the parent chain up to the self-signed root", ErrSignedCertificate)
	}
	return certs[0], parents, nil
}

func signedActivation(generation int, cert *x509.Certificate, parents []*x509.Certificate) approval.CAActivation {
	hash := sha256.New()
	for _, parent := range parents {
		hash.Write(parent.Raw)
	}
	return approval.CAActivation{Generation: generation, Fingerprint: pki.Fingerprint(cert), ChainHash: hex.EncodeToString(hash.Sum(nil))}
}

func SignedActivationPreview(ctx context.Context, q store.Querier, id string, in SignedCertificate) (approval.CAActivation, error) {
	cert, parents, err := readSignedAnswer(in)
	if err != nil {
		return approval.CAActivation{}, err
	}
	request, err := store.GetIssuingCARequest(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) {
		return approval.CAActivation{}, ErrNoRequest
	}
	if err != nil {
		return approval.CAActivation{}, err
	}
	return signedActivation(request.Generation, cert, parents), nil
}

func readUploadedCerts(input string) ([]*x509.Certificate, error) {
	const begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
	rest := strings.TrimSpace(input)
	var certs []*x509.Certificate
	for rest != "" {
		i := strings.Index(rest, end)
		if !strings.HasPrefix(rest, begin) || i < 0 {
			return nil, errors.New("expected a PEM certificate")
		}
		head, tail := rest[:i+len(end)], rest[i+len(end):]
		block, extra := pem.Decode([]byte(head))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			len(extra) != 0 || strings.Contains(head[len(begin):], begin) {
			return nil, errors.New("invalid PEM certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
		rest = strings.TrimSpace(tail)
	}
	return certs, nil
}

func checkSignedSubordinate(cert *x509.Certificate, csr *x509.CertificateRequest, policy Policy) error {
	key, ok := csr.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !key.Equal(cert.PublicKey) {
		return errors.New("the signed certificate's public key does not match the CSR")
	}
	if cert.Subject.CommonName != csr.Subject.CommonName {
		return errors.New("the signed certificate's subject common name does not match the CSR")
	}
	if cert.Subject.SerialNumber != csr.Subject.SerialNumber {
		return errors.New("the signed certificate must preserve the CSR's subject serialNumber for CRL scope")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return errors.New("the signed certificate must have CA:TRUE in basic constraints")
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("the signed certificate must allow keyCertSign")
	}
	if cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("the signed certificate must allow cRLSign")
	}
	if len(cert.SubjectKeyId) == 0 {
		return errors.New("the signed certificate must contain a subject key identifier for CRL signing")
	}
	if cert.MaxPathLen < 0 || cert.MaxPathLen > policy.PathLength {
		return errors.New("the signed certificate exceeds the requested path length")
	}
	return checkRequestedConstraints(cert, policy)
}

func checkRequestedConstraints(cert *x509.Certificate, policy Policy) error {
	if len(policy.PermittedDNSDomains) > 0 {
		if len(cert.PermittedDNSDomains) == 0 {
			return errors.New("the signed certificate omits the requested permitted DNS domains")
		}
		for _, domain := range cert.PermittedDNSDomains {
			if !slices.ContainsFunc(policy.PermittedDNSDomains, func(requested string) bool { return domainSubset(domain, requested) }) {
				return errors.New("the signed certificate broadens the requested permitted DNS domains")
			}
		}
	}
	for _, requested := range policy.ExcludedDNSDomains {
		if !slices.ContainsFunc(cert.ExcludedDNSDomains, func(domain string) bool { return domainSubset(requested, domain) }) {
			return errors.New("the signed certificate omits or narrows the requested excluded DNS domains")
		}
	}
	return nil
}

// An undotted constraint includes its own domain and all descendants. A leading
// dot restricts the constraint to those descendants.
func domainSubset(narrow, broad string) bool {
	if broad == "" {
		return true
	}
	narrowDomain := strings.ToLower(strings.TrimPrefix(narrow, "."))
	broadDomain := strings.ToLower(strings.TrimPrefix(broad, "."))
	return strings.HasSuffix(narrowDomain, "."+broadDomain) ||
		(narrowDomain == broadDomain && (!strings.HasPrefix(broad, ".") || strings.HasPrefix(narrow, ".")))
}

func checkParentChain(cert *x509.Certificate, parents []*x509.Certificate, policy Policy, now time.Time) error {
	root := parents[len(parents)-1]
	if !bytes.Equal(root.RawSubject, root.RawIssuer) || root.CheckSignatureFrom(root) != nil {
		return errors.New("the last chain certificate must be a self-signed root CA")
	}
	chain := append([]*x509.Certificate{cert}, parents...)
	leafExpiry := now.Add(time.Duration(policy.LeafValidityDays) * day)
	for i, current := range chain {
		if now.Before(current.NotBefore) || !now.Before(current.NotAfter) {
			return fmt.Errorf("chain certificate %d is outside its validity period", i+1)
		}
		if current.NotAfter.Before(leafExpiry) {
			return fmt.Errorf("chain certificate %d validity does not cover the configured leaf lifetime", i+1)
		}
		if i == 0 {
			continue
		}
		child := chain[i-1]
		if !bytes.Equal(child.RawIssuer, current.RawSubject) || child.CheckSignatureFrom(current) != nil {
			return fmt.Errorf("chain certificate %d did not sign the preceding certificate", i+1)
		}
		// x509.Verify counts intermediates above its target. A TLS leaf adds
		// this subordinate to that count, so check the future leaf's path too.
		if current.MaxPathLen >= 0 && current.BasicConstraintsValid && i > current.MaxPathLen {
			return fmt.Errorf("chain certificate %d parent path length would prevent issuing TLS leaves", i+1)
		}
	}
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), CurrentTime: now}
	opts.Roots.AddCert(root)
	for _, parent := range parents[:len(parents)-1] {
		opts.Intermediates.AddCert(parent)
	}
	for _, usage := range policy.extendedKeyUsages() {
		opts.KeyUsages = []x509.ExtKeyUsage{usage}
		paths, err := cert.Verify(opts)
		if err != nil {
			return fmt.Errorf("the chain does not verify for the CA's TLS policy: %w", err)
		}
		if !slices.ContainsFunc(paths, func(path []*x509.Certificate) bool {
			return slices.EqualFunc(chain, path, (*x509.Certificate).Equal)
		}) {
			return errors.New("the verified path must use the supplied chain in order")
		}
	}
	return nil
}
