package issuingca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

// Enrolled is the identity of a device or user certificate whose names a SCEP
// profile has already checked, together with the usages of that profile.
type Enrolled struct {
	// RawSubject is encoded from the checked values, never copied from a request.
	RawSubject []byte
	// SAN is the value of the subject alternative name extension, encoded from
	// the checked names. It is nil when CSRLeaf.DNSNames holds all names.
	SAN []byte
	// OtherNames says that the identity has a part which is neither a DNS name
	// nor an IP address, including a common name that repeats neither.
	OtherNames bool
	Usage      templates.Policy
}

var (
	subjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	emptySubject   = []byte{0x30, 0x00}
	// id-kp-cmcRA marks a registration authority. It authenticates nothing else.
	registrationAuthority = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 28}
)

func (e *Enrolled) apply(leaf *x509.Certificate, p Policy, chain []*x509.Certificate) error {
	if e.OtherNames && len(p.AllowedNamePatterns) > 0 {
		return fmt.Errorf("%w: this issuing CA only allows its configured DNS names", ErrCSRPolicy)
	}
	leaf.RawSubject = e.RawSubject
	if e.SAN != nil {
		leaf.DNSNames, leaf.IPAddresses = nil, nil
		leaf.ExtraExtensions = []pkix.Extension{{Id: subjectAltName, Critical: string(e.RawSubject) == string(emptySubject), Value: e.SAN}}
	}
	if err := applyTemplateUsageBounds(leaf, p, chain, e.Usage); err != nil {
		return fmt.Errorf("%w: %v", ErrCSRPolicy, err)
	}
	return nil
}

// checkChainConstraints lets crypto/x509 judge the name constraints of the
// chain for every kind of name, before the certificate is stored.
func checkChainConstraints(leaf *x509.Certificate, chain []*x509.Certificate, now time.Time) error {
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(chain[len(chain)-1])
	for _, c := range chain[:len(chain)-1] {
		intermediates.AddCert(c)
	}
	// Without a subject the alternative names are critical, and crypto/x509 does
	// not know a user principal name. The profile has checked it.
	leaf.UnhandledCriticalExtensions = slices.DeleteFunc(leaf.UnhandledCriticalExtensions, subjectAltName.Equal)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("%w: the certificate would not validate under the issuing chain", ErrCSRPolicy)
	}
	return nil
}

// IssueEnrolled is IssueCSR for a request whose signature, names and
// authorization the enrollment endpoint has checked. orderID is the idempotency
// key.
func (a *Authority) IssueEnrolled(ctx context.Context, tx *sql.Tx, orderID string, c store.Certificate, leaf CSRLeaf) (store.Version, error) {
	if v, err := store.GetVersionByOrder(ctx, tx, orderID); !errors.Is(err, store.ErrNotFound) {
		return v, err
	}
	if leaf.Enrolled == nil || leaf.Request == nil || leaf.Request.PublicKey == nil {
		return store.Version{}, fmt.Errorf("%w: a checked enrollment is required", ErrCSRPolicy)
	}
	return a.issueCSR(ctx, tx, orderID, c, leaf)
}

// CheckEnrollmentUsage says whether the CA can issue the usages and validity.
func (a *Authority) CheckEnrollmentUsage(ctx context.Context, q store.Querier, caID string, usage templates.Policy) error {
	if err := a.ValidateTemplatePolicy(ctx, q, caID, usage); err != nil {
		return fmt.Errorf("%w: %v", ErrCSRPolicy, err)
	}
	return nil
}

// IssueRegistrationAuthority signs the certificate of a SCEP registration
// authority. It has no DNS name and no TLS usage. It is no version of a managed
// certificate, but devices check it against the same revocation list.
func (a *Authority) IssueRegistrationAuthority(ctx context.Context, q store.Querier, caID string, template *x509.Certificate, public any) (*x509.Certificate, error) {
	if err := a.checkProfile(ctx, q, caID); err != nil {
		return nil, err
	}
	g, err := store.ActiveIssuingCAGeneration(ctx, q, caID)
	if err != nil {
		return nil, err
	}
	chain, err := leafChain(g)
	if err != nil {
		return nil, err
	}
	end := chainExpiry(chain)
	if !template.NotBefore.Before(end) {
		return nil, remote.Errorf(remote.Terminal, "the issuing CA chain has expired")
	}
	if template.NotAfter.After(end) {
		template.NotAfter = end
	}
	if template.NotBefore.Before(chain[0].NotBefore) {
		template.NotBefore = chain[0].NotBefore
	}
	if template.SubjectKeyId, err = pki.SubjectKeyID(public); err != nil {
		return nil, err
	}
	template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{registrationAuthority}
	template.CRLDistributionPoints, template.IssuingCertificateURL = []string{g.CRLURL}, []string{g.IssuerURL}
	key, err := a.signer(ctx, q, g, chain[0])
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, template, chain[0], public, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return cert, store.KeepIssuingCRL(ctx, q, g.ID, cert.NotAfter)
}

// Chain returns the active issuer followed by its parents through the root.
func (a *Authority) Chain(ctx context.Context, q store.Querier, caID string) ([]*x509.Certificate, error) {
	g, err := store.ActiveIssuingCAGeneration(ctx, q, caID)
	if err != nil {
		return nil, err
	}
	return leafChain(g)
}
