package issuingca

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrCSRPolicy = errors.New("CSR refused by the issuing CA")

// CSRLeaf carries the SANs already checked by the enrollment policy. The
// certificate template and its usages come from the issuing CA, not the CSR.
type CSRLeaf struct {
	Request             *x509.CertificateRequest
	DNSNames            []string
	IPAddresses         []net.IP
	ValidityDays        int
	NotBefore, NotAfter *time.Time
	Actor               string
	RequestID           string
	ApprovalID          string
	// Enrolled replaces the subject and usages of a TLS server leaf. Only
	// IssueEnrolled accepts it.
	Enrolled *Enrolled
}

func (a *Authority) LeafPolicy(ctx context.Context, q store.Querier, caID string) (Policy, error) {
	return loadPolicy(ctx, q, caID)
}

func leafChain(g store.IssuingCAGeneration) ([]*x509.Certificate, error) {
	issuer, err := x509.ParseCertificate(g.CertDER)
	if err != nil {
		return nil, err
	}
	chain := []*x509.Certificate{issuer}
	if g.ChainPEM != "" {
		parents, err := pki.ParseCertificatesPEM([]byte(g.ChainPEM))
		if err != nil {
			return nil, err
		}
		chain = append(chain, parents...)
	}
	return chain, nil
}

func allowedLeafNames(p Policy, chain []*x509.Certificate, names []string, ips []net.IP) error {
	if err := allowedNames(p, chain, names); err != nil {
		return err
	}
	// A CA with an explicit DNS-only name allowlist has not authorized IPs.
	if len(ips) > 0 && len(p.AllowedNamePatterns) > 0 {
		return errors.New("this issuing CA only allows its configured DNS names")
	}
	for _, ip := range ips {
		for _, c := range chain {
			containsIP := func(n *net.IPNet) bool { return n.Contains(ip) }
			if (len(c.PermittedIPRanges) > 0 && !slices.ContainsFunc(c.PermittedIPRanges, containsIP)) ||
				slices.ContainsFunc(c.ExcludedIPRanges, containsIP) {
				return fmt.Errorf("IP address %s is outside the issuing CA chain's name constraints", ip)
			}
		}
	}
	return nil
}

// CheckEnrollmentNames applies the CA's current name policy before ACME
// queues any validation calls for an order. The policy of the grant counts too,
// if there is one yet.
func (a *Authority) CheckEnrollmentNames(ctx context.Context, q store.Querier, caID, approvalID string, names []string, ips []net.IP) error {
	g, err := store.ActiveIssuingCAGeneration(ctx, q, caID)
	if err != nil {
		return err
	}
	policy, err := loadPolicy(ctx, q, caID)
	if err != nil {
		return err
	}
	chain, err := leafChain(g)
	if err != nil {
		return err
	}
	if err := allowedLeafNames(policy, chain, names, ips); err != nil {
		return fmt.Errorf("%w: %v", ErrCSRPolicy, err)
	}
	approved, err := approvedPolicy(ctx, q, caID, approvalID, false)
	if err == nil && approved != nil {
		if _, err = policy.within(approved); err == nil {
			err = allowedLeafNames(*approved, nil, names, ips)
		}
		if err != nil {
			return refuseApproval(&CSRLeaf{}, err)
		}
	}
	if errors.Is(err, errNotApproved) {
		return refuseApproval(&CSRLeaf{}, err)
	}
	return err
}

func (c CSRLeaf) window(now, chainEnd time.Time, caDays int) (time.Time, time.Time, error) {
	if c.ValidityDays < 1 || c.ValidityDays > caDays {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: requested validity exceeds the issuing CA policy", ErrCSRPolicy)
	}
	start := now
	if c.NotBefore != nil {
		start = c.NotBefore.UTC().Truncate(time.Second)
	}
	end := start.Add(time.Duration(c.ValidityDays) * day)
	if chainEnd.Before(end) {
		end = chainEnd
	}
	if c.NotAfter != nil {
		requested := c.NotAfter.UTC().Truncate(time.Second)
		if requested.After(end) {
			return start, end, fmt.Errorf("%w: the requested notAfter exceeds the remaining validity", ErrCSRPolicy)
		}
		end = requested
	}
	if !end.After(now) || !end.After(start) {
		return start, end, fmt.Errorf("%w: the requested validity window has elapsed", ErrCSRPolicy)
	}
	return start, end, nil
}

// CheckCSRLeaf is asked when a CSR is submitted and again before it is signed,
// whichever protocol it came with.
func (a *Authority) CheckCSRLeaf(ctx context.Context, q store.Querier, caID string, csr CSRLeaf) error {
	if err := a.checkProfile(ctx, q, caID); err != nil {
		return err
	}
	if csr.Request != nil {
		if leaked, err := store.PublicKeyLeaked(ctx, q, csr.Request.PublicKey); err != nil {
			return err
		} else if leaked {
			return fmt.Errorf("%w: %s", ErrCSRPolicy, cause.KeyLeakedReason())
		}
	}
	g, err := store.ActiveIssuingCAGeneration(ctx, q, caID)
	if err != nil {
		return err
	}
	p, err := loadPolicy(ctx, q, caID)
	if err != nil {
		return err
	}
	chain, err := leafChain(g)
	if err != nil {
		return err
	}
	if err := allowedLeafNames(p, chain, csr.DNSNames, csr.IPAddresses); err != nil {
		return fmt.Errorf("%w: %v", ErrCSRPolicy, err)
	}
	now := a.Clock.Now().UTC().Truncate(time.Second)
	start, _, err := csr.window(now, chainExpiry(chain), p.LeafValidityDays)
	if err != nil {
		return err
	}
	for _, parent := range chain {
		if now.Before(parent.NotBefore) || !now.Before(parent.NotAfter) || (csr.NotBefore != nil && start.Before(parent.NotBefore)) {
			return fmt.Errorf("%w: the issuing CA chain cannot cover the requested validity window", ErrCSRPolicy)
		}
	}
	return nil
}

// IssueCSR signs in the caller's admission transaction, after that caller
// checks proof of control or admits a named manual approval. The order ID is
// the idempotency key and the same transaction stores the CRL association.
func (a *Authority) IssueCSR(ctx context.Context, tx *sql.Tx, orderID string, c store.Certificate, csr CSRLeaf) (store.Version, error) {
	if v, err := store.GetVersionByOrder(ctx, tx, orderID); !errors.Is(err, store.ErrNotFound) {
		return v, err
	}
	if csr.Request == nil {
		return store.Version{}, fmt.Errorf("%w: a signed CSR is required", ErrCSRPolicy)
	}
	validated, _, err := pki.ValidateEnrollmentCSR(csr.Request.Raw)
	if err != nil {
		return store.Version{}, fmt.Errorf("%w: %v", ErrCSRPolicy, err)
	}
	if !slices.EqualFunc(validated.DNSNames, csr.DNSNames, strings.EqualFold) ||
		!slices.EqualFunc(validated.IPAddresses, csr.IPAddresses, net.IP.Equal) {
		return store.Version{}, fmt.Errorf("%w: the signed CSR names differ from the approved names", ErrCSRPolicy)
	}
	csr.Request, csr.Enrolled = validated, nil
	return a.issueCSR(ctx, tx, orderID, c, csr)
}

func (a *Authority) issueCSR(ctx context.Context, tx *sql.Tx, orderID string, c store.Certificate, csr CSRLeaf) (store.Version, error) {
	if err := a.CheckCSRLeaf(ctx, tx, c.CAProfileID, csr); err != nil {
		return store.Version{}, err
	}
	g, err := store.ActiveIssuingCAGeneration(ctx, tx, c.CAProfileID)
	if err != nil {
		return store.Version{}, err
	}
	p, err := loadPolicy(ctx, tx, c.CAProfileID)
	if err != nil {
		return store.Version{}, err
	}
	ca, err := store.GetCAProfile(ctx, tx, c.CAProfileID)
	if err != nil {
		return store.Version{}, err
	}
	approved, err := approvedPolicy(ctx, tx, ca.ID, csr.ApprovalID, ca.Environment == store.EnvProduction)
	if errors.Is(err, errNotApproved) {
		return store.Version{}, refuseApproval(&csr, err)
	}
	if err != nil {
		return store.Version{}, err
	}
	if err := a.signLeaf(ctx, tx, engine.Job{ID: orderID}, c, g, p, approved, nil, nil, &csr); err != nil {
		return store.Version{}, err
	}
	return store.GetVersionByOrder(ctx, tx, orderID)
}

// CompletePEM returns the leaf followed by its issuing chain through the root.
func CompletePEM(ctx context.Context, q store.Querier, v store.Version) (string, error) {
	var issuerDER []byte
	var parents string
	err := q.QueryRowContext(ctx, `SELECT g.cert_der,g.chain_pem FROM issuing_ca_versions i
  JOIN issuing_ca_generations g ON g.id=i.generation_id WHERE i.version_id=?`, v.ID).Scan(&issuerDER, &parents)
	if err != nil {
		return "", err
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return "", err
	}
	return v.LeafPEM + string(pki.EncodeCertificatesPEM(issuer)) + parents, nil
}
