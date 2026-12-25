package issuingca

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// backdating is how long before its signature a certificate starts, for a
// device whose clock is a little slow. It counts against no limit.
const backdating = 5 * time.Minute

// errNotApproved is the end of a sentence that says what the approval lacks.
var errNotApproved = errors.New("the approval does not cover it")

// approvedPolicy is what the CA was allowed to issue when the approval was
// given. It is nil without an approval, which only a CA outside production has.
func approvedPolicy(ctx context.Context, q store.Querier, caID, approvalID string, production bool) (*Policy, error) {
	if approvalID == "" {
		if production {
			return nil, fmt.Errorf("%w: a production CA signs nothing without one", errNotApproved)
		}
		return nil, nil
	}
	var id string
	if err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT ca_policy FROM approvals WHERE id=?),'')`, approvalID).Scan(&id); err != nil {
		return nil, err
	}
	return policyOfVersion(ctx, q, caID, id)
}

func policyOfVersion(ctx context.Context, q store.Querier, caID, id string) (*Policy, error) {
	v, err := store.GetIssuingCAPolicyVersion(ctx, q, id)
	if errors.Is(err, store.ErrNotFound) || err == nil && v.CAProfileID != caID {
		return nil, fmt.Errorf("%w: it was given for another CA", errNotApproved)
	}
	if err != nil {
		return nil, err
	}
	var p Policy
	err = json.Unmarshal([]byte(v.Policy), &p)
	return &p, err
}

// refuseApproval says that only the approval is missing something. A job waits
// for a new one. A protocol answers its client with the reason.
func refuseApproval(csr *CSRLeaf, err error) error {
	if csr != nil {
		return fmt.Errorf("%w: %v. %s", ErrCSRPolicy, err, approval.OtherLimits)
	}
	return &engine.Parked{Reason: approval.OtherLimits, Code: cause.ApprovalMissing, Evidence: map[string]any{"why": err.Error()}}
}

// within is what p and the policy of an approval both allow. Names are checked
// against each of them, so the patterns only say whether there are any.
func (p Policy) within(approved *Policy) (Policy, error) {
	if approved == nil {
		return p, nil
	}
	p.LeafValidityDays = min(p.LeafValidityDays, approved.LeafValidityDays)
	p.AllowKerberosLogon = p.AllowKerberosLogon && approved.AllowKerberosLogon
	p.KeyUsages = slices.DeleteFunc(slices.Clone(p.KeyUsages), func(u string) bool { return !slices.Contains(approved.KeyUsages, u) })
	if len(p.AllowedNamePatterns) == 0 {
		p.AllowedNamePatterns = approved.AllowedNamePatterns
	}
	switch {
	case p.EKUTemplate == approved.EKUTemplate || approved.EKUTemplate == "tls_both":
	case p.EKUTemplate == "tls_both":
		p.EKUTemplate = approved.EKUTemplate
	default:
		return p, fmt.Errorf("%w: it was given while the CA issued other certificates", errNotApproved)
	}
	return p, nil
}

// checkFinished is the last look at a signed certificate before it is stored.
// It holds however the certificate was put together.
func (p Policy) checkFinished(leaf *x509.Certificate, chain []*x509.Certificate, now time.Time) error {
	keys, usage, extra := p.templateLimit().Usages()
	if leaf.KeyUsage&^keys != 0 || slices.ContainsFunc(leaf.ExtKeyUsage, func(u x509.ExtKeyUsage) bool { return !slices.Contains(usage, u) }) ||
		slices.ContainsFunc(leaf.UnknownExtKeyUsage, func(oid asn1.ObjectIdentifier) bool { return !slices.ContainsFunc(extra, oid.Equal) }) {
		return errors.New("the certificate has a use that the CA does not issue")
	}
	for _, issuer := range chain {
		if !issuerAllows(issuer, leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage) {
			return errors.New("the certificate has a use that a certificate of its chain does not allow")
		}
	}
	start := leaf.NotBefore
	if start.Before(now) {
		start = now
	}
	if leaf.NotAfter.After(start.Add(time.Duration(p.LeafValidityDays) * day)) {
		return errors.New("the certificate is valid for longer than the CA allows")
	}
	return allowedLeafNames(p, chain, leaf.DNSNames, leaf.IPAddresses)
}

// issuerAllows says whether the extended key usages of a CA certificate allow
// these. Without any it allows all of them.
func issuerAllows(issuer *x509.Certificate, usage []x509.ExtKeyUsage, extra []asn1.ObjectIdentifier) bool {
	if len(issuer.ExtKeyUsage)+len(issuer.UnknownExtKeyUsage) == 0 || slices.Contains(issuer.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return true
	}
	return !slices.ContainsFunc(usage, func(u x509.ExtKeyUsage) bool { return !slices.Contains(issuer.ExtKeyUsage, u) }) &&
		!slices.ContainsFunc(extra, func(oid asn1.ObjectIdentifier) bool {
			return !slices.ContainsFunc(issuer.UnknownExtKeyUsage, oid.Equal)
		})
}
