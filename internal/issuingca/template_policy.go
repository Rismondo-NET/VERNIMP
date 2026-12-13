package issuingca

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

func (p Policy) templateLimit() templates.Policy {
	limit := templates.Policy{KeyUsages: p.KeyUsages}
	for _, usage := range p.extendedKeyUsages() {
		switch usage {
		case x509.ExtKeyUsageServerAuth:
			// RDP is a server use. An EKU-constrained chain must also allow its OID.
			limit.ExtendedKeyUsages = append(limit.ExtendedKeyUsages, "server_auth", "rdp")
		case x509.ExtKeyUsageClientAuth:
			limit.ExtendedKeyUsages = append(limit.ExtendedKeyUsages, "client_auth")
		}
	}
	if p.AllowKerberosLogon {
		limit.ExtendedKeyUsages = append(limit.ExtendedKeyUsages, "kdc_auth", "smartcard_logon")
	}
	return limit
}

func applyTemplateUsageBounds(leaf *x509.Certificate, p Policy, chain []*x509.Certificate, t templates.Policy) error {
	limit := p.templateLimit()
	if !slices.Contains(t.KeyUsages, "digital_signature") {
		return fmt.Errorf("a template must include digital signature")
	}
	if len(t.ExtendedKeyUsages) == 0 ||
		slices.ContainsFunc(t.KeyUsages, func(u string) bool { return !slices.Contains(limit.KeyUsages, u) }) ||
		slices.ContainsFunc(t.ExtendedKeyUsages, func(u string) bool { return !slices.Contains(limit.ExtendedKeyUsages, u) }) {
		return fmt.Errorf("the template exceeds the CA profile's allowed key usages or extended key usages")
	}
	keys, usage, extra := t.Usages()
	allowedKeys, allowedUsage, allowedExtra := limit.Usages()
	for _, issuer := range chain {
		if len(issuer.ExtKeyUsage)+len(issuer.UnknownExtKeyUsage) == 0 || slices.Contains(issuer.ExtKeyUsage, x509.ExtKeyUsageAny) {
			continue
		}
		if slices.ContainsFunc(usage, func(u x509.ExtKeyUsage) bool { return !slices.Contains(issuer.ExtKeyUsage, u) }) ||
			slices.ContainsFunc(extra, func(oid asn1.ObjectIdentifier) bool {
				return !slices.ContainsFunc(issuer.UnknownExtKeyUsage, oid.Equal)
			}) {
			return fmt.Errorf("the template exceeds an issuing chain certificate's extended key usages")
		}
	}
	leaf.KeyUsage = keys & allowedKeys & leaf.KeyUsage
	leaf.ExtKeyUsage = slices.DeleteFunc(usage, func(u x509.ExtKeyUsage) bool { return !slices.Contains(allowedUsage, u) })
	leaf.UnknownExtKeyUsage = slices.DeleteFunc(extra, func(oid asn1.ObjectIdentifier) bool { return !slices.ContainsFunc(allowedExtra, oid.Equal) })
	return nil
}

func (a *Authority) ValidateTemplatePolicy(ctx context.Context, q store.Querier, caID string, t templates.Policy) error {
	p, err := loadPolicy(ctx, q, caID)
	if err != nil {
		return err
	}
	if t.ValidityDays > p.LeafValidityDays {
		return fmt.Errorf("validityDays exceeds the CA profile's %d-day limit", p.LeafValidityDays)
	}
	var chain []*x509.Certificate
	g, err := store.ActiveIssuingCAGeneration(ctx, q, caID)
	switch {
	case err == nil:
		chain, err = leafChain(g)
		if err != nil {
			return err
		}
	case errors.Is(err, store.ErrNotFound):
		kind, err := store.IssuingCAKind(ctx, q, caID)
		if err != nil {
			return err
		}
		if kind == store.IssuingSubordinate {
			return fmt.Errorf("activate the subordinate CA before saving a template so its issuing chain can be checked")
		}
	default:
		return err
	}
	return applyTemplateUsageBounds(&x509.Certificate{}, p, chain, t)
}

func (a *Authority) EnableTemplateLogon(ctx context.Context, q store.Querier, id string) error {
	if _, err := q.ExecContext(ctx, `UPDATE issuing_ca_profiles SET policy=json_set(policy,'$.allowKerberosLogon',json('true')) WHERE ca_profile_id=?`, id); err != nil {
		return err
	}
	return store.SeedCertificateTemplates(ctx, q, id, "domain-controller")
}
