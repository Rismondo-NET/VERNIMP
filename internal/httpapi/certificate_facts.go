package httpapi

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// certificateFacts is what certificateView shows of a certificate beyond its
// row and versions, by certificate.
type certificateFacts struct {
	sources   map[string]acmeserver.InventorySource
	requested map[string]bool // whoever sent the CSR holds the key
	pins      map[string]store.TemplatePin
	plans     map[string]lifecycle.RenewalPlan
	needs     map[string]*lifecycle.RenewalApproval
}

// loadCertificateFacts reads them for all certificates of an answer at once, so
// that a list takes as many statements as one certificate. sn.heads has to hold
// their newest versions.
func (s *Server) loadCertificateFacts(ctx context.Context, sn *snapshot, certs []store.Certificate) error {
	q, f := s.db(), &sn.facts
	ids := make([]string, len(certs))
	for i, c := range certs {
		ids[i] = c.ID
	}
	var err error
	if f.sources, err = acmeserver.CertificateSources(ctx, q, ids); err != nil {
		return err
	}
	if f.requested, err = store.PublicCSRHolders(ctx, q, ids); err != nil {
		return err
	}
	if f.pins, err = store.CertificateTemplatePins(ctx, q, certs); err != nil {
		return err
	}
	// A client that holds the key renews by itself.
	var ours []store.Certificate
	for _, c := range certs {
		if f.sources[c.ID].Source == "" {
			ours = append(ours, c)
		}
	}
	if f.plans, err = s.Service.RenewalPlansForReport(ctx, ours, sn.heads, sn.now); err != nil {
		return err
	}
	f.needs, err = s.Service.RenewalApprovals(ctx, ours, f.plans)
	return err
}
