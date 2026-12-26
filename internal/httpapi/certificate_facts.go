package httpapi

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// certificateFacts is what certificateView shows of a certificate beyond its
// row and versions, by certificate.
type certificateFacts struct {
	sources   map[string]acmeserver.InventorySource
	enrolled  map[string]store.Enrolled
	requested map[string]bool // whoever sent the CSR holds the key
	// keyComputers have a name only for a person who may see the system.
	keyComputers map[string]nameRef
	// registrations have a name only for a person who may read the profiles.
	registrations map[string][]registrationView
	pins          map[string]store.TemplatePin
	plans         map[string]lifecycle.RenewalPlan
	needs         map[string]*lifecycle.RenewalApproval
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
	if f.enrolled, err = store.Categories(ctx, q, ids); err != nil {
		return err
	}
	if f.requested, err = store.PublicCSRHolders(ctx, q, ids); err != nil {
		return err
	}
	if f.keyComputers, err = s.keyComputers(ctx, ids); err != nil {
		return err
	}
	if f.registrations, err = s.registrations(ctx, ids); err != nil {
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

// keyComputers are the computers that make the private keys of certificates.
func (s *Server) keyComputers(ctx context.Context, ids []string) (map[string]nameRef, error) {
	computers, err := store.KeyComputers(ctx, s.db(), ids)
	if err != nil {
		return nil, err
	}
	global := authz.VisibleOwner(ctx, "")
	out := make(map[string]nameRef, len(computers))
	for id, k := range computers {
		out[id] = nameRef{}
		if global || k.Granted {
			out[id] = nameRef{ID: k.ID, Name: k.Name}
		}
	}
	return out, nil
}

// registrationView is a SCEP or EST profile that answers devices with the
// certificate.
type registrationView struct {
	nameRef
	Protocol string `json:"protocol"`
}

func (s *Server) registrations(ctx context.Context, ids []string) (map[string][]registrationView, error) {
	profiles, err := store.RegistrationProfilesOf(ctx, s.db(), ids)
	if err != nil {
		return nil, err
	}
	global := authz.VisibleOwner(ctx, "")
	out := make(map[string][]registrationView, len(profiles))
	for id, all := range profiles {
		for _, p := range all {
			v := registrationView{Protocol: p.Protocol}
			if global {
				v.nameRef = nameRef{ID: p.ID, Name: p.Name}
			}
			out[id] = append(out[id], v)
		}
	}
	return out, nil
}
