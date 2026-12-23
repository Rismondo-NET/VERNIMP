package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// certificateChange describes a certificate as it is to be. Its display name,
// owner and renewal time are changed elsewhere.
type certificateChange struct {
	CAProfileID       string   `json:"caProfileId"`
	DNSProfileIDs     []string `json:"dnsProfileIds"`
	KeyPolicy         string   `json:"keyPolicy"`
	TemplateID        string   `json:"templateId"`
	TemplateVersionID string   `json:"templateVersionId"`
	Names             []string `json:"names"`
	// CommonName and SANs replace Names for a certificate with typed names.
	CommonName *string   `json:"commonName"`
	SANs       []pki.SAN `json:"sans"`
}

func (d certificateChange) input() (lifecycle.CertificateInput, error) {
	in := lifecycle.CertificateInput{CAProfileID: d.CAProfileID, DNSProfileIDs: d.DNSProfileIDs, KeyPolicy: d.KeyPolicy,
		TemplateID: d.TemplateID, TemplateVersionID: d.TemplateVersionID, Names: d.Names}
	if (d.SANs == nil) != (d.CommonName == nil) || d.KeyPolicy == "" {
		return in, errBadRequest
	}
	if d.CommonName != nil {
		in.Identity = &pki.Identity{CommonName: *d.CommonName, SANs: d.SANs}
	}
	return in, nil
}

// confirmedChange is the change as it was reviewed.
type confirmedChange struct {
	Change certificateChange `json:"change"`
	Review string            `json:"review"`
}

func (d confirmedChange) confirmed(id string) any {
	return struct {
		Purpose       string `json:"purpose"`
		CertificateID string `json:"certificateId"`
		confirmedChange
	}{"certificate.change", id, d}
}

func (s *Server) reviewCertificateChange(c *call) (int, any, error) {
	var d certificateChange
	if err := decode(c, &d); err != nil {
		return failed(err)
	}
	in, err := d.input()
	if err != nil {
		return failed(err)
	}
	plan, err := s.as(c).ReviewCertificateChange(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(plan)
}

// changeCertificate orders the change. For production a person confirms it, and
// that approves the order and its delivery.
func (s *Server) changeCertificate(c *call) (int, any, error) {
	ctx := c.r.Context()
	if c.token == "" || approval.IsMCP(ctx) {
		return failed(errForbidden)
	}
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	var body struct {
		confirmation
		confirmedChange
	}
	defer func() { body.OwnPassword.value.Zero() }()
	if err := decode(c, &body); err != nil {
		return failed(err)
	}
	in, err := body.Change.input()
	if err != nil {
		return failed(err)
	}
	plan, err := s.as(c).ReviewCertificateChange(ctx, c.id(), in)
	if err != nil {
		return failed(err)
	}
	if plan.Production && plan.Review == body.Review {
		if ctx, err = s.actionConfirmation(c, body.OwnPassword, body.ReauthID, authn.PurposeAdministration, "certificate.change", body.confirmed(c.id())); err != nil {
			return failed(err)
		}
	}
	j, isNew, err := s.as(c).ChangeCertificate(ctx, c.id(), key, in, body.Review)
	if err != nil {
		return failed(err)
	}
	return accepted(j, "", isNew)
}

// reauthCertificateChange sends a directory user to sign in again for exactly
// this change.
func (s *Server) reauthCertificateChange(c *call) (int, any, error) {
	var body confirmedChange
	if err := decode(c, &body); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	in, err := body.Change.input()
	if err != nil {
		return failed(err)
	}
	if _, err := s.as(c).ReviewCertificateChange(c.r.Context(), c.id(), in); err != nil {
		return failed(err)
	}
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeAdministration, body.confirmed(c.id()))
	return s.leaveToConfirm(c, departure, err)
}
