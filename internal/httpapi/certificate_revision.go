package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

type revisionDefinition struct {
	Name              string    `json:"name"`
	OwnerTeamID       *string   `json:"ownerTeamId"`
	Environment       string    `json:"environment"`
	CAProfileID       string    `json:"caProfileId"`
	DNSProfileIDs     []string  `json:"dnsProfileIds"`
	KeyPolicy         string    `json:"keyPolicy"`
	RenewBeforeDays   *int      `json:"renewBeforeDays"`
	Names             []string  `json:"names"`
	TemplateID        string    `json:"templateId"`
	TemplateVersionID string    `json:"templateVersionId"`
	CommonName        *string   `json:"commonName"`
	SANs              []pki.SAN `json:"sans"`
}

func (s *Server) previewCertificateRevision(c *call) (int, any, error) {
	var in revisionDefinition
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	return s.certificateRevision(c, in, "")
}

func (s *Server) createCertificateRevision(c *call) (int, any, error) {
	var in struct {
		Definition revisionDefinition `json:"definition"`
		Review     string             `json:"review"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if len(in.Review) != 64 {
		return failed(errBadRequest)
	}
	return s.certificateRevision(c, in.Definition, in.Review)
}

func (s *Server) certificateRevision(c *call, in revisionDefinition, review string) (int, any, error) {
	if in.OwnerTeamID == nil || in.RenewBeforeDays == nil || (in.SANs == nil) != (in.CommonName == nil) {
		return failed(errBadRequest)
	}
	draft := lifecycle.CertificateInput{Name: in.Name, OwnerTeamID: *in.OwnerTeamID, Environment: in.Environment,
		CAProfileID: in.CAProfileID, DNSProfileIDs: in.DNSProfileIDs, KeyPolicy: in.KeyPolicy, RenewBeforeDays: *in.RenewBeforeDays,
		TemplateID: in.TemplateID, TemplateVersionID: in.TemplateVersionID, Names: in.Names}
	if in.CommonName != nil {
		draft.Identity = &pki.Identity{CommonName: *in.CommonName, SANs: in.SANs}
	}
	plan, id, err := s.as(c).ReviseCertificate(c.r.Context(), c.id(), draft, review)
	if err != nil {
		return failed(err)
	}
	if review == "" {
		return ok(plan)
	}
	return made(created{id})
}
