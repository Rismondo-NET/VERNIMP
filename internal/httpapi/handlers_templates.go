package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

func templateView(t store.CertificateTemplate) store.CertificateTemplate {
	t.ExtendedKeyUsages = list(t.ExtendedKeyUsages)
	t.KeyUsages = list(t.KeyUsages)
	t.AllowedNamePatterns = list(t.AllowedNamePatterns)
	if t.SubjectFields == nil {
		t.SubjectFields = map[string]templates.FieldRule{}
	}
	return t
}

func (s *Server) listCertificateTemplates(c *call) (int, any, error) {
	t, err := s.as(c).ListCertificateTemplates(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	for i := range t {
		t[i] = templateView(t[i])
	}
	return ok(map[string]any{"templates": t})
}

func (s *Server) getCertificateTemplate(c *call) (int, any, error) {
	t, err := s.as(c).GetCertificateTemplate(c.r.Context(), c.id(), c.r.PathValue("templateId"))
	if err != nil {
		return failed(err)
	}
	return ok(templateView(t))
}

func (s *Server) saveCertificateTemplate(c *call) (int, any, error) {
	var in lifecycle.CertificateTemplateInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	id := c.r.PathValue("templateId")
	t, err := s.as(c).SaveCertificateTemplate(c.r.Context(), c.id(), id, in)
	if err != nil {
		return failed(err)
	}
	if id == "" {
		return made(created{t.ID})
	}
	return ok(templateView(t))
}

func (s *Server) deleteCertificateTemplate(c *call) (int, any, error) {
	if err := s.as(c).DeleteCertificateTemplate(c.r.Context(), c.id(), c.r.PathValue("templateId")); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) assignCertificateTemplates(c *call) (int, any, error) {
	var in lifecycle.TemplateAssignment
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).AssignCertificateTemplates(c.r.Context(), c.id(), in); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) enableCATemplateLogon(c *call) (int, any, error) {
	if err := s.as(c).EnableCATemplateLogon(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}
