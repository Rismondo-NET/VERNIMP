package httpapi

func (s *Server) previewBindingSwitch(c *call) (int, any, error) {
	var in struct {
		CertificateID string `json:"certificateId"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	review, err := s.as(c).PreviewBindingSwitch(c.r.Context(), c.id(), c.r.PathValue("bindingId"), in.CertificateID)
	if err != nil {
		return bindingRefused(err)
	}
	return ok(review)
}

func (s *Server) switchBinding(c *call) (int, any, error) {
	var in struct {
		CertificateID string `json:"certificateId"`
		ReviewToken   string `json:"reviewToken"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	result, err := s.as(c).SwitchBinding(c.r.Context(), c.id(), c.r.PathValue("bindingId"), in.CertificateID, in.ReviewToken)
	if err != nil {
		return bindingRefused(err)
	}
	return ok(created{result.BindingID})
}
