package httpapi

// renameConsumer changes the name a consumer is shown under. The body names
// the current name the administrator saw, so a rename made by someone else in
// the meantime is refused instead of overwritten.
func (s *Server) renameConsumer(c *call) (int, any, error) {
	var in struct {
		Name        *string `json:"name"`
		CurrentName *string `json:"currentName"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Name == nil || in.CurrentName == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).RenameConsumer(c.r.Context(), c.id(), *in.CurrentName, *in.Name); err != nil {
		return failed(err)
	}
	return nothing()
}
