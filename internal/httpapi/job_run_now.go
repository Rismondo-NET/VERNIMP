package httpapi

// runJobNow brings the next attempt of a waiting job forward.
func (s *Server) runJobNow(c *call) (int, any, error) {
	j, err := s.as(c).RunJobNow(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return accepted(j, "", false)
}
