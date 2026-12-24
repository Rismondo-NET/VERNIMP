package httpapi

// reviewOrderClosure reads a stopped order back at the CA and says what
// closing it would do. It changes nothing.
func (s *Server) reviewOrderClosure(c *call) (int, any, error) {
	out, err := s.as(c).ReviewOrderClosure(c.r.Context(), c.id())
	return answer(out, err)
}

// closeOrder ends a stopped order under the outcome that was reviewed.
func (s *Server) closeOrder(c *call) (int, any, error) {
	var in struct {
		Outcome      string `json:"outcome"`
		PauseRenewal bool   `json:"pauseRenewal"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	out, err := s.as(c).CloseOrder(c.r.Context(), c.id(), in.Outcome, in.PauseRenewal)
	return answer(out, err)
}
