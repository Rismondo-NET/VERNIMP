package httpapi

import "net/http"

func (s *Server) retryIssuingCRL(c *call) (int, any, error) {
	if err := s.as(c).RetryIssuingCRL(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return http.StatusAccepted, nil, nil
}
