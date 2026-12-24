package httpapi

import "net/http"

// runJobNow brings the next attempt of a waiting job forward. With the places
// that a person was shown it starts a delivery that waits for its time.
func (s *Server) runJobNow(c *call) (int, any, error) {
	var in struct {
		ReviewedBindings []string `json:"reviewedBindings"`
	}
	if c.r.ContentLength != 0 {
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
	}
	j, started, err := s.as(c).RunJobNow(c.r.Context(), c.id(), in.ReviewedBindings)
	if err != nil {
		return failed(err)
	}
	return http.StatusAccepted, jobAccepted{JobID: j.ID, Started: started, State: j.State}, nil
}
