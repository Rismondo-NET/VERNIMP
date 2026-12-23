package httpapi

import (
	"fmt"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// previewRenewalDefault says what another default renewal time would change.
// It changes nothing.
func (s *Server) previewRenewalDefault(c *call) (int, any, error) {
	share, err := strconv.Atoi(c.r.URL.Query().Get("sharePercent"))
	if err != nil {
		return failed(fmt.Errorf("%w: sharePercent must be a number", lifecycle.ErrInvalid))
	}
	change, err := s.as(c).PreviewRenewalDefault(c.r.Context(), share)
	if err != nil {
		return failed(err)
	}
	return ok(change)
}

// setRenewalDefault requires the value the administrator saw, so that a change
// by another administrator is never overwritten unseen.
func (s *Server) setRenewalDefault(c *call) (int, any, error) {
	var in struct {
		Share   *int `json:"sharePercent"`
		Current *int `json:"currentSharePercent"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Share == nil || in.Current == nil {
		return failed(errBadRequest)
	}
	change, err := s.as(c).SetRenewalDefault(c.r.Context(), *in.Current, *in.Share)
	if err != nil {
		return failed(err)
	}
	return ok(change)
}
