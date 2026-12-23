package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/lifecycle"

func (s *Server) setDeliveryWindow(c *call) (int, any, error) {
	var in struct {
		Current  *string `json:"current"`
		Days     *string `json:"days"`
		StartUTC *string `json:"startUtc"`
		EndUTC   *string `json:"endUtc"`
		TimeZone string  `json:"timeZone"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Current == nil || in.Days == nil || in.StartUTC == nil || in.EndUTC == nil {
		return failed(errBadRequest)
	}
	window := lifecycle.DeliveryWindow{Days: *in.Days, StartUTC: *in.StartUTC, EndUTC: *in.EndUTC, TimeZone: in.TimeZone}
	if err := s.as(c).SetDeliveryWindow(c.r.Context(), c.id(), *in.Current, window); err != nil {
		return failed(err)
	}
	return nothing()
}
