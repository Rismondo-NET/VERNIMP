package httpapi

// setRenewalTiming changes the days before expiry at which a certificate
// renews. currentRenewBeforeDays is required, so a setting changed by another
// administrator is never overwritten unseen.
func (s *Server) setRenewalTiming(c *call) (int, any, error) {
	var in struct {
		RenewBeforeDays *int `json:"renewBeforeDays"`
		Current         *int `json:"currentRenewBeforeDays"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.RenewBeforeDays == nil || in.Current == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetRenewalTiming(c.r.Context(), c.id(), *in.Current, *in.RenewBeforeDays); err != nil {
		return failed(err)
	}
	return nothing()
}
