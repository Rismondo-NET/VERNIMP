package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/lifecycle"

func (s *Server) updateCAProfile(c *call) (int, any, error) {
	var in struct {
		Revision       string  `json:"revision"`
		DirectoryURL   string  `json:"directoryUrl"`
		ContactEmail   *string `json:"contactEmail"`
		TLSRootsPEM    *string `json:"tlsRootsPem"`
		IssuerRootsPEM *string `json:"issuerRootsPem"`
		AllowLoopback  *bool   `json:"allowLoopback"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	// A missing trust field must never fall back to system trust.
	if in.Revision == "" || in.DirectoryURL == "" || in.ContactEmail == nil || in.TLSRootsPEM == nil || in.IssuerRootsPEM == nil || in.AllowLoopback == nil {
		return failed(errBadRequest)
	}
	err := s.as(c).UpdateCAProfile(c.r.Context(), c.id(), lifecycle.ACMEProfileUpdate{
		Revision: in.Revision, DirectoryURL: in.DirectoryURL, ContactEmail: *in.ContactEmail,
		TLSRootsPEM: *in.TLSRootsPEM, IssuerRootsPEM: *in.IssuerRootsPEM, AllowLoopback: *in.AllowLoopback,
	})
	if err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) testCAProfile(c *call) (int, any, error) {
	if c.r.ContentLength != 0 {
		var in *struct{}
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
		if in == nil {
			return failed(errBadRequest)
		}
	}
	result, err := s.as(c).TestCAProfile(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(result)
}
