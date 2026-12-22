package httpapi

import (
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// caReissueStart names the certificates to reissue as they were reviewed.
type caReissueStart struct {
	lifecycle.CAReissueInput
	Certificates []lifecycle.CAReissueChoice `json:"certificates"`
}

// confirmed is what a person confirms when production certificates are among
// them: one approval for each.
func (r caReissueStart) confirmed(id string) any {
	return struct {
		Purpose     string `json:"purpose"`
		CAProfileID string `json:"caProfileId"`
		caReissueStart
	}{"ca_reissue.start", id, r}
}

// caReissue shows the open reissue of a CA, or its last one.
func (s *Server) caReissue(c *call) (int, any, error) {
	out, err := s.as(c).CAReissue(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"reissue": out})
}

func (s *Server) reviewCAReissue(c *call) (int, any, error) {
	var in lifecycle.CAReissueInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	out, err := s.as(c).ReviewCAReissue(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) startCAReissue(c *call) (int, any, error) {
	ctx := c.r.Context()
	if c.token == "" || approval.IsMCP(ctx) {
		return failed(errForbidden)
	}
	var in struct {
		confirmation
		caReissueStart
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	production, err := s.as(c).CheckCAReissue(ctx, c.id(), in.CAReissueInput, in.Certificates)
	if err != nil {
		return failed(err)
	}
	if production {
		if ctx, err = s.actionConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, "ca_reissue.start", in.confirmed(c.id())); err != nil {
			return failed(err)
		}
	}
	out, err := s.as(c).StartCAReissue(ctx, c.id(), in.CAReissueInput, in.Certificates)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"reissue": out})
}

// reauthCAReissue sends a directory user to sign in again for exactly these
// certificates.
func (s *Server) reauthCAReissue(c *call) (int, any, error) {
	var in caReissueStart
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	if _, err := s.as(c).CheckCAReissue(c.r.Context(), c.id(), in.CAReissueInput, in.Certificates); err != nil {
		return failed(err)
	}
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeAdministration, in.confirmed(c.id()))
	return s.leaveToConfirm(c, departure, err)
}

func (s *Server) setCAReissueState(c *call) (int, any, error) {
	var in struct {
		State string `json:"state"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SetCAReissueState(c.r.Context(), c.id(), in.State); err != nil {
		return failed(err)
	}
	return ok(map[string]string{"state": in.State})
}
