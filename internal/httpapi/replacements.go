package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/lifecycle"

func (s *Server) moveConsumer(c *call) (int, any, error) {
	var in struct {
		CurrentConnectionProfileID string  `json:"currentConnectionProfileId"`
		ConnectionProfileID        string  `json:"connectionProfileId"`
		Environment                string  `json:"environment"`
		OwnerTeamID                *string `json:"ownerTeamId"`
		ReplacementName            *string `json:"replacementName"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.OwnerTeamID == nil {
		return failed(errBadRequest)
	}
	move := lifecycle.ConsumerMove{CurrentConnectionProfileID: in.CurrentConnectionProfileID, ConnectionProfileID: in.ConnectionProfileID, Environment: in.Environment, OwnerTeamID: *in.OwnerTeamID}
	if in.ReplacementName != nil {
		if *in.ReplacementName == "" {
			return failed(errBadRequest)
		}
		move.ReplacementName = *in.ReplacementName
	}
	out, err := s.as(c).MoveConsumer(c.r.Context(), c.id(), move)
	if err != nil {
		return failed(err)
	}
	if out.ID == c.id() {
		return ok(created{out.ID})
	}
	return made(created{out.ID})
}

func (s *Server) replaceCertificateNames(c *call) (int, any, error) {
	var in struct {
		OwnerTeamID *string  `json:"ownerTeamId"`
		Name        string   `json:"name"`
		Names       []string `json:"names"`
		CommonName  *string  `json:"commonName"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.OwnerTeamID == nil {
		return failed(errBadRequest)
	}
	out, err := s.as(c).ReplaceCertificateNames(c.r.Context(), c.id(), *in.OwnerTeamID, in.Name, in.Names, in.CommonName)
	if err != nil {
		return failed(err)
	}
	return made(created{out.ID})
}
