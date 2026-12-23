package httpapi

import "github.com/Rismondo-NET/VERNIMP/internal/authn"

const recoverPath = "/api/v1/session/recover"

// recoverAdmin sets a new password for a local administrator with the one-use
// code that a root command on the server showed. It opens no session: the
// person signs in with the new password next.
func (s *Server) recoverAdmin(c *call) (int, any, error) {
	var in struct {
		Code     secretField `json:"code"`
		Username string      `json:"username"`
		Password secretField `json:"password"`
	}
	defer in.Code.value.Zero()
	defer in.Password.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if s.RecoverAdmin == nil {
		return failed(authn.ErrRecovery)
	}
	if err := s.RecoverAdmin(c.r.Context(), in.Code.value, in.Username, in.Password.value); err != nil {
		return failed(err)
	}
	if c.refund != nil {
		c.refund()
	}
	return ok(map[string]string{"username": in.Username})
}
