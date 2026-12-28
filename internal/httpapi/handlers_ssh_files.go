package httpapi

import (
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
)

func (s *Server) sshHosts(c *call) (int, any, error) {
	items, err := s.as(c).SSHHosts(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(struct {
		Items []discovery.SSHHost `json:"items"`
	}{items})
}

func (s *Server) createSSH(c *call) (int, any, error) { return s.editSSH(c, "create") }

func (s *Server) updateSSH(c *call) (int, any, error) { return s.editSSH(c, "update") }

func (s *Server) replaceSSH(c *call) (int, any, error) { return s.editSSH(c, "replace") }

func (s *Server) deleteSSH(c *call) (int, any, error) { return s.editSSH(c, "delete") }

func (s *Server) editSSH(c *call, action string) (int, any, error) {
	var in discovery.SSHInput
	switch action {
	case "delete":
		revision, err := strconv.Atoi(c.r.URL.Query().Get("revision"))
		if err != nil || revision < 1 {
			return failed(errBadRequest)
		}
		in.Revision = revision
	case "replace":
		var body struct {
			Revision int `json:"revision"`
		}
		if err := decode(c, &body); err != nil {
			return failed(err)
		}
		in.Revision = body.Revision
	default:
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
	}
	h, err := s.as(c).EditSSH(c.r.Context(), c.id(), action, in)
	if err != nil {
		return failed(err)
	}
	if action == "delete" {
		return nothing()
	}
	if action == "create" {
		return http.StatusCreated, h, nil
	}
	return ok(h)
}

func (s *Server) runSSH(c *call) (int, any, error) {
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	job, err := s.as(c).RunSSH(c.r.Context(), c.id(), key)
	if err != nil {
		return failed(err)
	}
	return http.StatusAccepted, viewJob(job), nil
}
