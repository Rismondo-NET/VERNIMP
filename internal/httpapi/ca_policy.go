package httpapi

import (
	"errors"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

func (s *Server) caPolicy(c *call) (int, any, error) {
	ctx := c.r.Context()
	p, err := s.as(c).GetCAPolicy(ctx, c.id())
	if err != nil {
		return failed(err)
	}
	var people []string
	for _, r := range p.History {
		people = append(people, r.CreatedBy)
	}
	names, err := s.objectNames(c, people)
	if err != nil {
		return failed(err)
	}
	type revision struct {
		lifecycle.CAPolicyRevision
		CreatedByName string `json:"createdByName,omitempty"`
	}
	history := []revision{}
	for _, r := range p.History {
		v := revision{r, names[r.CreatedBy]}
		if !authz.VisibleOwner(ctx, "") { // a team member does not see who administers the CA
			v.CreatedBy, v.CreatedByName = "", ""
		}
		history = append(history, v)
	}
	return ok(struct {
		lifecycle.CAPolicy
		History []revision `json:"history"`
	}{p, history})
}

func (s *Server) reviewCAPolicy(c *call) (int, any, error) {
	var in lifecycle.CAPolicyInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	found, err := s.as(c).ReviewCAPolicy(c.r.Context(), c.id(), in)
	if err != nil {
		return refusedPolicy(err)
	}
	return ok(found)
}

func (s *Server) changeCAPolicy(c *call) (int, any, error) {
	var in lifecycle.CAPolicyInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).ChangeCAPolicy(c.r.Context(), c.id(), in); err != nil {
		return refusedPolicy(err)
	}
	return nothing()
}

// refusedPolicy names the field that the certificate of the CA does not allow.
func refusedPolicy(err error) (int, any, error) {
	if refused, ok := errors.AsType[*issuingca.Refused](err); ok {
		return http.StatusBadRequest, map[string]string{"error": refused.Message, "field": refused.Field}, nil
	}
	return failed(err)
}
