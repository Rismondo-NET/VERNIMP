package authz

import (
	"errors"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrTeamGrantRequired = errors.New("you need a grant from the owner team to submit this request")

func (s Scope) HasTeamGrant(team string) bool {
	return slices.ContainsFunc(s.Teams, func(grant store.TeamGrant) bool {
		return team != "" && grant.TeamID == team && allowsTeamAction(Read, grant.Access)
	})
}

func (s Scope) AuthorizeRequestTeam(team string) (string, error) {
	if team == "" {
		return "", ErrTeamGrantRequired
	}
	if s.Global == Admin {
		return "", nil
	}
	if !s.HasTeamGrant(team) {
		return "", ErrTeamGrantRequired
	}
	return team, nil
}

func (s Scope) RequestReviewTeams() []string {
	var teams []string
	if s.Global != Requester {
		for _, g := range s.Teams {
			if g.Access == TeamManage {
				teams = append(teams, g.TeamID)
			}
		}
	}
	return teams
}

func (s Scope) ReviewRequest(req store.CertificateRequest) (string, error) {
	if Allow(s.Global, Manage) {
		return "", nil
	}
	if req.Production || s.Global == Requester {
		return "", ErrRole
	}
	return s.Authorize(Manage, req.TeamID)
}

func (s Scope) ReadRequest(req store.CertificateRequest, actorID string) bool {
	if req.RequesterID == actorID {
		return true
	}
	_, err := s.ReviewRequest(req)
	return err == nil
}
