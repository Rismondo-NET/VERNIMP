package httpapi

import (
	"net/http"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type teamMemberInput struct {
	Source    string `json:"source"`
	Principal string `json:"principal"`
	Access    string `json:"access"`
}

type teamInput struct {
	Name                 string            `json:"name"`
	AllowedNamePatterns  []string          `json:"allowedNamePatterns"`
	MemberSources        []teamMemberInput `json:"memberSources"`
	CAProfileIDs         []string          `json:"caProfileIds"`
	DNSProfileIDs        []string          `json:"dnsProfileIds"`
	ConnectionProfileIDs []string          `json:"connectionProfileIds"`
}

type teamView struct {
	ID string `json:"id"`
	teamInput
}

type teamAccessView struct {
	ID                   string               `json:"id"`
	Name                 string               `json:"name"`
	Access               string               `json:"access"`
	CAProfiles           []teamCAProfileView  `json:"caProfiles"`
	DNSProfiles          []nameRef            `json:"dnsProfiles"`
	CanCreateCertificate bool                 `json:"canCreateCertificate"`
	Connections          []teamConnectionView `json:"connections"`
}

type teamCAProfileView struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

type teamConnectionView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Environment string `json:"environment"`
	State       string `json:"state"`
}

func (s *Server) teamAccess(c *call) (int, any, error) {
	if c.user.Role == string(authz.Requester) {
		return failed(authz.ErrRole)
	}
	ctx := c.r.Context()
	out := make([]teamAccessView, 0, len(c.user.TeamGrants))
	scope := authz.Scope{Teams: c.user.TeamGrants}
	for _, grant := range c.user.TeamGrants {
		if _, err := scope.Authorize(authz.Read, grant.TeamID); err != nil {
			continue
		}
		team, err := store.GetTeam(ctx, s.db(), grant.TeamID)
		if err != nil {
			return failed(err)
		}
		view := teamAccessView{ID: team.ID, Name: team.Name, Access: grant.Access,
			CAProfiles: []teamCAProfileView{}, DNSProfiles: []nameRef{}, Connections: []teamConnectionView{}}
		if _, err := scope.Authorize(authz.Manage, team.ID); err == nil {
			profiles, err := store.TeamProfileAccess(ctx, s.db(), team.ID)
			if err != nil {
				return failed(err)
			}
			view.CanCreateCertificate = len(team.AllowedNamePatterns) > 0 && len(profiles.CA) > 0
			for _, id := range profiles.CA {
				profile, err := store.GetCAProfile(ctx, s.db(), id)
				if err != nil {
					return failed(err)
				}
				view.CAProfiles = append(view.CAProfiles, teamCAProfileView{ID: profile.ID, Name: profile.Name, Source: profile.Source})
			}
			for _, id := range profiles.DNS {
				profile, err := store.GetDNSProfile(ctx, s.db(), id)
				if err != nil {
					return failed(err)
				}
				view.DNSProfiles = append(view.DNSProfiles, nameRef{ID: profile.ID, Name: profile.Name})
			}
			for _, id := range profiles.Connections {
				profile, err := store.GetConnectionProfile(ctx, s.db(), id)
				if err != nil {
					return failed(err)
				}
				view.Connections = append(view.Connections, teamConnectionView{
					ID: profile.ID, Name: profile.Name, Kind: profile.Adapter,
					Environment: profile.Environment, State: profile.Status,
				})
			}
		}
		out = append(out, view)
	}
	return ok(map[string]any{"teams": out})
}

func (s *Server) listTeams(c *call) (int, any, error) {
	ctx := c.r.Context()
	teams, err := store.ListTeams(ctx, s.db())
	if err != nil {
		return failed(err)
	}
	out := make([]teamView, 0, len(teams))
	for _, team := range teams {
		sources, err := store.TeamMemberSources(ctx, s.db(), team.ID)
		if err != nil {
			return failed(err)
		}
		profiles, err := store.TeamProfileAccess(ctx, s.db(), team.ID)
		if err != nil {
			return failed(err)
		}
		members := make([]teamMemberInput, 0, len(sources))
		for _, source := range sources {
			members = append(members, teamMemberInput{source.Source, source.Principal, source.Access})
		}
		out = append(out, teamView{ID: team.ID, teamInput: teamInput{
			Name: team.Name, AllowedNamePatterns: append([]string{}, team.AllowedNamePatterns...),
			MemberSources: members, CAProfileIDs: append([]string{}, profiles.CA...), DNSProfileIDs: append([]string{}, profiles.DNS...),
			ConnectionProfileIDs: append([]string{}, profiles.Connections...),
		}})
	}
	return ok(map[string]any{"teams": out})
}

func (s *Server) saveTeam(c *call) (int, any, error) {
	var in teamInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	sources := make([]store.TeamMemberSource, 0, len(in.MemberSources))
	for _, member := range in.MemberSources {
		sources = append(sources, store.TeamMemberSource{Source: member.Source, Principal: member.Principal, Access: member.Access})
	}
	cfg := lifecycle.TeamConfig{
		Team:          store.Team{ID: c.id(), Name: in.Name, AllowedNamePatterns: in.AllowedNamePatterns},
		MemberSources: sources,
		Profiles: store.TeamProfiles{CA: uniqueTeamProfileIDs(in.CAProfileIDs), DNS: uniqueTeamProfileIDs(in.DNSProfileIDs),
			Connections: uniqueTeamProfileIDs(in.ConnectionProfileIDs)},
	}
	if err := s.projectMembers(c, sources); err != nil {
		return failed(err)
	}
	team, err := s.as(c).SaveTeam(c.r.Context(), cfg)
	if err != nil {
		return failed(err)
	}
	if c.r.Method == http.MethodPost {
		return made(created{team.ID})
	}
	return ok(created{team.ID})
}

func uniqueTeamProfileIDs(ids []string) []string {
	slices.Sort(ids)
	return slices.Compact(ids)
}

func (s *Server) setCertificateOwnerTeam(c *call) (int, any, error) {
	return s.setOwnerTeam(c, "certificate")
}

func (s *Server) setConsumerOwnerTeam(c *call) (int, any, error) {
	return s.setOwnerTeam(c, "consumer")
}

func (s *Server) setOwnerTeam(c *call, objectType string) (int, any, error) {
	var in struct {
		TeamID *string `json:"teamId"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.TeamID == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetOwnerTeam(c.r.Context(), objectType, c.id(), *in.TeamID); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) setConnectionTeams(c *call) (int, any, error) {
	var in struct {
		TeamIDs []string `json:"teamIds"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.TeamIDs == nil {
		return failed(errBadRequest)
	}
	if err := s.as(c).SetConnectionTeams(c.r.Context(), c.id(), uniqueTeamProfileIDs(in.TeamIDs)); err != nil {
		return failed(err)
	}
	return nothing()
}
