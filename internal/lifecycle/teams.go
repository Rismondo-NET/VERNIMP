package lifecycle

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// TeamConfig is the team policy and the administrator-managed inputs to it.
type TeamConfig struct {
	// A split tenant may need to copy a local member before checking its grants.
	ProjectMembers func(*sql.Tx) error
	Revision       *string
	Team           store.Team
	MemberSources  []store.TeamMemberSource
	Profiles       store.TeamProfiles
}

// SaveTeam creates or replaces the policy of a team.
func (a Acting) SaveTeam(ctx context.Context, in TeamConfig) (store.Team, error) {
	if err := a.allow(authz.Manage); err != nil {
		return store.Team{}, err
	}
	team := in.Team
	team.Name = strings.TrimSpace(team.Name)
	if err := checkName(team.Name); err != nil {
		return store.Team{}, err
	}
	if len(team.AllowedNamePatterns) > 100 {
		return store.Team{}, invalid("a team can have up to 100 allowed names")
	}
	patterns := make([]string, 0, len(team.AllowedNamePatterns))
	for _, entry := range team.AllowedNamePatterns {
		pattern := strings.ToLower(strings.TrimSpace(entry))
		if !namepolicy.ValidDNSName(strings.TrimPrefix(pattern, "*.")) {
			return store.Team{}, invalid("invalid DNS name pattern %q", entry)
		}
		patterns = append(patterns, pattern)
	}
	slices.Sort(patterns)
	team.AllowedNamePatterns = slices.Compact(patterns)
	sources, err := normalizeTeamSources(in.MemberSources)
	if err != nil {
		return store.Team{}, err
	}
	create := team.ID == ""
	if create {
		team.ID = store.NewID("team")
	}
	err = a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if !create && in.Revision != nil {
			current, err := store.GetTeam(ctx, tx, team.ID)
			if err != nil {
				return err
			}
			members, err := store.TeamMemberSources(ctx, tx, team.ID)
			if err != nil {
				return err
			}
			profiles, err := store.TeamProfileAccess(ctx, tx, team.ID)
			if err != nil {
				return err
			}
			if *in.Revision != store.EditRevision(team.ID, current, members, profiles) {
				return store.ErrSettingsChanged
			}
		}
		if in.ProjectMembers != nil {
			if err := in.ProjectMembers(tx); err != nil {
				return err
			}
		}
		if err := checkTeamInputs(ctx, tx, sources, in.Profiles); err != nil {
			return err
		}
		action := "team.update"
		var err error
		if create {
			action = "team.create"
			err = store.CreateTeam(ctx, tx, team)
		} else {
			err = store.UpdateTeam(ctx, tx, team)
		}
		if err != nil {
			return err
		}
		if err := store.ReplaceTeamMemberSources(ctx, tx, team.ID, sources); err != nil {
			return err
		}
		if err := store.ReplaceTeamProfileAccess(ctx, tx, team.ID, in.Profiles); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "team", ObjectID: team.ID,
			Detail: map[string]any{"name": team.Name, "allowedNamePatterns": team.AllowedNamePatterns,
				"memberSources": sources, "caProfileIds": in.Profiles.CA, "dnsProfileIds": in.Profiles.DNS,
				"connectionProfileIds": in.Profiles.Connections}})
	})
	return team, err
}

func normalizeTeamSources(in []store.TeamMemberSource) ([]store.TeamMemberSource, error) {
	seen := make(map[[2]string]bool)
	sources := make([]store.TeamMemberSource, 0, len(in))
	for _, source := range in {
		source.TeamID = ""
		if source.Access != authz.TeamRead && source.Access != authz.TeamManage {
			return nil, invalid("team access must be Read or Manage")
		}
		normalized, err := authn.NormalizeTeamPrincipal(source.Source, source.Principal)
		if err != nil {
			return nil, invalid("%s", err)
		}
		source.Principal = normalized
		key := [2]string{source.Source, source.Principal}
		if seen[key] {
			return nil, invalid("a team member source may only be entered once")
		}
		seen[key] = true
		sources = append(sources, source)
	}
	return sources, nil
}

func checkTeamInputs(ctx context.Context, q store.Querier, sources []store.TeamMemberSource, profiles store.TeamProfiles) error {
	for _, source := range sources {
		if source.Source == authn.SourceLocal {
			u, err := store.GetUser(ctx, q, source.Principal)
			if err != nil {
				return err
			}
			if u.External() {
				return invalid("manual membership requires a local user")
			}
		}
	}
	if err := checkProfilesInUse(ctx, q, "", profiles.DNS); err != nil {
		return err
	}
	for _, id := range profiles.CA {
		if err := checkProfilesInUse(ctx, q, id, nil); err != nil {
			return err
		}
		if _, err := store.GetCAProfile(ctx, q, id); err != nil {
			return err
		}
	}
	for _, id := range profiles.DNS {
		if _, err := store.GetDNSProfile(ctx, q, id); err != nil {
			return err
		}
	}
	for _, id := range profiles.Connections {
		if _, err := store.GetConnectionProfile(ctx, q, id); err != nil {
			return err
		}
	}
	return nil
}

// SetOwnerTeam changes the owner of a certificate or consumer.
func (a Acting) SetOwnerTeam(ctx context.Context, objectType, id, teamID string, revision *string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if teamID != "" {
			if _, err := store.GetTeam(ctx, tx, teamID); err != nil {
				return err
			}
		}
		var previous string
		var set func(context.Context, store.Querier, string, string) error
		switch objectType {
		case "certificate":
			object, err := store.GetCertificate(ctx, tx, id)
			if err != nil {
				return err
			}
			if object.Deleted {
				return errDeleted()
			}
			previous, set = object.OwnerTeamID, store.SetCertificateOwner
		case "consumer":
			object, err := store.GetConsumer(ctx, tx, id)
			if err != nil {
				return err
			}
			previous, set = object.OwnerTeamID, store.SetConsumerOwner
		default:
			return invalid("only certificates and consumers have owner teams")
		}
		if revision != nil && *revision != store.EditRevision(id, previous) {
			return store.ErrSettingsChanged
		}
		if previous == teamID {
			return nil
		}
		if err := set(ctx, tx, id, teamID); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: objectType + ".owner_team_changed",
			ObjectType: objectType, ObjectID: id, Detail: map[string]any{"from": previous, "to": teamID}})
	})
}

// SetConnectionTeams changes which teams may use a target connection.
func (a Acting) SetConnectionTeams(ctx context.Context, id string, teams []string) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	return a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := store.GetConnectionProfile(ctx, tx, id); err != nil {
			return err
		}
		for _, team := range teams {
			if _, err := store.GetTeam(ctx, tx, team); err != nil {
				return err
			}
		}
		previous, err := store.ConnectionTeamIDs(ctx, tx, id)
		if err != nil {
			return err
		}
		if slices.Equal(previous, teams) {
			return nil
		}
		if err := store.ReplaceConnectionTeamIDs(ctx, tx, id, teams); err != nil {
			return err
		}
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "connection_profile.teams_changed",
			ObjectType: "connection_profile", ObjectID: id, Detail: map[string]any{"from": previous, "to": teams}})
	})
}
