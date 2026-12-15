package lifecycle

import (
	"context"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type PortalOption struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Environment string `json:"environment"`
}

type PortalConsumerOption struct {
	PortalOption
	Hostname string `json:"hostname,omitempty"`
}

type PortalTemplateOption struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	CAProfileID string `json:"caProfileId"`
	VersionID   string `json:"versionId"`
	KeyPolicy   string `json:"keyPolicy"`
}

type PortalTeamOptions struct {
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	CAProfiles   []PortalOption         `json:"caProfiles"`
	Revocable    []PortalOption         `json:"revocable"`
	Certificates []PortalOption         `json:"certificates"`
	Consumers    []PortalConsumerOption `json:"consumers"`
	Templates    []PortalTemplateOption `json:"templates"`
}

type PortalOptions struct {
	Teams            []PortalTeamOptions `json:"teams"`
	ProductionReview bool                `json:"productionReview"`
	Disabled         bool                `json:"disabled"`
}

func (a Acting) RequestOptions(ctx context.Context) (PortalOptions, error) {
	var out PortalOptions
	if err := a.allow(authz.Requests); err != nil {
		return out, err
	}
	q := a.s.DB.SQL()
	teams, err := store.ListTeams(ctx, q)
	if err != nil {
		return out, err
	}
	certs, err := store.ListCertificates(ctx, q)
	if err != nil {
		return out, err
	}
	consumers, err := store.ListConsumers(ctx, q)
	if err != nil {
		return out, err
	}
	for _, team := range teams {
		if _, err := a.teamScope().AuthorizeRequestTeam(team.ID); err != nil {
			continue
		}
		view, err := portalTeamOptions(ctx, q, team, certs, consumers, a.s.Clock.Now())
		if err != nil {
			return out, err
		}
		out.Teams = append(out.Teams, view)
	}
	if out.Teams == nil {
		out.Teams = []PortalTeamOptions{}
	}
	out.ProductionReview = a.s.PortalGrants != nil && authz.Allow(a.who.Role, authz.Manage)
	policy, err := a.s.effectiveRequestPolicy(ctx, q)
	out.Disabled = policy.Disabled
	return out, err
}

func portalRevocable(ctx context.Context, q store.Querier, c store.Certificate, v store.Version, now time.Time) (bool, error) {
	if !now.Before(v.NotAfter) {
		return false, nil
	}
	target, err := store.GetIssuingRevocationTarget(ctx, q, v.ID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil || target.CAProfileID != c.CAProfileID {
		return false, err
	}
	revoked, err := store.IsVersionRevoked(ctx, q, v.ID)
	return !revoked, err
}

func portalTeamOptions(ctx context.Context, q store.Querier, team store.Team, certs []store.Certificate, consumers []store.Consumer, now time.Time) (PortalTeamOptions, error) {
	view := PortalTeamOptions{ID: team.ID, Name: team.Name, CAProfiles: []PortalOption{}, Certificates: []PortalOption{}, Revocable: []PortalOption{}, Consumers: []PortalConsumerOption{}, Templates: []PortalTemplateOption{}}
	profiles, err := store.TeamProfileAccess(ctx, q, team.ID)
	if err != nil {
		return view, err
	}
	if len(team.AllowedNamePatterns) != 0 {
		for _, id := range profiles.CA {
			profile, err := store.GetCAProfile(ctx, q, id)
			if err != nil {
				return view, err
			}
			if profile.Source == store.CASourceADCS || profile.Source == store.CASourceManual {
				continue
			}
			view.CAProfiles = append(view.CAProfiles, PortalOption{id, profile.Name, profile.Environment})
			options, err := store.ListCertificateTemplates(ctx, q, id)
			if err != nil {
				return view, err
			}
			for _, t := range options {
				if t.Disabled || len(t.KeyPolicies) == 0 {
					continue
				}
				view.Templates = append(view.Templates, PortalTemplateOption{t.ID, t.Name, id, t.VersionID, string(t.KeyPolicies[0])})
			}
		}
	}
	for _, c := range certs {
		if !c.Archived && c.OwnerTeamID == team.ID {
			option := PortalOption{c.ID, c.Name, c.Environment}
			view.Certificates = append(view.Certificates, option)
			latest, err := store.LatestVersion(ctx, q, c.ID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return view, err
			}
			eligible, err := portalRevocable(ctx, q, c, latest, now)
			if err != nil {
				return view, err
			}
			if eligible {
				view.Revocable = append(view.Revocable, option)
			}
		}
	}
	for _, c := range consumers {
		if c.OwnerTeamID != team.ID {
			continue
		}
		if err := authz.CheckTeamConnection(ctx, q, team.ID, c.ConnectionProfileID); err == nil {
			o := PortalConsumerOption{PortalOption: PortalOption{c.ID, c.Name, c.Environment}}
			if err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT hostname FROM worker_hosts WHERE connection_id=? AND state='active'), '')`, c.ConnectionProfileID).Scan(&o.Hostname); err != nil {
				return view, err
			}
			view.Consumers = append(view.Consumers, o)
		} else if err != authz.ErrRole {
			return view, err
		}
	}
	return view, nil
}
