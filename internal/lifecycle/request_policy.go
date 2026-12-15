package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// RequestPolicy comes from server configuration. Console restrictions can
// suspend submissions or require manual review, never add or widen a grant.
// The default is review by a different person. A rule only covers issuance;
// pairing, delivery, renewals and production remain separately authorized.
type RequestPolicy struct {
	Disabled      bool           `json:"disabled"`
	Preauthorized []RequestGrant `json:"preauthorized"`
}

type RequestGrant struct {
	TeamID            string `json:"team_id"`
	ConsumerID        string `json:"consumer_id"`
	CAProfileID       string `json:"ca_profile_id"`
	TemplateVersionID string `json:"template_version_id"`
	RequesterID       string `json:"requester_id"`
	ReviewerID        string `json:"reviewer_id"`
	DNSName           string `json:"dns_name"`
}

func (p RequestPolicy) Validate() error {
	for _, g := range p.Preauthorized {
		names, err := certificateNames([]string{g.DNSName})
		if err != nil || len(names) != 1 || names[0] != g.DNSName || strings.Contains(g.DNSName, "*") || g.TeamID == "" || g.ConsumerID == "" || g.CAProfileID == "" || g.TemplateVersionID == "" || g.RequesterID == "" || g.ReviewerID == "" || g.RequesterID == g.ReviewerID {
			return errors.New("request_policy requires an exact DNS name, team, consumer, CA, template version and distinct requester and reviewer")
		}
	}
	return nil
}

func (p RequestPolicy) reviewer(r store.CertificateRequest) string {
	if p.Disabled || r.Production || r.Kind != store.RequestNew || r.Input.ConsumerID == "" || r.Input.TemplateVersionID == "" || len(r.Input.Names) != 1 || strings.Contains(r.Input.Names[0], "*") {
		return ""
	}
	for _, g := range p.Preauthorized {
		if g.TeamID == r.TeamID && g.RequesterID == r.RequesterID && g.RequesterID != g.ReviewerID && g.ConsumerID == r.Input.ConsumerID && g.CAProfileID == r.Input.CAProfileID && g.TemplateVersionID == r.Input.TemplateVersionID && g.DNSName == r.Input.Names[0] {
			return g.ReviewerID
		}
	}
	return ""
}

func (s *Service) applyRequestPolicy(ctx context.Context, tx *sql.Tx, req *store.CertificateRequest, reviewer string) error {
	u, err := store.GetUser(ctx, tx, reviewer)
	if err != nil {
		return err
	}
	if u.Disabled {
		return authz.ErrRole
	}
	grants, err := store.TeamGrants(ctx, tx, u)
	if err != nil {
		return err
	}
	scope := authz.Scope{Global: authz.Role(u.Role), Teams: grants}
	req.ReviewerID = reviewer
	req.ActingTeamID, err = s.authorizePortalAction(ctx, tx, scope, *req)
	if err != nil {
		return err
	}
	req.State = store.RequestApproved
	if err := store.UpdateCertificateRequest(ctx, tx, *req, store.RequestSubmitted); err != nil {
		return err
	}
	return s.auditRequest(ctx, tx, *req, "system", "preauthorized")
}

// Validate the submitting grant, selected target and exact profiles again at
// review and execution. A request is never authority to move to another team.
func (s *Service) checkRequestInput(ctx context.Context, q store.Querier, r store.CertificateRequest) error {
	policy, err := s.effectiveRequestPolicy(ctx, q)
	if err != nil {
		return err
	}
	if policy.Disabled || (r.Input.Preauthorized && (r.ReviewerID == "" || policy.reviewer(r) != r.ReviewerID)) {
		return authz.ErrRole
	}
	u, err := store.GetUser(ctx, q, r.RequesterID)
	if err != nil {
		return err
	}
	if u.Disabled || !authz.Allow(authz.Role(u.Role), authz.Requests) {
		return authz.ErrRole
	}
	grants, err := store.TeamGrants(ctx, q, u)
	if err != nil {
		return err
	}
	scope := authz.Scope{Global: authz.Role(u.Role), Teams: grants}
	if _, err := scope.AuthorizeRequestTeam(r.TeamID); err != nil {
		return authz.ErrRole
	}
	team, err := store.GetTeam(ctx, q, r.TeamID)
	if err != nil {
		return err
	}
	if err := authz.CheckTeamNames(team, r.Input.Names); err != nil {
		return authz.ErrRole
	}
	if r.Kind != store.RequestNew {
		return nil
	}
	if r.Production != (r.Environment == store.EnvProduction) {
		return authz.ErrRole
	}
	if err := authz.CheckTeamProfiles(ctx, q, r.TeamID, r.Input.CAProfileID, r.Input.DNSProfileIDs); err != nil {
		return err
	}
	ca, err := store.GetCAProfile(ctx, q, r.Input.CAProfileID)
	if err != nil {
		return err
	}
	if ca.Environment != r.Environment {
		return authz.ErrRole
	}
	for _, id := range r.Input.DNSProfileIDs {
		dns, err := store.GetDNSProfile(ctx, q, id)
		if err != nil {
			return err
		}
		if dns.Environment != r.Environment {
			return authz.ErrRole
		}
	}
	if r.Input.ConsumerID != "" {
		c, err := store.GetConsumer(ctx, q, r.Input.ConsumerID)
		if err != nil {
			return err
		}
		if c.OwnerTeamID != r.TeamID || c.ConnectionProfileID != r.Input.ConnectionID || c.Environment != r.Environment {
			return authz.ErrRole
		}
		if err := authz.CheckTeamConnection(ctx, q, r.TeamID, c.ConnectionProfileID); err != nil {
			return err
		}
		p, err := store.GetConnectionProfile(ctx, q, c.ConnectionProfileID)
		if err != nil {
			return err
		}
		if p.Environment != r.Environment {
			return authz.ErrRole
		}
	}
	if r.Input.TemplateID != "" {
		t, err := store.GetCertificateTemplate(ctx, q, r.Input.CAProfileID, r.Input.TemplateID)
		if err != nil {
			return err
		}
		if t.Disabled || t.VersionID != r.Input.TemplateVersionID {
			return authz.ErrRole
		}
	}
	return nil
}

func samePortalCertificate(c store.Certificate, req store.CertificateRequest) bool {
	in := req.Input
	// Older self-install requests predate the explicit template/key fields and
	// the stable ordering of DNS profiles.
	ids := slices.Clone(in.DNSProfileIDs)
	slices.Sort(ids)
	return c.OwnerTeamID == req.TeamID && c.Environment == req.Environment &&
		c.CAProfileID == in.CAProfileID && slices.Equal(c.DNSProfileIDs, ids) &&
		slices.Equal(c.Names, in.Names) && c.TemplateID == in.TemplateID &&
		c.TemplateVersionID == in.TemplateVersionID && (in.KeyPolicy == "" || c.KeyPolicy == in.KeyPolicy)
}
