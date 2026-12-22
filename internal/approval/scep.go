package approval

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// GrantSCEPEnrollment spends the single-use approval that names the profile in
// the same transaction that creates its standing grant. The grant covers
// exactly this profile for at most 90 days, issuing and renewing alike.
func (s *Service) GrantSCEPEnrollment(ctx context.Context, tx *sql.Tx, actor, usedBy string, sc Scope, days int) (Approval, error) {
	const maxDays = 90
	if IsMCP(ctx) {
		return Approval{}, invalid("create enrollment grants from a console session")
	}
	if days == 0 {
		days = maxDays
	}
	if days < 1 || days > maxDays {
		return Approval{}, invalid("a SCEP enrollment grant lasts between 1 and %d days", maxDays)
	}
	sc.Action, sc.RequireSingleUse = ActionSCEPGrant, true
	if _, err := s.Admit(ctx, tx, sc, actor, usedBy); err != nil {
		return Approval{}, err
	}
	now := s.Clock.Now()
	grant := Approval{
		ID: store.NewID("apv"), Kind: Standing, State: StateActive,
		Action: ActionSCEPEnroll, Objects: []Ref{{Type: "scep_profile", ID: sc.SCEPProfile}}, CAProfileID: sc.CAProfile,
		Actions: []string{ActionSCEPEnroll}, CreatedBy: actor, Created: now,
		Expires: now.Add(time.Duration(days) * 24 * time.Hour),
	}
	return grant, s.insert(ctx, tx, grant)
}

// CheckSCEPEnrollment returns ErrUnavailable unless the grant is active for
// exactly this profile and CA.
func (s *Service) CheckSCEPEnrollment(ctx context.Context, q store.Querier, id, profile, ca string) error {
	if id == "" {
		return ErrUnavailable
	}
	a, err := s.Get(ctx, q, id)
	if err != nil {
		return err
	}
	if a.Kind != Standing || a.Action != ActionSCEPEnroll || a.Status(s.Clock.Now()) != StateActive ||
		a.CAProfileID != ca || !slices.Equal(a.Objects, []Ref{{Type: "scep_profile", ID: profile}}) {
		return ErrUnavailable
	}
	return nil
}

// SCEPProfileParam names the profile a public CA order was admitted for.
const SCEPProfileParam = "scep_profile"

// checkSCEPOrder returns the grant an order at a public CA runs under. The order
// must belong to a request of the profile and stay within its CA, DNS profiles,
// names and key types. All of these count as they are now: a renewed grant
// covers the order as well, but only for what the profile still allows. Once the
// request has ended only DNS records are left to remove, which needs the grant
// but not the names.
func (s *Service) checkSCEPOrder(ctx context.Context, q store.Querier, job engine.Job, sc Scope) (string, error) {
	profile := job.Params[SCEPProfileParam]
	if sc.Action != ActionIssue || sc.Certificate == "" {
		return "", ErrUnavailable
	}
	var grant, raw, state, keyType string
	var enabled bool
	err := q.QueryRowContext(ctx, `SELECT COALESCE(p.grant_id,''),p.policy,p.enabled,r.state,r.key_type FROM scep_profiles p
		JOIN scep_requests r ON r.profile_id=p.id AND r.job_id=? AND r.certificate_id=? WHERE p.id=?`,
		job.ID, sc.Certificate, profile).Scan(&grant, &raw, &enabled, &state, &keyType)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	if err != nil {
		return "", err
	}
	var policy struct {
		DNSProfiles []string `json:"dnsProfileIds"`
		KeyTypes    []string `json:"keyTypes"`
		Names       struct {
			DNS []string `json:"dns"`
		} `json:"names"`
	}
	if err := json.Unmarshal([]byte(raw), &policy); err != nil {
		return "", err
	}
	c, err := store.GetCertificate(ctx, q, sc.Certificate)
	if err != nil {
		return "", err
	}
	refused := func(name string) bool {
		return !slices.ContainsFunc(policy.Names.DNS, func(pattern string) bool { return namepolicy.MatchesDNSPattern(name, pattern) })
	}
	if slices.ContainsFunc(sc.DNSProfiles, func(id string) bool { return !slices.Contains(policy.DNSProfiles, id) }) {
		return "", ErrUnavailable
	}
	if state == "issuing" && (!enabled || len(c.Names) == 0 || slices.ContainsFunc(c.Names, refused) || !slices.Contains(policy.KeyTypes, keyType)) {
		return "", ErrUnavailable
	}
	err = s.CheckSCEPEnrollment(ctx, q, grant, profile, sc.CAProfile)
	if errors.Is(err, store.ErrNotFound) {
		err = ErrUnavailable
	}
	return grant, err
}

// RecordSCEPEnrollment writes one issuance against the grant that allowed it.
func (s *Service) RecordSCEPEnrollment(ctx context.Context, tx *sql.Tx, grant, profile, request, certificate string) error {
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "scep:" + profile, Action: "approval.used", ObjectType: "approval", ObjectID: grant,
		Detail: map[string]any{"kind": Standing, "action": ActionSCEPEnroll, "profile": profile, "request": request, "certificate": certificate}})
}

func (s *Service) RevokeSCEPEnrollment(ctx context.Context, tx *sql.Tx, actor, grant string) error {
	return s.revoke(ctx, tx, actor, grant, true)
}
