package approval

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// GrantACMEEnrollment consumes the profile's single-use approval in the same
// transaction that creates its standing grant and EAB credential.
func (s *Service) GrantACMEEnrollment(ctx context.Context, tx *sql.Tx, actor, profile, ca, credential string, days int) (string, error) {
	if IsMCP(ctx) {
		return "", invalid("create enrollment credentials from a console session")
	}
	sc := Scope{Action: ActionACMEEAB, ACMEProfile: profile, CAProfile: ca, RequireSingleUse: true}
	return s.grantACMEEnrollment(ctx, tx, actor, credential, sc, days)
}

func (s *Service) RenewACMEEnrollment(ctx context.Context, tx *sql.Tx, actor, profile, ca, account string, days int) (string, error) {
	if IsMCP(ctx) {
		return "", invalid("renew enrollment grants from a console session")
	}
	sc := Scope{Action: ActionACMERenewGrant, ACMEProfile: profile, ACMEAccount: account, CAProfile: ca, RequireSingleUse: true}
	return s.grantACMEEnrollment(ctx, tx, actor, account, sc, days)
}

func (s *Service) grantACMEEnrollment(ctx context.Context, tx *sql.Tx, actor, usedBy string, sc Scope, days int) (string, error) {
	const maxDays = 90
	if days == 0 {
		days = maxDays
	}
	if days < 1 || days > maxDays {
		return "", invalid("an ACME enrollment grant lasts between 1 and %d days", maxDays)
	}
	if _, err := s.Admit(ctx, tx, sc, actor, usedBy); err != nil {
		return "", err
	}
	now := s.Clock.Now()
	grant := Approval{
		ID: store.NewID("apv"), Kind: Standing, State: StateActive,
		Action: ActionACMEEnroll, Objects: []Ref{{Type: "acme_profile", ID: sc.ACMEProfile}}, CAProfileID: sc.CAProfile,
		Actions: []string{ActionACMEEnroll}, CreatedBy: actor, Created: now,
		Expires: now.Add(time.Duration(days) * 24 * time.Hour),
	}
	return grant.ID, s.insert(ctx, tx, grant)
}

func (s *Service) CheckACMEEnrollment(ctx context.Context, q store.Querier, id, profile, ca string) error {
	if id == "" {
		return ErrUnavailable
	}
	a, err := s.Get(ctx, q, id)
	if err != nil {
		return err
	}
	if a.Kind != Standing || a.Action != ActionACMEEnroll || a.Status(s.Clock.Now()) != StateActive ||
		a.CAProfileID != ca || !slices.Equal(a.Objects, []Ref{{Type: "acme_profile", ID: profile}}) {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) RecordACMEEnrollment(ctx context.Context, tx *sql.Tx, grant, profile, account, version string) error {
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: account, Action: "approval.used", ObjectType: "approval", ObjectID: grant,
		Detail: map[string]any{"kind": Standing, "action": ActionACMEEnroll, "profile": profile, "account": account, "version": version}})
}

func (s *Service) RevokeACMEEnrollment(ctx context.Context, tx *sql.Tx, actor, grant string) error {
	return s.revoke(ctx, tx, actor, grant, true)
}
