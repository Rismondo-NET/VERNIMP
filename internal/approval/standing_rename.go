package approval

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var (
	// ErrStandingNamesCertificate means the rename would end a standing
	// approval and the caller did not confirm giving it again.
	ErrStandingNamesCertificate = errors.New("a standing approval names the certificate")
	// ErrStandingRevived means the new name would put a standing approval
	// back in force that does not cover the certificate now.
	ErrStandingRevived = errors.New("the new name matches an earlier standing approval")
)

// StandingReissue is the approval a rename ended and the one that replaced it.
// Both are empty when the rename changed no approval.
type StandingReissue struct{ Previous, Replacement string }

// RenameCertificate runs rename in the caller's transaction and keeps the
// standing approval of the certificate in step with its name.
//
// A standing approval names the certificate, so the old one stops covering it.
// With reviewed, the scope hash of the approval preview the administrator
// confirmed, the same grant is given again for the new name: same bindings,
// actions and end date, given by actor. It runs through the code for giving
// and revoking any approval, so the same refusals apply. Without reviewed a
// rename that would end a grant is refused. No grant gains coverage here.
func (s *Service) RenameCertificate(ctx context.Context, tx *sql.Tx, actor, id, reviewed string, rename func() error) (StandingReissue, error) {
	var out StandingReissue
	covered, err := s.StandingFor(ctx, tx, id)
	if err != nil {
		return out, err
	}
	if reviewed != "" {
		hash, _, err := s.standingPreview(ctx, tx, id)
		if err != nil {
			return out, err
		}
		if hash != reviewed {
			return out, fmt.Errorf("%w: the standing approval scope changed. Review it again", ErrUnavailable)
		}
	}
	if err := rename(); err != nil {
		return out, err
	}
	kept, err := s.StandingFor(ctx, tx, id)
	if err != nil {
		return out, err
	}
	has := func(list []Approval, id string) bool {
		return slices.ContainsFunc(list, func(a Approval) bool { return a.ID == id })
	}
	for _, a := range kept {
		if !has(covered, a.ID) {
			return out, ErrStandingRevived
		}
	}
	if len(kept) == len(covered) {
		return out, nil
	}
	if reviewed == "" {
		return out, ErrStandingNamesCertificate
	}
	if err := s.mayReissueStanding(ctx, tx, actor); err != nil {
		return out, err
	}
	hash, previous, err := s.standingPreview(ctx, tx, id)
	if err != nil {
		return out, err
	}
	// One certificate has one standing approval in force. Anything else is
	// refused, because one replacement could not keep the coverage of several.
	if len(covered) != 1 || previous == nil || previous.ID != covered[0].ID {
		return out, fmt.Errorf("%w: more than one standing approval covers this certificate. Give one approval that replaces them, then rename", ErrUnavailable)
	}
	old := covered[0]
	next, err := s.create(ctx, tx, actor, CreateInput{Kind: Standing, CertificateID: id, ScopeHash: hash,
		BindingIDs: old.BindingIDs, Actions: old.Actions, End: old.Expires, Reason: old.Reason,
		keepAgents: true, agents: old.EnrollmentAgents()}, asGiven(old.CAPolicy))
	if err != nil {
		return out, err
	}
	if err := s.revoke(ctx, tx, actor, old.ID, false); err != nil {
		return out, err
	}
	return StandingReissue{Previous: old.ID, Replacement: next.ID}, nil
}

func (s *Service) standingPreview(ctx context.Context, q store.Querier, id string) (string, *PriorGrant, error) {
	c, err := store.GetCertificate(ctx, q, id)
	if err != nil {
		return "", nil, err
	}
	return StandingReplacement(ctx, q, c, s.Clock.Now())
}

// mayReissueStanding requires what giving a standing approval in the console
// requires: a global administrator who confirmed it, never an MCP token.
func (s *Service) mayReissueStanding(ctx context.Context, tx *sql.Tx, actor string) error {
	if _, confirmed := ctx.Value(confirmationKey{}).(confirmation); !confirmed || IsMCP(ctx) {
		return authz.ErrRole
	}
	active, err := isActiveGlobalAdmin(ctx, tx, actor)
	if err == nil && !active {
		return authz.ErrRole
	}
	return err
}
