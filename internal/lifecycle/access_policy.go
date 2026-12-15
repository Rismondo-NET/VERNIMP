package lifecycle

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type AccessChange struct {
	Feature  string `json:"feature"`
	Enabled  *bool  `json:"enabled"`
	Revision int64  `json:"revision"`
}

type AccessOption struct {
	Enabled bool `json:"enabled"`
	Locked  bool `json:"locked"`
}

type AccessPolicyView struct {
	Revision         int64        `json:"revision"`
	Requests         AccessOption `json:"requests"`
	Preauthorization AccessOption `json:"preauthorization"`
	Adoption         AccessOption `json:"adoption"`
	Unassigned       AccessOption `json:"unassigned"`
	RuleCount        int          `json:"ruleCount"`
}

func (s *Service) accessView(p store.AccessPolicy) AccessPolicyView {
	requests := !s.RequestPolicy.Disabled && !p.RequestsDisabled
	adoptionLocked := s.Workers == nil || s.Workers.DisableAdoption
	adoption := !adoptionLocked && !p.AdoptionDisabled
	unassignedLocked := adoptionLocked || s.Workers.DisableUnassignedAdoption
	grants := len(s.RequestPolicy.Preauthorized)
	return AccessPolicyView{
		Revision:         p.Revision,
		Requests:         AccessOption{requests, s.RequestPolicy.Disabled},
		Preauthorization: AccessOption{requests && grants > 0 && !p.GrantsDisabled, !requests || grants == 0},
		Adoption:         AccessOption{adoption, adoptionLocked},
		Unassigned:       AccessOption{adoption && !unassignedLocked && !p.UnassignedDisabled, !adoption || unassignedLocked},
		RuleCount:        grants,
	}
}

// Validate against both the server ceiling and the latest console revision.
// Changing a parent setting preserves its child preference.
func (s *Service) accessPolicy(ctx context.Context, q store.Querier, change *AccessChange) (AccessPolicyView, store.AccessPolicy, error) {
	p, err := store.GetAccessPolicy(ctx, q)
	if err != nil {
		return AccessPolicyView{}, p, err
	}
	view := s.accessView(p)
	if change == nil {
		return view, p, nil
	}
	if change.Enabled == nil || change.Revision <= 0 {
		return view, p, invalid("provide the policy revision and the new setting")
	}
	if change.Revision != view.Revision {
		return view, p, conflictf("the policy changed. Reload Users before changing it again")
	}
	var current AccessOption
	var disabled *bool
	switch change.Feature {
	case "requests":
		current, disabled = view.Requests, &p.RequestsDisabled
	case "preauthorization":
		current, disabled = view.Preauthorization, &p.GrantsDisabled
	case "adoption":
		current, disabled = view.Adoption, &p.AdoptionDisabled
	case "unassigned":
		current, disabled = view.Unassigned, &p.UnassignedDisabled
	default:
		return view, p, invalid("choose an existing access setting")
	}
	if current.Locked {
		return view, p, conflictf("the server or a parent setting prevents this change")
	}
	if current.Enabled == *change.Enabled {
		return view, p, conflictf("this setting already has that value")
	}
	*disabled = !*change.Enabled
	return view, p, nil
}

// AccessPolicy reads effective settings and optionally checks a prospective
// change before asking the administrator to confirm it.
func (a Acting) AccessPolicy(ctx context.Context, change *AccessChange) (AccessPolicyView, error) {
	if err := a.allow(authz.Manage); err != nil {
		return AccessPolicyView{}, err
	}
	v, _, err := a.s.accessPolicy(ctx, a.s.DB.SQL(), change)
	return v, err
}

func (a Acting) ChangeAccessPolicy(ctx context.Context, change AccessChange, session func(store.Querier) error) (AccessPolicyView, error) {
	var result AccessPolicyView
	if err := a.allow(authz.Manage); err != nil {
		return result, err
	}
	if session == nil {
		return result, authz.ErrRole
	}
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := session(tx); err != nil {
			return err
		}
		actor, err := store.GetUser(ctx, tx, a.who.ID)
		if err != nil {
			return err
		}
		if actor.Disabled || actor.Role != string(authz.Admin) {
			return authz.ErrRole
		}
		_, p, err := a.s.accessPolicy(ctx, tx, &change)
		if err != nil {
			return err
		}
		p.Revision++
		if _, err = tx.ExecContext(ctx, `UPDATE access_policy SET revision=?,requests_disabled=?,grants_disabled=?,adoption_disabled=?,unassigned_disabled=? WHERE singleton=1`, p.Revision, p.RequestsDisabled, p.GrantsDisabled, p.AdoptionDisabled, p.UnassignedDisabled); err != nil {
			return err
		}
		result = a.s.accessView(p)
		return a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "access.configure", ObjectType: "access_policy", ObjectID: change.Feature, Detail: map[string]any{"enabled": *change.Enabled, "revision": p.Revision}})
	})
	return result, err
}

func (s *Service) effectiveRequestPolicy(ctx context.Context, q store.Querier) (RequestPolicy, error) {
	p, err := store.GetAccessPolicy(ctx, q)
	if err != nil {
		return RequestPolicy{Disabled: true}, err
	}
	policy := s.RequestPolicy
	policy.Disabled = policy.Disabled || p.RequestsDisabled
	if p.GrantsDisabled {
		policy.Preauthorized = nil
	}
	return policy, nil
}
