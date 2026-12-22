package lifecycle

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type AccessChange struct {
	Move     *WindowsHostMove         `json:"move,omitempty"`
	Group    *WindowsDestinationGroup `json:"group,omitempty"`
	HostID   string                   `json:"hostId,omitempty"`
	Choice   string                   `json:"choice,omitempty"`
	Feature  string                   `json:"feature"`
	Enabled  *bool                    `json:"enabled,omitempty"`
	Revision int64                    `json:"revision"`
}

type AccessOption struct {
	Enabled bool `json:"enabled"`
	Locked  bool `json:"locked"`
}

type AccessPolicyView struct {
	WindowsGroups       []WindowsDestinationGroup `json:"windowsGroups"`
	WindowsHosts        []WindowsDestinationHost  `json:"windowsHosts"`
	WindowsDestinations AccessOption              `json:"windowsDestinations"`
	Revision            int64                     `json:"revision"`
	Requests            AccessOption              `json:"requests"`
	Preauthorization    AccessOption              `json:"preauthorization"`
	Adoption            AccessOption              `json:"adoption"`
	Unassigned          AccessOption              `json:"unassigned"`
	RuleCount           int                       `json:"ruleCount"`
}

func (s *Service) accessView(p store.AccessPolicy) AccessPolicyView {
	requests := !s.RequestPolicy.Disabled && !p.RequestsDisabled
	adoptionLocked := s.Workers == nil || s.Workers.DisableAdoption
	adoption := !adoptionLocked && !p.AdoptionDisabled
	unassignedLocked := adoptionLocked || s.Workers.DisableUnassignedAdoption
	grants := len(s.RequestPolicy.Preauthorized)
	return AccessPolicyView{
		Revision:            p.Revision,
		WindowsDestinations: AccessOption{requests && !p.WindowsDestinationsDisabled, !requests},
		Requests:            AccessOption{requests, s.RequestPolicy.Disabled},
		Preauthorization:    AccessOption{requests && grants > 0 && !p.GrantsDisabled, !requests || grants == 0},
		Adoption:            AccessOption{adoption, adoptionLocked},
		Unassigned:          AccessOption{adoption && !unassignedLocked && !p.UnassignedDisabled, !adoption || unassignedLocked},
		RuleCount:           grants,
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
		err := view.loadWindowsGroups(ctx, q, s.Clock.Now())
		return view, p, err
	}
	if change.Revision <= 0 {
		return view, p, invalid("provide the policy revision")
	}
	if change.Revision != view.Revision {
		return view, p, conflictf("the policy changed. Refresh the page before changing it again")
	}
	if change.Move != nil && change.Feature != "moveWindowsHost" {
		return view, p, invalid("provide a move only when moving a Windows host")
	}
	if change.Feature == "windowsGroup" || change.Feature == "removeWindowsGroup" || change.Feature == "moveWindowsHost" {
		if err := view.loadWindowsGroups(ctx, q, s.Clock.Now()); err != nil {
			return view, p, err
		}
		if change.Feature == "moveWindowsHost" {
			return view, p, view.validateWindowsHostMove(change)
		}
		return view, p, view.validateWindowsGroup(change)
	}
	if change.Group != nil {
		return view, p, invalid("provide a group only for a Windows host group change")
	}
	if change.Feature == "hostDestination" {
		if change.HostID == "" || change.Enabled != nil || (change.Choice != "inherit" && change.Choice != "admin" && change.Choice != "host") {
			return view, p, invalid("choose a Windows host and a destination policy")
		}
		h, err := workerchan.GetHost(ctx, q, change.HostID)
		if err != nil {
			return view, p, err
		}
		if !view.Requests.Enabled || h.State != "active" || h.BindingPlatform() != "windows" {
			return view, p, conflictf("enable certificate requests and select an active Windows host")
		}
		current, err := store.GetWindowsDestinationPolicy(ctx, q, h.ID)
		if err != nil {
			return view, p, err
		}
		if current.Choice == change.Choice {
			return view, p, conflictf("this host already has that setting")
		}
		return view, p, nil
	}
	if change.Enabled == nil || change.HostID != "" || change.Choice != "" {
		return view, p, invalid("provide the new setting without a host override")
	}
	var current AccessOption
	var disabled *bool
	switch change.Feature {
	case "requests":
		current, disabled = view.Requests, &p.RequestsDisabled
	case "windowsDestinations":
		current, disabled = view.WindowsDestinations, &p.WindowsDestinationsDisabled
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
	var v AccessPolicyView
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		v, _, err = a.s.accessPolicy(ctx, tx, change)
		return err
	})
	return v, err
}

// WindowsDestinationPolicy combines the host override and the server request setting.
func (a Acting) WindowsDestinationPolicy(ctx context.Context, id string) (store.WindowsDestinationPolicy, error) {
	if err := a.allow(authz.Manage); err != nil {
		return store.WindowsDestinationPolicy{}, err
	}
	policy, err := store.GetWindowsDestinationPolicy(ctx, a.s.DB.SQL(), id)
	policy.Locked = policy.Locked || a.s.RequestPolicy.Disabled
	return policy, err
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
		before, p, err := a.s.accessPolicy(ctx, tx, &change)
		if err != nil {
			return err
		}
		p.Revision++
		if _, err = tx.ExecContext(ctx, `UPDATE access_policy SET revision=?,requests_disabled=?,grants_disabled=?,
 adoption_disabled=?,unassigned_disabled=?,windows_destinations_disabled=? WHERE singleton=1`, p.Revision,
			p.RequestsDisabled, p.GrantsDisabled, p.AdoptionDisabled, p.UnassignedDisabled, p.WindowsDestinationsDisabled); err != nil {
			return err
		}
		result = a.s.accessView(p)
		if change.Move != nil {
			err = a.moveWindowsHost(ctx, tx, *change.Move, p.Revision)
		} else if change.Group != nil {
			err = a.saveWindowsGroup(ctx, tx, before, change)
		} else if change.Feature == "hostDestination" {
			if _, err = tx.ExecContext(ctx, `UPDATE worker_hosts SET request_destination_choice=? WHERE id=?`, change.Choice, change.HostID); err != nil {
				return err
			}
			detail := map[string]any{"feature": change.Feature, "choice": change.Choice, "revision": p.Revision}
			approval.ConfirmationDetail(ctx, detail)
			err = a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "access.configure", ObjectType: "worker_host", ObjectID: change.HostID, Detail: detail})
		} else {
			detail := map[string]any{"enabled": *change.Enabled, "revision": p.Revision}
			approval.ConfirmationDetail(ctx, detail)
			err = a.s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "access.configure", ObjectType: "access_policy", ObjectID: change.Feature, Detail: detail})
		}
		if err != nil {
			return err
		}
		return result.loadWindowsGroups(ctx, tx, a.s.Clock.Now())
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
