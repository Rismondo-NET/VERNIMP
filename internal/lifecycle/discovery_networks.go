package lifecycle

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type DiscoveryNetworks struct {
	ScanAllowlist   []string `json:"scanAllowlist"`
	NetworkOverride bool     `json:"networkOverride"`
	*NetworkEditor
}

// Only administrators see the installation limits and edit revision.
type NetworkEditor struct {
	NetworkRevision      string   `json:"networkRevision"`
	NetworkDefaults      []string `json:"networkDefaults"`
	NetworkPolicyChanged bool     `json:"networkPolicyChanged"`
}

func (a Acting) networkView(policy discovery.NetworkPolicy) DiscoveryNetworks {
	out := DiscoveryNetworks{ScanAllowlist: policy.CIDRs(), NetworkOverride: policy.Override}
	if authz.Allow(a.who.Role, authz.Manage) {
		out.NetworkEditor = &NetworkEditor{NetworkRevision: policy.Revision,
			NetworkDefaults: a.s.Discovery.NetworkDefaults(), NetworkPolicyChanged: policy.Changed}
	}
	return out
}

func (a Acting) SetDiscoveryNetworks(ctx context.Context, revision string, entries []string, useDefault bool) (DiscoveryNetworks, error) {
	if approval.IsMCP(ctx) {
		return DiscoveryNetworks{}, authz.ErrRole
	}
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return DiscoveryNetworks{}, err
	}
	if !hexPin.MatchString(revision) {
		return DiscoveryNetworks{}, invalid("supply the inventory network revision")
	}
	var policy discovery.NetworkPolicy
	err := a.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		user, err := store.GetUser(ctx, tx, a.who.ID)
		if err != nil {
			return err
		}
		if user.Disabled || !authz.Allow(authz.Role(user.Role), authz.Manage) {
			return authz.ErrRole
		}
		policy, err = a.s.Discovery.SetNetworkPolicy(ctx, tx, a.who.ID, revision, entries, useDefault)
		return err
	})
	if errors.Is(err, store.ErrConflict) {
		return DiscoveryNetworks{}, conflictf("the inventory networks changed. Reload the settings and try again")
	}
	if err != nil {
		return DiscoveryNetworks{}, discoveryInputError(err)
	}
	return a.networkView(policy), nil
}
