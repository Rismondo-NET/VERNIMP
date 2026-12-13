package lifecycle

import (
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// AgentPackages grants access to the installed agent binaries, independently
// of the authenticated per-host update channel.
func (a Acting) AgentPackages() (agentrelease.Catalog, error) {
	if err := a.allow(authz.Manage); err != nil {
		return agentrelease.Catalog{}, err
	}
	if a.s.Workers == nil {
		return agentrelease.Catalog{}, store.ErrNotFound
	}
	return a.s.Workers.AgentReleases, nil
}
