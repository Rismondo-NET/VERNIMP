package lifecycle

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
)

func (a Acting) SSHHosts(ctx context.Context) ([]discovery.SSHHost, error) {
	if err := a.allow(authz.Read); err != nil {
		return nil, err
	}
	return a.s.Discovery.SSHHosts(ctx)
}

func (a Acting) EditSSH(ctx context.Context, id, action string, in discovery.SSHInput) (discovery.SSHHost, error) {
	if err := a.allow(authz.Manage); err != nil {
		return discovery.SSHHost{}, err
	}
	out, err := a.s.Discovery.EditSSH(ctx, a.who.ID, id, action, in)
	return out, discoveryInputError(err)
}

func (a Acting) RunSSH(ctx context.Context, id, key string) (engine.Job, error) {
	if err := a.allowWork(ctx, authz.Deploy); err != nil {
		return engine.Job{}, err
	}
	return a.s.Discovery.RunSSH(ctx, a.who.ID, id, key)
}
