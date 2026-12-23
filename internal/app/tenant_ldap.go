package app

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// tenantLDAPClient returns the client for one directory in tenant mode. A
// tenant's own directory is reached like the tenant's production devices: only
// inside the networks that are assigned to it for connections and only at
// addresses its device list allows. The installation's directory is reached
// from the installation's networks, which leave out what was assigned to a
// single tenant. An empty tenant is the installation.
func (a *App) tenantLDAPClient(ctx context.Context, guard netguard.Guard, tenant string) (ldap.Client, error) {
	c := ldap.Client{Guard: guard, Clock: a.Platform.Auth.Clock}
	if tenant != "" {
		for _, child := range a.splitCells {
			if string(child.ID) == tenant && child.Available() {
				c.Policy = child.Service.Environments.DevicePolicy(store.EnvProduction, false)
				return c, nil
			}
		}
		return c, ldap.Unreachable
	}
	rows, err := store.ListTenants(ctx, a.Platform.DB.SQL())
	if err != nil {
		return c, err
	}
	for _, row := range rows {
		if !row.Default {
			continue
		}
		networks, err := store.LoadTenantNetworks(ctx, a.Platform.DB.SQL(), row.ID)
		if err != nil {
			return c, err
		}
		c.Policy = netguard.Policy{Tenant: netguard.NewTenantScope(networks), Purpose: netguard.PurposeDevice, Environment: store.EnvProduction}
		return c, nil
	}
	return c, ldap.Unreachable
}

// signInTenant admits an open tenant while a directory's answer or a change of
// its settings ends access there.
func (a *App) signInTenant(ctx context.Context, id string) (authn.TenantDatabase, func(), bool, error) {
	peer, release, err := a.admitPeer(ctx, id)
	if err != nil || peer == nil {
		return authn.TenantDatabase{}, nil, false, err
	}
	for _, child := range a.splitCells {
		if child.API == peer {
			return child.accountDatabase(), release, true, nil
		}
	}
	release()
	return authn.TenantDatabase{}, nil, false, authn.ErrTenantBusy
}
