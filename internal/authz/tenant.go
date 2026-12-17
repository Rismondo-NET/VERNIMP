package authz

import (
	"github.com/Rismondo-NET/VERNIMP/internal/cacatalogue"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// ForTenant is the copy of the installation's environments one cell reads.
// The default tenant (and the combined installation) keeps every setting, so
// nothing changes for it. Every other tenant loses the settings that reach the
// provider's own network or name the provider's own test systems: private ACME
// directories, staging DNS zones and staging directories that are not public
// CAs of the catalogue. Its DNS and CA profiles are then classified as
// production, so the production gate applies to them. scope limits device
// addresses to the tenant's device ranges; nil keeps today's rules for the
// default tenant only. Another tenant without a scope gets one without
// ranges, so a forgotten scope reaches no private address instead of all.
func (p Environments) ForTenant(defaultTenant bool, scope *netguard.TenantScope) Environments {
	p.TenantNetworks = scope
	if defaultTenant {
		return p
	}
	if scope == nil {
		p.TenantNetworks = netguard.NewTenantScope(netguard.TenantNetworks{})
	}
	p.PrivateACMEDirectories = nil
	p.StagingZones = nil
	var public []string
	for _, d := range p.StagingDirectories {
		if _, known := cacatalogue.Default().ByDirectory(d); known {
			public = append(public, d)
		}
	}
	p.StagingDirectories = public
	return p
}
