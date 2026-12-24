package cause

// TenantNetworkMissing: saved objects need a private address that their tenant
// may not use. The evidence counts them.
const TenantNetworkMissing = "tenant_network_missing"

// PlatformAdminNeeded: the object belongs to something every tenant uses, and
// the account that asked does not administer the platform (any more).
const PlatformAdminNeeded = "platform_admin_needed"

func init() {
	registerFixedSentences(map[string]string{
		PlatformAdminNeeded: "The console of all tenants uses this certificate, so only a platform administrator can change it, deliver it or take out its key.",
	})
	registerSentences(map[string]func(Cause, bool) string{
		TenantNetworkMissing: func(c Cause, _ bool) string {
			uses := text(c.Evidence, "uses")
			if uses == "" {
				uses = "Some objects"
			}
			return "These need a private address that this tenant may not use: " + uses + ". They stay saved, but VERNIMP refuses the connection until the network is assigned to the tenant or the address is changed."
		},
	})
}
