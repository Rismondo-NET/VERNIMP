package builtin

import (
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Platform capabilities are declared by manifests and enforced by the
// registry a cell receives, never by adapter name (AGENTS.md, rule 1).
func allAdapters(t *testing.T) *adapters.Registry {
	t.Helper()
	var persistent []adapters.Adapter
	for _, f := range Persistent() {
		persistent = append(persistent, f((*store.DB)(nil)))
	}
	return Registry().With(persistent...)
}

func TestInProcessTargetsDeclareChangesPlatform(t *testing.T) {
	for _, m := range allAdapters(t).Manifests() {
		if m.Capabilities.InProcess && !m.Capabilities.ChangesPlatform {
			t.Errorf("%s runs inside this server but does not declare changes_platform", m.Type)
		}
	}
}

// The platform-touching modes found in the tree when the capability was added.
// A new one must be added here on purpose, with a reason in the report.
func TestPlatformOnlyAdaptersAreTheReviewedOnes(t *testing.T) {
	var got []string
	for _, m := range allAdapters(t).Manifests() {
		if m.Capabilities.PlatformOnly() {
			got = append(got, m.Type)
		}
	}
	if !slices.Equal(got, []string{"vernimp_console"}) {
		t.Fatalf("platform-only adapters: %v", got)
	}
}

func TestTenantRegistryHasNoPlatformTarget(t *testing.T) {
	all := allAdapters(t)
	if all.ForTenant(true) != all {
		t.Fatal("the default tenant must keep the installation's registry")
	}
	tenant := all.ForTenant(false)
	if _, err := tenant.Get("vernimp_console"); err == nil {
		t.Fatal("a tenant administrator can reach the console target")
	}
	if _, err := all.Get("vernimp_console"); err != nil {
		t.Fatalf("the default tenant lost the console target: %v", err)
	}
	if len(tenant.Manifests()) != len(all.Manifests())-1 {
		t.Fatalf("tenant registry lost other adapters: %d of %d", len(tenant.Manifests()), len(all.Manifests()))
	}
	for _, m := range all.Manifests() {
		if _, err := tenant.Get(m.Type); (err == nil) == m.Capabilities.PlatformOnly() {
			t.Errorf("%s: tenant availability does not follow its manifest", m.Type)
		}
	}
	if tenant.ReadBackOnlyKinds() == "" {
		t.Fatal("derived registry data missing")
	}
}

func TestClaimableIdentitiesAreTheReviewedOnes(t *testing.T) {
	var got []string
	for _, m := range allAdapters(t).Manifests() {
		if ns := m.Capabilities.ClaimNamespace; ns != "" {
			got = append(got, m.Type+"="+ns)
		}
	}
	// Both TrueNAS types read the same host ID and share one namespace.
	want := []string{"f5_bigip=f5_bigip", "flytimp=flytimp", "fortios=fortios", "netscaler=netscaler", "packetfence=packetfence", "panos=panos",
		"redfish=redfish", "routeros=routeros", "styrimp=styrimp", "truenas=truenas", "truenas-core=truenas", "vcenter=vcenter"}
	if !slices.Equal(got, want) {
		t.Fatalf("claimable: %v, reviewed: %v", got, want)
	}
	r := allAdapters(t)
	if ns, ok := r.ClaimNamespace("truenas-core"); !ok || ns != "truenas" {
		t.Fatalf("truenas-core: %q %v", ns, ok)
	}
	for _, kind := range []string{"vernimp_console", "hostagent", "opnsense", "proxmox", "unknown"} {
		if _, ok := r.ClaimNamespace(kind); ok {
			t.Errorf("%s is claimable", kind)
		}
	}
}
