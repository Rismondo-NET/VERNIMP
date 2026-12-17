package directory

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestMatchTargets(t *testing.T) {
	first := store.DirectoryClaim{Source: "entra", Kind: "group", Value: "shared"}
	second := store.DirectoryClaim{Source: "entra", Kind: "app_role", Value: "shared"}
	root := store.DirectoryClaim{Source: "ldap", Kind: "group", Value: "shared"}
	mappings := []store.TenantRoleMapping{
		{DirectoryClaim: first, Target: "a", Role: "admin"},
		{DirectoryClaim: second, Target: "a", Role: "viewer"},
		{DirectoryClaim: second, Target: "b", Role: "operator"},
		{DirectoryClaim: root, Target: store.PlatformTarget, Role: "admin"},
	}
	got := MatchTargets(mappings, []store.DirectoryClaim{first})
	if len(got) != 1 || got.RoleFor("a") != authz.Admin || got.RoleFor("b") != "" {
		t.Fatal("tenant, kind or provider crossed")
	}
	got = MatchTargets(mappings, []store.DirectoryClaim{first, second})
	if len(got) != 2 || got.RoleFor("a") != authz.Admin || got.RoleFor("b") != authz.Operator || got.RoleFor(store.PlatformTarget) != "" {
		t.Fatal("not highest independently")
	}
	got = MatchTargets(mappings, []store.DirectoryClaim{root})
	if len(got) != 1 || got.RoleFor(store.PlatformTarget) != authz.Admin || got.RoleFor("a") != authz.Admin || got.RoleFor("b") != authz.Admin || got.RoleFor("") != "" {
		t.Fatal("root needs no direct tenant assignments")
	}
}
