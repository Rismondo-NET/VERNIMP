package entraid

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestRoleSources(t *testing.T) {
	const admins = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	config := store.EntraRoles{AppRoles: true, GroupMapping: true, Groups: []store.GroupRole{
		{Group: admins, DisplayName: "Admins", Role: "admin"},
	}}
	for _, tc := range []struct {
		name   string
		user   Identity
		cfg    store.EntraRoles
		role   authz.Role
		groups int
		code   string
	}{
		{"mapped", Identity{Groups: []string{admins}}, config, authz.Admin, 1, ""},
		{"unmapped", Identity{Groups: []string{"unknown"}}, config, "", 0, ""},
		{"both", Identity{Groups: []string{admins}, Roles: []string{RoleOperator}}, config, authz.Admin, 1, ""},
		{"app role wins", Identity{Roles: []string{RoleAdmin}, Groups: []string{}}, config, authz.Admin, 0, ""},
		{"missing groups", Identity{Roles: []string{RoleAdmin}}, config, "", 0, "entra_groups_missing"},
		{"overage", Identity{GroupsOverage: true, Roles: []string{RoleAdmin}}, config, "", 0, GroupOverage},
		{"overage with app roles only", Identity{GroupsOverage: true, Roles: []string{RoleAdmin}}, store.EntraRoles{AppRoles: true}, authz.Admin, 0, ""},
		{"both off", Identity{Roles: []string{RoleAdmin}}, store.EntraRoles{}, "", 0, NoRoleSources},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveRole(tc.user, tc.cfg)
			var problem *Problem
			if tc.code != "" {
				if !errors.As(err, &problem) || problem.Code != tc.code {
					t.Fatalf("got %v, want %s", err, tc.code)
				}
				return
			}
			if err != nil || got.Role != tc.role || len(got.MatchedGroups) != tc.groups {
				t.Fatalf("got %+v, %v", got, err)
			}
		})
	}
}
