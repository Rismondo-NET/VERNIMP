package store_test

import (
	"database/sql"
	"fmt"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

// Exercise the real writer so a change to its wire claims, default policy,
// role translation or timestamp semantics cannot silently diverge from store.
func TestCheckSplitSAMLAccessPrepare(t *testing.T) {
	t.Parallel()
	groups := []store.GroupRole{
		{Group: idfixture.UUID(111), DisplayName: "Leitung & Prüfung", Role: "admin"},
		{Group: idfixture.UUID(110), DisplayName: "Anträge", Role: "requester"},
		{Group: idfixture.UUID(112), DisplayName: "Team", Role: "scoped"},
		{Group: idfixture.UUID(113), DisplayName: "Betrieb", Role: "operator"},
	}
	for i := len(groups); i < 32; i++ {
		groups = append(groups, store.GroupRole{Group: idfixture.UUID(50 + uint32(i)), DisplayName: fmt.Sprintf("Group %d", i), Role: "viewer"})
	}
	for _, tc := range []struct {
		name            string
		policy          *store.EntraRoles
		count, external int
	}{
		{"legacy", nil, 3, 5},
		{"apps", &store.EntraRoles{AppRoles: true}, 3, 5},
		{"inactive-groups", &store.EntraRoles{AppRoles: true, Groups: groups}, 3, 5},
		{"only-groups", &store.EntraRoles{GroupMapping: true, Groups: groups}, 32, 5},
		{"mixed", &store.EntraRoles{GroupMapping: true, AppRoles: true, Groups: groups[:29]}, 32, 5},
		{"empty", nil, 3, 0},
		{"empty-groups", &store.EntraRoles{GroupMapping: true, Groups: groups[:1]}, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Each policy owns its group list as well as its two database files.
			if tc.policy != nil {
				tc.policy.Groups = slices.Clone(tc.policy.Groups)
			}
			ctx := t.Context()
			from, to, id, expected, accounts, actor := store.StagedSAMLAccessFixture(t, tc.policy, tc.external == 0)
			if accounts == nil || len(accounts) != tc.external {
				t.Fatal("unexpected external inventory")
			}
			first := store.NewID("tenant")
			clk := clock.NewFake(store.T(1500))
			s := authn.New(to, clk, audit.New(to, clk))
			if err := s.PrepareMigrationAccess(ctx, first, "First", actor); err != nil {
				t.Fatal("access preparation failed")
			}
			reader := func(db *store.DB) *sql.Tx {
				t.Helper()
				r, err := store.OpenReadOnly(ctx, db.Path())
				if err != nil {
					t.Fatal("cannot open query-only fixture")
				}
				t.Cleanup(func() { _ = r.Close() })
				tx, err := r.SQL().BeginTx(ctx, nil)
				if err != nil {
					t.Fatal("cannot begin readback")
				}
				t.Cleanup(func() { _ = tx.Rollback() })
				return tx
			}
			check := func(src, dst *sql.Tx) error {
				return store.CheckSplitSAMLAccess(ctx, src, dst, id, authn.SourceDirectory, expected, accounts, first, actor)
			}
			dst := reader(to)
			if err := check(reader(from), dst); err != nil {
				t.Fatal(err)
			}
			var exact bool
			if err := dst.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM tenant_role_mappings)=?
				AND (SELECT count(*) FROM tenant_members)=8 AND (SELECT count(*) FROM users)=?
				AND (SELECT count(*) FROM users WHERE idp_subject<>'')=?
				AND (SELECT count(*) FROM tenant_members WHERE target='platform')=1
				AND EXISTS(SELECT 1 FROM tenant_members WHERE target='platform' AND role='admin' AND user_id=?)
				AND NOT EXISTS(SELECT 1 FROM tenant_members m JOIN users u ON m.user_id=u.id WHERE u.idp_subject<>'' OR u.retired=1)
				AND NOT EXISTS(SELECT 1 FROM platform_verified_groups) AND total_changes()=0`, tc.count, 8+tc.external, tc.external, actor).Scan(&exact); err != nil || !exact {
				t.Fatal("unexpected prepared projection")
			}
			switch tc.name {
			case "empty", "empty-groups":
				if store.CheckSplitSAMLAccess(ctx, reader(from), dst, id, authn.SourceDirectory, expected, nil, first, actor) != store.ErrConflict {
					t.Fatal("accepted unknown inventory after access preparation")
				}
				change := `UPDATE tenant_members SET user_id='a' WHERE target='platform'`
				if tc.name == "empty-groups" {
					change = `DELETE FROM tenant_role_mappings WHERE kind='group'`
				}
				if _, err := to.SQL().ExecContext(ctx, change); err != nil || check(reader(from), reader(to)) != store.ErrConflict {
					t.Fatal("missed prepared access drift without external accounts")
				}
				// Pin the original prepared projection to isolate subsequent source drift.
				if check(reader(from), dst) != nil {
					t.Fatal("original prepared snapshot no longer matches")
				}
				subject := groups[1].Group
				u := store.User{ID: store.NewID("usr"), Role: "viewer", Created: clk.Now(),
					Username: authn.SourceDirectory + ":" + expected.TenantID + ":" + subject, IDPTenant: expected.TenantID, IDPSubject: subject}
				if err := store.CreateUser(ctx, from.SQL(), u); err != nil || check(reader(from), dst) != store.ErrConflict {
					t.Fatal("missed new external account after access preparation")
				}
			case "apps":
				// Keep the accounts identical and the audit actor and grants intact.
				// Another enabled local admin still satisfies the recovery check.
				for _, db := range []*store.DB{from, to} {
					if _, err := db.SQL().ExecContext(ctx, `UPDATE users SET disabled=1 WHERE id=?`, actor); err != nil {
						t.Fatal("cannot disable selected fixture administrator")
					}
				}
				if check(reader(from), reader(to)) != store.ErrConflict {
					t.Fatal("accepted disabled administrator with matching grants")
				}
			case "mixed":
				// Model an exact but oversized projection, beyond the writer's cap.
				expected.Roles = &store.EntraRoles{GroupMapping: true, AppRoles: true, Groups: slices.Clone(groups[:30])}
				for _, db := range []*store.DB{from, to} {
					if err := store.PutSignInSettings(ctx, db.SQL(), expected); err != nil {
						t.Fatal("cannot set oversized fixture policy")
					}
				}
				g := groups[29]
				if _, err := to.SQL().ExecContext(ctx, `INSERT INTO tenant_role_mappings(target,tenant_id,source,kind,value,display_name,role,created_ms)
					VALUES(?,?,?,'group',?,?,?,?)`, first, first, authn.SourceDirectory, g.Group, g.DisplayName, g.Role, store.Ms(clk.Now())); err != nil {
					t.Fatal("cannot construct oversized fixture")
				}
				if check(reader(from), reader(to)) != store.ErrConflict {
					t.Fatal("accepted 33 active mappings")
				}
			case "inactive-groups":
				g := groups[0]
				if err := store.CreateTenantRoleMapping(ctx, to.SQL(), store.TenantRoleMapping{
					DirectoryClaim: store.DirectoryClaim{Source: authn.SourceDirectory, Kind: "group", Value: g.Group},
					Target:         first, DisplayName: g.DisplayName, Role: g.Role, Created: clk.Now(),
				}); err != nil || check(reader(from), reader(to)) != store.ErrConflict {
					t.Fatal("expected refusal of a retained but inactive group")
				}
			}
		})
	}
}
