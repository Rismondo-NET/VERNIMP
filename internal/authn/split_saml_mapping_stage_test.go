package authn

import (
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Stage settings and read them back before preparing access. For a mixed
// source both account stages must follow this readback on separate writers.
func stageSAMLMappingPolicy(t *testing.T, policy store.EntraRoles, overflow bool, seedExternal func(*Service)) (*Service, splitSAMLFixture, store.SignInSettings) {
	t.Helper()
	ctx := t.Context()
	source, clk := newService(t)
	platform, platformClock := newService(t)
	id := store.NewID("inst")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	accessOK(t, err)
	v, err := vault.New(1, key)
	clear(key)
	accessOK(t, err)
	defer v.Zero()
	keys := &keystore.Keystore{Vault: v, Clock: clk}
	preparing(t, platform)
	for _, s := range []*Service{source, platform} {
		accessOK(t, store.CreateInstance(ctx, s.DB.SQL(), id, clk.Now()))
		accessOK(t, keys.CheckKEK(ctx, s.DB))
	}
	ca := internalca.Authority{DB: source.DB, Keys: keys, Clock: clk, Audit: source.Audit}
	_, _, err = ca.Ensure(ctx, id)
	accessOK(t, err)
	root, _ := orderInstallAccount(t, source, authz.Admin)
	cfg := accessConfig(source, store.SignInProtocolSAML)
	policy.Groups = slices.Clone(policy.Groups)
	cfg.Roles = &policy
	cfg.SAMLEntityID = "https://audience.example.test/application"
	idp := samldouble.New(t, accessDirectory, clk.Now())
	cfg.SAMLSigningCertificate = idp.CertificatePEM()
	err = ValidateSplitSAMLSettings(cfg, "https://console.example.test"+SignInCallbackPath, clk)
	if overflow {
		// Only this negative control stages a refused policy: an already staged
		// copy must still fail atomically in PrepareMigrationAccess on its own.
		if err != store.ErrConflict {
			t.Fatal("expected pre-staging refusal of 33 assignments")
		}
	} else {
		accessOK(t, err)
	}
	accessOK(t, store.PutSignInSettings(ctx, source.DB.SQL(), cfg))
	if seedExternal != nil {
		seedExternal(source)
	}

	from := samlReceiptSnapshot(t, source)
	tx, err := platform.DB.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	defer func() { _ = tx.Rollback() }()
	accessOK(t, store.StageSplitAuthority(ctx, from, tx))
	accessOK(t, store.StageSplitUpdates(ctx, from, tx))
	accessOK(t, store.StageSplitAccessPolicy(ctx, from, tx, id))
	if seedExternal == nil {
		accessOK(t, store.StageSplitUsers(ctx, from, tx))
	}
	accessOK(t, store.StageSplitSAMLSettings(ctx, from, tx, id, SourceDirectory, cfg))
	accessOK(t, tx.Commit())
	accessOK(t, from.Rollback())
	fresh, staged := samlReceiptSnapshot(t, source), samlReceiptSnapshot(t, platform)
	accessOK(t, store.CheckStagedSplitSAMLSettings(ctx, fresh, staged, id, SourceDirectory, cfg))
	accessOK(t, fresh.Rollback())
	accessOK(t, staged.Rollback())
	return source, splitSAMLFixture{service: platform, clk: platformClock, idp: idp, root: root, platformID: id}, cfg
}

func TestSplitSAMLMappingStage(t *testing.T) {
	// Deliberately not in storage order. Include every account role and labels
	// that must survive the JSON round trip, not just a count of assignments.
	groups := []store.GroupRole{
		{Group: splitOtherGroup, DisplayName: "Leitung & Prüfung", Role: "admin"},
		{Group: accessGroup, DisplayName: "Betrieb", Role: "operator"},
		{Group: idfixture.UUID(101), DisplayName: "Team A", Role: "scoped"},
		{Group: idfixture.UUID(102), DisplayName: "Anträge", Role: "requester"},
	}
	for i := len(groups); i < 32; i++ {
		groups = append(groups, store.GroupRole{Group: idfixture.UUID(50 + uint32(i)),
			DisplayName: fmt.Sprintf("Readers %02d", i), Role: "viewer"})
	}
	apps := []store.GroupRole{
		{Group: entraid.RoleAdmin, DisplayName: entraid.RoleAdmin, Role: "admin"},
		{Group: entraid.RoleOperator, DisplayName: entraid.RoleOperator, Role: "operator"},
		{Group: entraid.RoleViewer, DisplayName: entraid.RoleViewer, Role: "viewer"},
	}
	for _, tc := range []struct {
		name                 string
		policy               store.EntraRoles
		wantGroups, wantApps int
		overflow             bool
	}{
		{"groups only", store.EntraRoles{GroupMapping: true, Groups: groups}, 32, 0, false},
		{"mixed at limit", store.EntraRoles{GroupMapping: true, AppRoles: true, Groups: groups[:29]}, 29, 3, false},
		{"saved groups disabled", store.EntraRoles{AppRoles: true, Groups: groups}, 0, 3, false},
		{"mixed over limit", store.EntraRoles{GroupMapping: true, AppRoles: true, Groups: groups[:30]}, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			source, f, _ := stageSAMLMappingPolicy(t, tc.policy, tc.overflow, nil)
			platform, actor := f.service, f.root.ID
			err := platform.PrepareMigrationAccess(ctx, splitFirst, "First", actor)
			q := samlReceiptSnapshot(t, platform)
			if tc.overflow {
				if !errors.Is(err, store.ErrConflict) {
					t.Fatalf("expected atomic refusal of 33 assignments, got %v", err)
				}
				var empty bool
				accessOK(t, q.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM tenants)
					AND NOT EXISTS(SELECT 1 FROM tenant_members) AND NOT EXISTS(SELECT 1 FROM tenant_role_mappings)
					AND NOT EXISTS(SELECT 1 FROM audit_log)`).Scan(&empty))
				if !empty {
					t.Fatal("partial access projection after mapping overflow")
				}
			} else {
				accessOK(t, err)
				tenants, err := store.ListTenants(ctx, q)
				accessOK(t, err)
				if len(tenants) != 1 || tenants[0].ID != splitFirst || !tenants[0].Default || tenants[0].State != "active" {
					t.Fatal("expected only the first active default tenant")
				}
				members, err := store.ListTenantMembers(ctx, q, store.PlatformTarget)
				accessOK(t, err)
				if len(members) != 1 || members[0].UserID != actor || members[0].Role != "admin" {
					t.Fatal("platform membership is not limited to the named local administrator")
				}
				// The local-only projection checker must not become a directory approval.
				if store.CheckSplitAccess(ctx, samlReceiptSnapshot(t, source), q, splitFirst, actor) != store.ErrConflict {
					t.Fatal("local-only readback accepted directory mappings")
				}
			}
			settings, err := store.GetSignInSettings(ctx, q)
			accessOK(t, err)
			if !reflect.DeepEqual(settings.Roles, &tc.policy) {
				t.Fatal("stored SAML policy changed during preparation")
			}
			role, err := store.GetDatabaseRole(ctx, q)
			accessOK(t, err)
			if role.Role != "platform" || !role.Preparing {
				t.Fatal("access preparation activated the platform")
			}
			var idle bool
			accessOK(t, q.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM sessions)
				AND NOT EXISTS(SELECT 1 FROM sign_in_flows) AND NOT EXISTS(SELECT 1 FROM platform_verified_groups)`).Scan(&idle))
			if !idle {
				t.Fatal("access preparation populated sign-in state")
			}
			rows, err := store.AllRoleMappings(ctx, q)
			accessOK(t, err)
			if len(rows) != tc.wantGroups+tc.wantApps {
				t.Fatalf("got %d mappings across all targets, want %d groups and %d app roles", len(rows), tc.wantGroups, tc.wantApps)
			}
			check := func(kind string, entries []store.GroupRole, enabled int) {
				t.Helper()
				for i, e := range entries {
					claim := store.DirectoryClaim{Source: SourceDirectory, Kind: kind, Value: e.Group}
					var want authz.Role
					if i < enabled {
						want = authz.Role(e.Role)
						m := store.TenantRoleMapping{DirectoryClaim: claim, Target: splitFirst, DisplayName: e.DisplayName, Role: e.Role, Created: platform.Clock.Now()}
						if !slices.Contains(rows, m) {
							t.Errorf("missing exact tenant mapping for %s %d (%s)", kind, i, want)
						}
					}
					got := directory.MatchTargets(rows, []store.DirectoryClaim{claim})
					if got.RoleFor(splitFirst) != want || got.RoleFor(store.PlatformTarget) != "" {
						t.Errorf("wrong tenant or platform access for %s %d", kind, i)
					}
				}
			}
			check("group", groups, tc.wantGroups)
			check("app_role", apps, tc.wantApps)
		})
	}
}
