package authn

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestOIDCSignedGuestAndOverage(t *testing.T) {
	ctx := t.Context()
	s, clk := newService(t)
	q := s.DB.SQL()
	root, _ := orderInstallAccount(t, s, authz.Admin)
	d := entradouble.Start(t, clk, entradouble.Options{})
	key := make([]byte, 32)
	_, err := rand.Read(key)
	accessOK(t, err)
	defer clear(key)
	v, err := vault.New(1, key)
	accessOK(t, err)
	f := Federation{Service: s, Keys: &keystore.Keystore{Clock: clk, Vault: v}, RedirectURI: "https://console.example.test/auth/callback", Provider: &entraid.Client{Guard: &netguard.Guard{LoopbackForTests: true}, Clock: clk, Test: d.Network()}}
	cfg := accessConfig(s, store.SignInProtocolOIDC)
	cfg.TenantID = entradouble.Tenant
	cfg.ClientID = entradouble.Client
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	accessOK(t, f.Prepare(ctx, root.ID))
	cfg, err = f.Settings(ctx)
	accessOK(t, err)
	cfg.SecretID, cfg.CertificatePEM = cfg.PendingSecretID, cfg.PendingCertificatePEM
	cfg.PendingSecretID, cfg.PendingCertificatePEM = "", ""
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	d.RegisterRedirect(f.RedirectURI)
	accessOK(t, d.RegisterCertificate([]byte(cfg.CertificatePEM)))
	team := store.Team{ID: store.NewID("team"), Name: "Fixture readers"}
	accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateTeam(ctx, tx, team); err != nil {
			return err
		}
		return store.ReplaceTeamMemberSources(ctx, tx, team.ID, []store.TeamMemberSource{{Source: SourceDirectory, Principal: accessGroup, Access: "read"}})
	}))
	signIn := func(extra map[string]any) Arrival {
		t.Helper()
		d.Set(entradouble.Faults{Claims: func(m map[string]any) {
			for k, v := range extra {
				m[k] = v
			}
		}})
		dep, err := f.StartSignIn(ctx)
		accessOK(t, err)
		reply, err := d.Authorize(dep.URL, entradouble.Account{ObjectID: accessGuest, Name: "Guest", Roles: []string{entraid.RoleViewer}})
		if err != nil {
			t.Fatal("fixture authorization failed")
		}
		out, err := f.Complete(ctx, Callback{Cookie: dep.Cookie, State: reply.Get("state"), Code: reply.Get("code"), Source: "fixture"})
		accessOK(t, err)
		return out
	}
	partial := map[string]any{"groups": []string{accessGroup}, "hasgroups": true}
	cfg.Roles.GroupMapping = false
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	legacy := signIn(partial)
	if legacy.Session == nil || len(legacy.Session.User.TeamGrants) != 0 || legacy.Session.User.Role != "viewer" {
		t.Fatalf("combined team drop: %s", legacy.Problem)
	}
	cfg.Roles.GroupMapping = true
	accessOK(t, store.PutSignInSettings(ctx, q, cfg))
	prepareAccess(t, s)
	addSecond(t, s, store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup})
	ok := signIn(map[string]any{"groups": []string{accessGroup}})
	if ok.Session == nil || len(ok.Session.User.TeamGrants) != 1 {
		t.Fatalf("expected assigned guest: %s", ok.Problem)
	}
	u := ok.Session.User
	if u.IDPTenant != entradouble.Tenant || u.IDPSubject != accessGuest || u.ID != legacy.Session.User.ID {
		t.Fatal("wrong resource-directory guest identity")
	}
	checkAccess(t, s, u, 2, authz.Operator, authz.Admin)
	for i, claims := range []map[string]any{nil, {"_claim_names": map[string]string{"groups": "src1"}, "_claim_sources": map[string]any{"src1": map[string]string{"endpoint": "https://unused.example.test/"}}}, {"_claim_sources": map[string]string{"groups": "src1"}}, {"hasgroups": true}, partial} {
		out := signIn(claims)
		want := entraid.GroupOverage
		if claims == nil {
			want = entraid.GroupsMissing
		}
		if out.Session != nil || out.Problem != want || !strings.Contains(out.RefusalMessage, "Groups assigned to the application") {
			t.Fatalf("refusal %d: %s", i, out.Problem)
		}
		checkAccess(t, s, u, 2, authz.Operator, authz.Admin)
	}
}

func TestEntraGroupBoundaries(t *testing.T) {
	for protocol, n := range map[string]int{store.SignInProtocolOIDC: 200, store.SignInProtocolSAML: 150} {
		t.Run(protocol, func(t *testing.T) {
			groups := make([]string, n+1)
			for i := range groups {
				groups[i] = fmt.Sprintf("a47af4c1-4970-465b-9808-%012d", i)
			}
			facts, err := entraClaims(protocol, entraid.Identity{Groups: groups[:n]}, true)
			if err != nil || len(facts) != n {
				t.Fatalf("limit: %v", err)
			}
			for _, list := range [][]string{groups, nil, {accessGroup, "invalid"}} {
				if _, err := entraClaims(protocol, entraid.Identity{Groups: list}, true); !errors.Is(err, ErrIncompleteGroups) {
					t.Fatal("incomplete list accepted")
				}
			}
		})
	}
}
