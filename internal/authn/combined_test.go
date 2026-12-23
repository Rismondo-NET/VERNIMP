package authn

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestCombinedMutationsRefuseSplitHandles(t *testing.T) {
	ctx := t.Context()
	platform, clk := newService(t)
	cell, _ := newService(t)
	u, _ := orderInstallAccount(t, platform, authz.Viewer)
	actor, _ := orderInstallAccount(t, platform, authz.Admin)
	s := NewForCell(platform.DB, cell.DB, clk, platform.Audit)
	f := &Federation{Service: s}
	server := ldapdouble.Start(t, clk, ldapdouble.Options{})
	cfg := ldap.Config{Servers: []string{server.Address}, CAPEM: server.CAPEM, BaseDN: ldapdouble.BaseDN, UPNSuffix: "example.test",
		Groups: []store.GroupRole{{Group: ldapdouble.GroupDN, DisplayName: "Readers", Role: string(authz.Viewer)}}}
	for name, run := range map[string]func() error{
		"SetDisabled": func() error {
			_, err := s.SetDisabled(ctx, actor.ID, u.ID, true, nil)
			return err
		},
		"ChangeLocal": func() error {
			_, err := s.ChangeLocal(ctx, actor, "", ChangeRole, u.ID, string(authz.Operator), vault.Secret{}, nil)
			return err
		},
		"Configure":  func() error { return f.Configure(ctx, actor.ID, "", "", "", 0, nil, EntraOptions{}) },
		"Deactivate": func() error { return f.Deactivate(ctx, actor.ID) },
		"Activate":   func() error { return f.Activate(ctx, actor.ID) },
		"unassigned": func() error { return f.unassigned(ctx, store.SignInFlow{}, entraid.Identity{}) },
		"signIn": func() error {
			return f.signIn(ctx, store.SignInFlow{}, entraid.Identity{}, authz.Viewer, true, "fixture", &Arrival{})
		},
		"ConfigureLDAP": func() error {
			return f.ConfigureLDAP(ctx, LDAPAdmin{Actor: actor.ID}, nil, cfg, 30, vault.Secret{}, vault.Secret{})
		},
		"SetLDAPActive":  func() error { return f.SetLDAPActive(ctx, LDAPAdmin{Actor: actor.ID}, 1, true) },
		"dropLDAPAccess": func() error { return f.dropLDAPAccess(ctx, 1, "fixture") },
		"openLDAPSession": func() error {
			_, err := f.openLDAPSession(ctx, LDAPSettings{}, ldap.Identity{}, "fixture")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(); !errors.Is(err, errCombinedDB) {
				t.Fatalf("expected combined database refusal, got %v", err)
			}
		})
	}
}

func TestPlatformSessionCellGrantsAndAtomicDisable(t *testing.T) {
	ctx := t.Context()
	platform, clk := newService(t)
	u, password := orderInstallAccount(t, platform, authz.Viewer)
	session, err := platform.Login(ctx, u.Username, password, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	// Separate fixtures expose which reader was used. The cell has a user
	// projection and one grant but neither a login credential nor a session.
	cell, _ := newService(t)
	team := store.Team{ID: store.NewID("team"), Name: "fixture"}
	if err := cell.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateUser(ctx, tx, store.User{ID: u.ID, Username: u.Username, Role: u.Role, Created: u.Created}); err != nil {
			return err
		}
		if err := store.CreateTeam(ctx, tx, team); err != nil {
			return err
		}
		return store.ReplaceTeamMemberSources(ctx, tx, team.ID, []store.TeamMemberSource{{Source: "local", Principal: u.ID, Access: "read"}})
	}); err != nil {
		t.Fatal(err)
	}
	s := NewForCell(platform.DB, cell.DB, clk, platform.Audit)
	got, err := s.Authenticate(ctx, session.Token)
	if err != nil || got.ID != u.ID || len(got.TeamGrants) != 1 || got.TeamGrants[0].TeamID != team.ID {
		t.Fatalf("expected platform session and cell grant: %v", err)
	}
	missing := NewForCell(platform.DB, nil, clk, platform.Audit)
	if _, err := missing.Authenticate(ctx, session.Token); !errors.Is(err, ErrSession) {
		t.Fatalf("missing cell: %v", err)
	}
	f := &Federation{Service: missing}
	if err := f.signIn(ctx, store.SignInFlow{}, entraid.Identity{}, "", false, "fixture", &Arrival{}); !errors.Is(err, errCombinedDB) {
		t.Fatalf("missing cell during sign-in: %v", err)
	}
	key := sha256.Sum256([]byte(store.NewID("fixture")))
	if err := store.CreateMCPToken(ctx, platform.DB.SQL(), store.MCPToken{ID: store.NewID("mcp"), Name: "fixture", UserID: u.ID, CreatedBy: u.ID, Created: clk.Now()}, key); err != nil {
		t.Fatal(err)
	}
	// On a combined store, the callback observes both changes, but its error
	// must leave the user enabled and the original session valid.
	stop := errors.New("rollback fixture")
	_, err = platform.SetDisabled(ctx, "system", u.ID, true, func(tx *sql.Tx, _ store.User) error {
		user, err := store.GetUser(ctx, tx, u.ID)
		if err != nil || !user.Disabled {
			t.Fatalf("account change missing inside transaction: %v", err)
		}
		if _, err := store.GetSession(ctx, tx, digest(session.Token)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("session removal missing inside transaction: %v", err)
		}
		tokens, err := store.ListMCPTokens(ctx, tx, u.ID, clk.Now())
		if err != nil || len(tokens) != 1 || tokens[0].Revoked.IsZero() {
			t.Fatalf("missing revocation inside transaction: %v", err)
		}
		return stop
	})
	if _, tokenErr := store.ActiveMCPToken(ctx, platform.DB.SQL(), key, clk.Now()); tokenErr != nil {
		t.Fatalf("revocation did not roll back: %v", tokenErr)
	}
	if !errors.Is(err, stop) {
		t.Fatalf("callback error: %v", err)
	}
	if got, err := platform.Authenticate(ctx, session.Token); err != nil || got.ID != u.ID || len(got.TeamGrants) != 0 {
		t.Fatalf("combined change did not roll back: %v", err)
	}
}
