package authn

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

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
	if _, err := s.SetDisabled(ctx, "system", u.ID, true, func(*sql.Tx, store.User) error {
		t.Fatal("ran a combined change across different handles")
		return nil
	}); err == nil {
		t.Fatal("accepted different handles for a combined mutation")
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
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatalf("callback error: %v", err)
	}
	if got, err := platform.Authenticate(ctx, session.Token); err != nil || got.ID != u.ID || len(got.TeamGrants) != 0 {
		t.Fatalf("combined change did not roll back: %v", err)
	}
}
