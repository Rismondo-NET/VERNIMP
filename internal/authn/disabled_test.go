package authn

import (
	"context"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A password check takes a while. A user disabled during it gets no session.
func TestNoSessionForAUserDisabledWhileThePasswordWasChecked(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, "system", "operator", vault.NewSecret([]byte("a long enough password")), authz.Operator)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.newSession()
	if err != nil {
		t.Fatal(err)
	}
	session.User = u // as it was read before the check
	if _, err := s.SetDisabled(ctx, "system", u.ID, true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.openSession(ctx, &session, "test"); !errors.Is(err, ErrCredentials) {
		t.Errorf("a session for a disabled user: %v", err)
	}
}

// Callers ask beforehand whether a disable would be refused. The change keeps
// the rule itself, because the other administrator can be gone by then.
func TestTheChangeItselfKeepsTheLastLocalAdministrator(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	ctx := context.Background()
	u, err := s.CreateUser(ctx, "system", "keeper", vault.NewSecret([]byte("a long enough password")), authz.Admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetDisabled(ctx, "system", u.ID, true, nil); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disabling the last local administrator: %v", err)
	}
}

func TestPasswordChangeRejectsStaleSignInAndSession(t *testing.T) {
	t.Parallel()
	s, _ := newService(t)
	ctx := context.Background()
	password := vault.SecretString("old local test password")
	u, err := s.CreateUser(ctx, "system", "member", password, authz.Requester)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.Login(ctx, u.Username, password, "test")
	if err != nil {
		t.Fatal(err)
	}
	stale, err := s.newSession()
	if err != nil {
		t.Fatal(err)
	}
	stale.User = u
	if _, err := s.ChangeLocal(ctx, u, session.Token, ChangePassword, u.ID, "", vault.SecretString("changed local test password"), nil); err != nil {
		t.Fatal(err)
	}
	if err := s.openSession(ctx, &stale, "test"); !errors.Is(err, ErrCredentials) {
		t.Fatalf("login completed after password change: %v", err)
	}
	if err := s.CheckAccountSession(ctx, s.DB.SQL(), u, session.Token); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("session survived password change: %v", err)
	}
}
