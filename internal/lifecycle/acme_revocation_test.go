package lifecycle

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

func TestRevocationRechecksCurrentAdministrator(t *testing.T) {
	f := newInitFixture(t)
	actor := f.admin()
	f.exec("UPDATE users SET role='viewer' WHERE id='admin'")
	_, err := actor.RevokeACMEVersion(t.Context(), "cert", "ver_new", "ca", "", 4)
	if !errors.Is(err, authz.ErrRole) {
		t.Fatalf("expected the current role to reject revocation before inspecting the version, got %v", err)
	}
}
