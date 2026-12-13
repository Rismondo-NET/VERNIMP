package vault

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/secretcheck"
)

func TestSecretFormattingThroughPrivateField(t *testing.T) {
	const canary = "format-canary-0123456789"
	secret := SecretString(canary)
	defer secret.Zero()
	holder := struct {
		name   string
		secret Secret
	}{"private", secret}
	if !ContainsSecret(holder) || !ContainsSecret(&holder) {
		t.Fatal("secret detection missed the private field")
	}
	secretcheck.Formats(t, holder, canary)
	secretcheck.Formats(t, struct{ Secret Secret }{secret}, canary)
	secretcheck.Formats(t, secret, canary)
}

func TestZeroWipesRevealedBytesAndEmptiesCopies(t *testing.T) {
	secret := SecretString("wipe-canary")
	copy := secret
	revealed := secret.Reveal()
	secret.Zero()
	for _, b := range revealed {
		if b != 0 {
			t.Fatal("Zero left data in a previously revealed slice")
		}
	}
	if !copy.IsZero() || copy.Reveal() != nil {
		t.Fatal("a copy still holds the cleared secret")
	}
	copy.Zero()
}
