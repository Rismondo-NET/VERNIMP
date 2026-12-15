package acme

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/secretcheck"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestExternalAccountFormatting(t *testing.T) {
	t.Parallel()
	const canary = "eab-format-canary"
	key := vault.SecretString(canary)
	defer key.Zero()
	secretcheck.Formats(t, externalAccount{key: key}, canary)
}
