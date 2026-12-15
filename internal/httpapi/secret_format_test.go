package httpapi

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/secretcheck"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestSecretFieldFormatting(t *testing.T) {
	t.Parallel()
	const canary = "request-format-canary"
	value := vault.SecretString(canary)
	defer value.Zero()
	secretcheck.Formats(t, secretField{value: value}, canary)
}
