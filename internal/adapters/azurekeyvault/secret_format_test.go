package azurekeyvault

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/secretcheck"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestCachedTokenFormatting(t *testing.T) {
	const canary = "keyvault-format-canary"
	token := vault.SecretString(canary)
	defer token.Zero()
	secretcheck.Formats(t, cachedToken{value: token}, canary)
}
