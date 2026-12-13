package packetfence

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/secretcheck"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestSessionFormatting(t *testing.T) {
	const canary = "packetfence-format-canary"
	token := vault.SecretString(canary)
	defer token.Zero()
	secretcheck.Formats(t, session{token: token}, canary)
}
