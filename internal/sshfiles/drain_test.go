package sshfiles

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/sshdrain"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/sshfixture"
	"golang.org/x/crypto/ssh"
)

func TestInventoryChannelCancellation(t *testing.T) {
	key := sshfixture.Signer(t)
	const limit = 300 * time.Millisecond
	sshdrain.Check(t, limit, func(dial func(context.Context) (net.Conn, error), host ssh.Signer) {
		ctx, cancel := clock.WithTimeout(t.Context(), limit)
		defer cancel()
		pin := Pin(string(ssh.MarshalAuthorizedKey(host.PublicKey())))
		results, _, e := Read(ctx, dial, "inventory", pin, key, []string{"/cert.pem"})
		if e != nil || len(results) != 1 || results[0].Outcome != "disconnected" {
			t.Error(results, e)
		}
	})
}
