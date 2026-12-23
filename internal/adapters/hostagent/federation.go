package hostagent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// farmWait is the shortest wait for the other servers of a farm. Their own
// deliveries run at the same time and need a few polls.
const farmWait = time.Minute

// farmTransport is what a binding needs that changes other hosts than its own.
type farmTransport interface {
	FarmServers(context.Context, workerchan.Host, []string) (workerchan.FarmServers, error)
}

// checkFarm refuses an AD FS binding that reaches a server which its own
// settings here protect. It runs at the pairing, at the plan and before every
// write, a rollback included: a server can become protected while a delivery
// waits. The lease asks once more in its own transaction.
func checkFarm(ctx context.Context, c transport, h workerchan.Host, b adapters.Binding) error {
	if b.Kind != workerchan.FederationBinding {
		return nil
	}
	nodes := workerchan.FederationNodes(b.Params)
	if nodes == nil {
		return workerchan.ErrInvalid
	}
	if !slices.Contains(nodes, strings.ToLower(strings.TrimSuffix(h.Hostname, "."))) {
		return refused(cause.FederationHostMissing, map[string]any{"enrolledHost": h.Hostname})
	}
	farm, ok := c.(farmTransport)
	if !ok {
		return remote.Errorf(remote.Terminal, "the transport cannot check the servers of the AD FS farm")
	}
	servers, err := farm.FarmServers(ctx, h, nodes)
	if err != nil {
		return err
	}
	if len(servers.Restricted) != 0 {
		return refused(cause.FederationNodeRestricted, map[string]any{"servers": strings.Join(servers.Restricted, ", ")})
	}
	if len(servers.ShortNamed) != 0 {
		return refused(cause.FederationNodeShortName, map[string]any{"servers": strings.Join(servers.ShortNamed, ", ")})
	}
	return nil
}

// CheckWrite implements adapters.WriteCheck: a farm that must not be changed, or
// is not ready for the certificate, is refused before the write is recorded.
func (*Adapter) CheckWrite(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) error {
	if err := checkFarmNow(ctx, t, b); err != nil {
		var parked *engine.Parked
		if errors.As(err, &parked) && (parked.Code == cause.FederationNodeRestricted || parked.Code == cause.FederationNodeShortName) {
			return &adapters.PlaceError{Err: err}
		}
		return err
	}
	return placeError(b, farmReady(ctx, t, selection(b), c.To))
}

// placeError marks what the host said about one service. While the job waits for
// such a service, deliveries for others can use the host.
func placeError(b adapters.Binding, err error) error {
	if !workerchan.ServiceTarget(b.Kind) {
		return err
	}
	why := cause.Of(err)
	if reason, _ := why.Evidence["hostReason"].(string); reason == "" || reason != why.Code || reason == cause.AgentLeaseExpired {
		return err
	}
	return &adapters.PlaceError{Err: engine.Yielding(err)}
}

func checkFarmNow(ctx context.Context, t adapters.Target, b adapters.Binding) error {
	if b.Kind != workerchan.FederationBinding {
		return nil
	}
	c, err := channel(t)
	if err != nil {
		return err
	}
	h, err := c.OutboundHost(ctx, t.ConnectionID)
	if err != nil {
		return err
	}
	return checkFarm(ctx, c, h, b)
}

// farmReady asks the primary server whether every other one has the certificate.
// They get it through deliveries of their own, so the change waits for them
// without a write that would count as refused.
func farmReady(ctx context.Context, t adapters.Target, b workerchan.Binding, fingerprint string) error {
	if b.Kind != workerchan.FederationBinding || fingerprint == "" {
		return nil
	}
	err := call(ctx, t, workerchan.Operation{Kind: workerchan.ReadBinding, Binding: &b, Fingerprint: fingerprint}, nil)
	why, ok := hostReadReport(err)
	if !ok || why.Code == cause.AgentLeaseExpired {
		return err
	}
	if why.Code != cause.FederationNodeNotReady && why.Code != cause.FederationFarmUnreadable {
		return refused(why.Code, why.Evidence) // the same answer that the change would get
	}
	return farmWaits(why)
}

func farmWaits(why cause.Cause) error {
	return cause.With(&remote.Error{Kind: remote.Retryable, RetryAfter: farmWait, Msg: "the AD FS farm is not ready for the certificate"}, why.Code, why.Evidence)
}

// farmRead gives a server of the farm that did not answer time to come back.
// The agent reads every one of them, because the primary server alone can have
// the new certificate already. Every other error is returned as it is.
func farmRead(err error) error {
	if why, ok := hostReadReport(err); ok && why.Code == cause.FederationFarmUnreadable {
		return farmWaits(why)
	}
	return err
}
