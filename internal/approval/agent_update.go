package approval

import (
	"context"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const ActionAgentUpdate = "agent_update"
const AgentReleaseType = "agent_release"

func checkAgentUpdatesEnabled(ctx context.Context, q store.Querier, host string) error {
	var mode string
	if err := q.QueryRowContext(ctx, `SELECT `+store.WorkerAgentUpdatePolicySQL+` FROM worker_hosts WHERE id=?`, host).Scan(&mode); err != nil {
		return err
	}
	if mode == "off" {
		return invalid("updates are off on this computer. Change the update policy to give an approval")
	}
	return nil
}

// AgentRelease identifies the exact software approved for one host.
type AgentRelease struct {
	Version string
	SHA256  string
}

func (a AgentRelease) Ref() Ref {
	return Ref{Type: AgentReleaseType, ID: a.Version + " sha256:" + a.SHA256}
}

func (a AgentRelease) valid() bool {
	return agentrelease.ValidVersion(a.Version) && agentrelease.ValidSHA256(a.SHA256)
}

func parseAgentRelease(id string) AgentRelease {
	version, digest, _ := strings.Cut(id, " sha256:")
	a := AgentRelease{Version: version, SHA256: digest}
	if !a.valid() {
		return AgentRelease{}
	}
	return a
}

func (a Approval) agentReleaseFor(host string) AgentRelease {
	if a.Kind != SingleUse || a.Action != ActionAgentUpdate || len(a.Objects) != 2 ||
		!slices.Contains(a.Objects, Ref{Type: "worker_host", ID: host}) {
		return AgentRelease{}
	}
	for _, o := range a.Objects {
		if o.Type == AgentReleaseType {
			return parseAgentRelease(o.ID)
		}
	}
	return AgentRelease{}
}
