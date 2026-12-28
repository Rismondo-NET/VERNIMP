package workerchan

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// AgentHold is how long a server lets an agent wait for the next step of work
// that is under way, or for the request of a device. It has to stay below the
// 10 s an agent gives a request.
const AgentHold = 6 * time.Second

const holdStep = 250 * time.Millisecond

// deviceAgent says whether a host gets certificates from an AD CS CA for the
// devices of a SCEP or EST profile in service.
const deviceAgent = `SELECT EXISTS(SELECT 1 FROM adcs_profile_agents a JOIN scep_profiles p ON p.ca_id=a.ca_profile_id WHERE a.host_id=? AND p.enabled=1)`

// PollHeld is PollBinary for a server that lets the agent wait. An agent asks
// again as soon as it has reported a step, a moment before the job has the next
// one. Told that there is nothing to do, it would sleep for half a minute, and
// a delivery of six steps, or an inspection of a computer with six places,
// would take minutes.
//
// An agent of a CA for devices always waits here, and is asked to come back at
// once. A device sends its request at any time and gives up soon. Windows then
// starts again and ends up with two certificates.
func (c *Channel) PollHeld(ctx context.Context, p Peer, version, legacyMode string, agentPoll AgentPoll) (Lease, error) {
	from := c.Clock.Now()
	out, err := c.PollBinary(ctx, p, version, legacyMode, agentPoll)
	// What an agent says about its own update gets its answer at once.
	if err != nil || c.Hold <= 0 || out.ID != "" || out.AgentAck != "" || agentPoll.UpdateID != "" {
		return out, err
	}
	// Without the answer the agent keeps its usual pause.
	var devices bool
	if agentPoll.Enrollment && (agentPoll.ADCSPermission == ADCSPermissionOn || agentPoll.ADCSPermission == ADCSPermissionFile) {
		_ = c.DB.SQL().QueryRowContext(ctx, deviceAgent, p.id).Scan(&devices)
	}
	out.AskAgain = devices
	tried := ""
	for until := from.Add(c.Hold); ; {
		var offered string
		var due bool
		if err := c.DB.SQL().QueryRowContext(ctx, `SELECT COALESCE((SELECT id FROM worker_operations WHERE host_id=?1 AND state='offered' AND `+activeJob+` ORDER BY offered_ms DESC,id DESC LIMIT 1),''),
			EXISTS(SELECT 1 FROM jobs WHERE lock_key IN ('connection:'||(SELECT connection_id FROM worker_hosts WHERE id=?1),'worker_host:'||?1) AND state IN ('queued','running') AND next_run_ms<=?2)`,
			p.id, store.Ms(until)).Scan(&offered, &due); err != nil {
			return out, nil // The poll was answered. Only the wait for more ends.
		}
		now := c.Clock.Now()
		if !now.Before(until) {
			return out, nil
		}
		// An offer can stand that this agent may not take yet. One look at it is
		// enough, because each writes.
		if offered != "" && offered != tried {
			tried = offered
			// The wait is not an error of the host's clock.
			again := agentPoll
			if !again.Time.IsZero() {
				again.Time = again.Time.Add(now.Sub(from))
			}
			next, err := c.PollBinary(ctx, p, version, legacyMode, again)
			if err != nil || next.ID != "" || !devices {
				return next, err
			}
			out, out.AskAgain = next, true
		}
		if !due && !devices || serverstop.Stopping(ctx) || c.Clock.Sleep(ctx, holdStep) != nil {
			return out, nil
		}
	}
}
