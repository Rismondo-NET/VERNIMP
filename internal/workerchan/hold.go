package workerchan

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// AgentHold is how long a server lets an agent wait for the next step of work
// that is under way. It has to stay below the 10 s an agent gives a request.
const AgentHold = 6 * time.Second

// PollHeld is PollBinary for a server that lets the agent wait. An agent asks
// again as soon as it has reported a step, a moment before the job has the next
// one. Told that there is nothing to do, it would sleep for half a minute, and
// a delivery of six steps, or an inspection of a computer with six places,
// would take minutes.
func (c *Channel) PollHeld(ctx context.Context, p Peer, version, legacyMode string, agentPoll AgentPoll) (Lease, error) {
	from := c.Clock.Now()
	out, err := c.PollBinary(ctx, p, version, legacyMode, agentPoll)
	// What an agent says about its own update gets its answer at once.
	if err != nil || c.Hold <= 0 || out.ID != "" || out.AgentAck != "" || agentPoll.UpdateID != "" {
		return out, err
	}
	for until := from.Add(c.Hold); ; {
		var offered, due bool
		if err := c.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE host_id=?1 AND state='offered' AND `+activeJob+`),
			EXISTS(SELECT 1 FROM jobs WHERE lock_key IN ('connection:'||(SELECT connection_id FROM worker_hosts WHERE id=?1),'worker_host:'||?1) AND state IN ('queued','running') AND next_run_ms<=?2)`,
			p.id, store.Ms(until)).Scan(&offered, &due); err != nil {
			return out, nil // The poll was answered. Only the wait for more ends.
		}
		now := c.Clock.Now()
		if !now.Before(until) {
			return out, nil
		}
		if offered {
			// The wait is not an error of the host's clock.
			if !agentPoll.Time.IsZero() {
				agentPoll.Time = agentPoll.Time.Add(now.Sub(from))
			}
			return c.PollBinary(ctx, p, version, legacyMode, agentPoll)
		}
		if !due || c.Clock.Sleep(ctx, 250*time.Millisecond) != nil {
			return out, nil
		}
	}
}
