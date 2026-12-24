package workerchan

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// HeldBindingsFeature permits an inventory to say of a service that it holds a
// change or cannot be read, beside the selections of the others. The server adds
// it only to a lease whose inventory names bindings of a Windows host. An older
// agent ignores the token and refuses the whole inventory as before; a newer one
// does the same for a server that does not send it.
const HeldBindingsFeature = "held-bindings"

const heldBindingsPayload = "1.1.43"

func heldBindings(h identity, o Operation) bool {
	return h.Linux == nil && o.Kind == Inventory && len(o.Bindings) != 0
}

// validHeld accepts a hold only for a service that has a consumer of its own
// otherwise, and only without a selection: a held place shows nothing.
func (s Selection) validHeld() bool {
	if s.Held == nil {
		return true
	}
	return ServiceTarget(s.Binding.Kind) && s.Fingerprint == "" && !s.Shared && s.Held.Reason != "" &&
		len(s.Held.Also) == 0 && !s.Held.Held && s.Held.valid(Operation{Kind: ReadBinding, Binding: &s.Binding})
}

// HeldError is the error that a read of this place alone would have returned. It
// is nil for a place that the agent read.
func (s Selection) HeldError() error {
	if s.Held == nil {
		return nil
	}
	raw, err := json.Marshal(s.Held)
	if err != nil {
		return err
	}
	return reportedOperationFailure(ReadBinding, string(raw))
}

// readServices reads each service, also after the host said that it holds one.
// The first such answer ends the inspection, when all the others are known.
func (c *Channel) readServices(ctx context.Context, connection string, services []Binding) error {
	var held error
	for _, b := range services {
		_, err := c.Call(ctx, connection, Operation{Kind: ReadBinding, Binding: &b})
		if err == nil {
			continue
		}
		var coded *cause.Coded
		if !errors.As(err, &coded) {
			return err
		}
		why := coded.Cause()
		if reason, _ := why.Evidence["hostReason"].(string); reason != why.Code || reason == cause.AgentLeaseExpired {
			return err
		} else if reason == cause.NetworkPolicyServerNotRunning {
			// The inventory has read its places. The host page says that it does not run.
			continue
		} else if SettledReadReason(reason) {
			err = &engine.Parked{Code: why.Code, Evidence: why.Evidence, Reason: cause.Sentence(why, false)}
		}
		if held == nil {
			held = err
		}
	}
	return held
}

// heldReads are the services whose last read in the inspection job was refused
// by the host, each with the reason.
func heldReads(ctx context.Context, q store.Querier, host, job string) ([]Selection, error) {
	rows, err := q.QueryContext(ctx, `SELECT operation,reported_status,result FROM worker_operations
		WHERE host_id=? AND job_id=? AND state='reported' AND json_extract(operation,'$.kind')=? ORDER BY rowid`, host, job, ReadBinding)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	last := map[string]Selection{}
	var keys []string
	for rows.Next() {
		var raw, status, result string
		if err := rows.Scan(&raw, &status, &result); err != nil {
			return nil, err
		}
		var o Operation
		if json.Unmarshal([]byte(raw), &o) != nil || o.Binding == nil || !ServiceTarget(o.Binding.Kind) {
			continue
		}
		s, key := Selection{Binding: *o.Binding}, bindingKey(*o.Binding)
		if status == "failed" {
			var why FailureReason
			if json.Unmarshal([]byte(result), &why) != nil || why.Reason == "" || why.Reason == cause.AgentLeaseExpired {
				continue
			}
			s.Held = &why
		}
		if _, known := last[key]; !known {
			keys = append(keys, key)
		}
		last[key] = s
	}
	var out []Selection
	for _, key := range keys {
		if last[key].Held != nil {
			out = append(out, last[key])
		}
	}
	return out, rows.Err()
}
