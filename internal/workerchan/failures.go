package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func reportedOperationFailure(kind, result string) error {
	err := remote.Errorf(remote.Unknown, "the worker could not complete a typed operation; read back before repeating a change")
	if kind == DNSChallenge {
		var report FailureReason
		_ = json.Unmarshal([]byte(result), &report)
		switch report.Reason {
		case "dns_worker_zone_refused":
			return cause.With(remote.Errorf(remote.Terminal, "The Windows DNS worker did not allow this zone"), cause.DNSWorkerZoneRefused, nil)
		case "dns_worker_module_missing":
			return cause.With(remote.Errorf(remote.Terminal, "The Windows DNS worker could not load DnsServer"), cause.DNSWorkerModuleMissing, nil)
		case "dns_worker_read_failed":
			return cause.With(remote.Errorf(remote.Retryable, "The Windows DNS worker could not read the zone's TXT record"), cause.DNSWorkerReadFailed, nil)
		case "worker_read_only":
			return cause.With(remote.Errorf(remote.Terminal, "The Windows DNS worker is in inspect-only mode"), cause.HostInspectOnly, nil)
		default:
			return cause.With(err, cause.DNSWriteUnknown, nil)
		}
	}
	if kind == TrustRoot || kind == ReadRoot {
		return rootFailure(result)
	}
	// A failed write must go through deployment reconciliation first. Reads
	// can expose their accepted report as the cause immediately. A change that
	// ran out of time says so too: it can be ordered again (FailedWrites), and
	// this is the cause when the repeats are spent.
	if !readOnly(kind) {
		var report FailureReason
		if kind == Bind && json.Unmarshal([]byte(result), &report) == nil && report.Reason == cause.AgentLeaseExpired {
			return cause.With(err, report.Reason, map[string]any{"hostReason": report.Reason})
		}
		return err
	}
	if kind == ADCSDirectory {
		// A person waits for this read and can start it again.
		err = remote.Errorf(remote.Terminal, "the agent could not read Active Directory")
	}
	var report FailureReason
	if json.Unmarshal([]byte(result), &report) != nil || !KnownReason(report.Reason) {
		return err
	}
	report = report.normalized()
	code := cause.AgentFailureCause(report.Reason)
	if code == "" {
		code = cause.AgentOperationFailed
	}
	evidence := map[string]any{"hostReason": report.Reason}
	if report.Detail != "" {
		evidence["hostDetail"] = report.Detail
	}
	return cause.With(err, code, evidence)
}

// BindOutcome is how the last bind this host was given for one binding and
// certificate ended, when it did not end well. The zero value is a bind the host
// reported done, or none at all.
type BindOutcome struct {
	// Failed: the host reported failed. Lost: it was leased and never reported.
	Failed, Lost bool
	// Current: the bind belongs to the job, operator attempt and step asked about.
	Current bool
	// StepAttempt is the attempt of that step which asked for it, if Current.
	StepAttempt int
	// Job is the job that gave the host this bind.
	Job string
	FailureReason
}

// Unconfirmed reports that the selection being in place does not show the bind
// ended well: the host has to be asked again.
func (o BindOutcome) Unconfirmed() bool { return o.Failed || o.Lost || o.Reason == DatabaseUnconfirmed }

// LastBind looks up the newest bind the host of a connection received for the
// binding, whatever job gave it. Offers that were never leased did not reach the
// host and are not counted.
func (c *Channel) LastBind(ctx context.Context, connectionID string, binding Binding, fingerprint, jobID string, attempt int, step string) (BindOutcome, error) {
	var out BindOutcome
	selector := bindingKey(binding.AgentSelection())
	rows, err := c.DB.SQL().QueryContext(ctx, `SELECT o.call_key,o.state,o.reported_status,o.operation,o.result
		FROM worker_operations o JOIN worker_hosts h ON h.id=o.host_id
		WHERE h.connection_id=? AND json_extract(o.operation,'$.kind')=? AND (o.state='reported' OR (o.state='unknown' AND o.lease<>''))
		ORDER BY o.rowid DESC`, connectionID, Bind)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, state, status, raw, result string
		if err := rows.Scan(&key, &state, &status, &raw, &result); err != nil {
			return out, err
		}
		var o Operation
		if err := json.Unmarshal([]byte(raw), &o); err != nil || o.Binding == nil {
			return out, ErrUnavailable
		}
		if bindingKey(*o.Binding) != selector {
			continue
		}
		if o.Fingerprint != fingerprint {
			return out, nil
		}
		out.Lost = state == "unknown"
		out.Failed = state == "reported" && status == "failed"
		prefix := fmt.Sprintf("%s/%d/%s/", jobID, attempt, step)
		out.Job, _, _ = strings.Cut(key, "/")
		out.Current = len(key) >= len(prefix) && key[:len(prefix)] == prefix
		if out.Current {
			n, _, _ := strings.Cut(key[len(prefix):], "/")
			out.StepAttempt, _ = strconv.Atoi(n) // Call writes a number
		}
		if out.Failed {
			if err := json.Unmarshal([]byte(result), &out.FailureReason); err != nil {
				return out, ErrUnavailable
			}
			// A later poll can confirm the pending reload. Require a fresh
			// bind report then, just as for a lost reply. A definitive refusal
			// or a failed check on another kind still parks the delivery.
			if o.Binding.Kind == linuxbinding.Unchecked && out.Reason == DatabaseUnconfirmed {
				out.Failed = false
			}
		}
		return out, nil
	}
	return out, rows.Err()
}

// RefusedAfterWrite is the reason of the last answer of the host about a binding
// in this operator attempt and step, if it was a refusal and the job has sent a
// change of the binding before. It is zero otherwise.
func (c *Channel) RefusedAfterWrite(ctx context.Context, binding Binding, jobID string, attempt int, step string) (FailureReason, error) {
	var why FailureReason
	selector, prefix := bindingKey(binding.AgentSelection()), fmt.Sprintf("%s/%d/%s/", jobID, attempt, step)
	rows, err := c.DB.SQL().QueryContext(ctx, `SELECT call_key,state,reported_status,operation,result FROM worker_operations
		WHERE job_id=? AND lease<>'' AND json_extract(operation,'$.kind') IN (?,?) ORDER BY rowid DESC`, jobID, Bind, ReadBinding)
	if err != nil {
		return why, err
	}
	defer rows.Close()
	answered := false
	for rows.Next() {
		var key, state, status, raw, result string
		if err := rows.Scan(&key, &state, &status, &raw, &result); err != nil {
			return FailureReason{}, err
		}
		var o Operation
		if json.Unmarshal([]byte(raw), &o) != nil || o.Binding == nil {
			return FailureReason{}, ErrUnavailable
		}
		if bindingKey(*o.Binding) != selector {
			continue
		}
		if !answered && state == "reported" {
			if answered = true; status != "failed" || !strings.HasPrefix(key, prefix) {
				return FailureReason{}, nil
			}
			if json.Unmarshal([]byte(result), &why) != nil {
				return FailureReason{}, ErrUnavailable
			}
		}
		if answered && o.Kind == Bind {
			return why, nil
		}
	}
	return FailureReason{}, rows.Err()
}

// HasWrite reports whether the host has received a write of this kind from the job.
func (c *Channel) HasWrite(ctx context.Context, jobID, kind string) (bool, error) {
	var found bool
	err := c.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE job_id=?
		AND lease<>'' AND json_extract(operation,'$.kind')=?)`, jobID, kind).Scan(&found)
	return found, err
}

// HasInvalidatedWrite uses the durable lease journal. A delivery may park at
// its gate before its waiting step sees an invalidation; its next attempt must
// still read back before offering another write.
func (c *Channel) HasInvalidatedWrite(ctx context.Context, jobID, kind string) (bool, error) {
	var found bool
	err := c.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE job_id=?
		AND state='unknown' AND lease<>'' AND json_extract(operation,'$.kind')=?)`, jobID, kind).Scan(&found)
	return found, err
}

// FailedWrites counts accepted negative reports in the current operator
// attempt, separate from unreported/expired leases. Call only after read-back.
//
// A change of a service that ended with lease_expired does not count: the agent
// says that only when the lease ran out before its write and the service shows
// the previous certificate. The change is ordered again, as often as the engine
// repeats a step.
func (c *Channel) FailedWrites(ctx context.Context, jobID string, attempt int, step, kind string) (int, error) {
	prefix := fmt.Sprintf("%s/%d/%s/", jobID, attempt, step)
	rows, err := c.DB.SQL().QueryContext(ctx, `SELECT COALESCE(json_extract(operation,'$.binding.kind'),''), result FROM worker_operations
		WHERE job_id=? AND substr(call_key, 1, ?)=? AND state='reported' AND reported_status='failed' AND json_extract(operation,'$.kind')=?`, jobID, len(prefix), prefix, kind)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var target, result string
		if err := rows.Scan(&target, &result); err != nil {
			return 0, err
		}
		var why FailureReason
		if kind == Bind && ServiceTarget(target) && json.Unmarshal([]byte(result), &why) == nil && why.Reason == cause.AgentLeaseExpired {
			continue
		}
		count++
	}
	return count, rows.Err()
}

// LastFailure is what the host said the last time an operation of this kind
// failed in this job, operator attempt and step; zero if it said nothing.
func (c *Channel) LastFailure(ctx context.Context, jobID string, attempt int, step, kind string) (FailureReason, error) {
	prefix := fmt.Sprintf("%s/%d/%s/", jobID, attempt, step)
	var result string
	var why FailureReason
	err := c.DB.SQL().QueryRowContext(ctx, `SELECT result FROM worker_operations WHERE job_id=? AND substr(call_key, 1, ?)=?
		AND state='reported' AND reported_status='failed' AND json_extract(operation,'$.kind')=? ORDER BY rowid DESC LIMIT 1`, jobID, len(prefix), prefix, kind).Scan(&result)
	if errors.Is(err, sql.ErrNoRows) {
		return why, nil
	}
	if err != nil {
		return why, err
	}
	if err := json.Unmarshal([]byte(result), &why); err != nil {
		return FailureReason{}, ErrUnavailable
	}
	return why, nil
}
