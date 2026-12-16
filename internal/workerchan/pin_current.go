package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// PinCurrentScope rebuilds a preparation's admission from the job alone.
// The intended version is part of the approval, never a deployment.
func PinCurrentScope(j engine.Job) (approval.Scope, error) {
	p := j.Params
	init, ok := approval.ParseBindingInitialization(p[InitializationParam])
	if !ok || init.Mode != approval.InitializePinCurrent || j.Kind != InitializeBinding ||
		p["action"] != approval.ActionInitializeBinding || j.SubjectType != "binding" ||
		j.SubjectID == "" || j.SubjectID != p[InitializationBindingParam] || p["deployment_id"] != "" ||
		p["certificate"] == "" || p["version"] == "" || p["consumer"] == "" || p["worker_host"] == "" {
		return approval.Scope{}, ErrConflict
	}
	return approval.InitializeBindingScope(p["certificate"], p["version"], p["consumer"], p["worker_host"], j.SubjectID, init), nil
}

// authorizePinCurrent runs before the offer and at the lease. Internal reads
// evaluate the reviewed version. Only a local adoption of the exact baseline
// may be written. Delivery permissions and artifact access are never inferred.
func (c *Channel) authorizePinCurrent(ctx context.Context, tx *sql.Tx, j engine.Job, h identity, o Operation, key string) error {
	sc, err := PinCurrentScope(j)
	if err != nil || c.Approvals == nil || h.ID != sc.WorkerHost || !h.Host.SupportsBindingInitialization() || o.Binding == nil {
		return ErrConflict
	}
	b, err := store.GetBinding(ctx, tx, j.SubjectID)
	if err != nil || b.Kind != LDAPSBinding || b.ConnectionProfileID != h.ConnectionID ||
		bindingKey(Binding{Kind: b.Kind, Params: b.Params}) != bindingKey(*o.Binding) ||
		!strings.EqualFold(strings.TrimSuffix(h.Hostname, "."), b.Params["dc_fqdn"]) {
		return ErrConflict
	}
	init := sc.Initialization
	switch o.Kind {
	case PreflightBinding:
		if o.Fingerprint != init.Target {
			return ErrConflict
		}
	case InitializeBinding:
		if o.Initialize != InitializeAdoptServed || o.Previous == nil || !init.Selects(o.Fingerprint, *o.Previous) {
			return ErrConflict
		}
		if err := c.checkPinRead(ctx, tx, j, sc, o, key); err != nil {
			return err
		}
	default:
		return ErrConflict
	}
	cn, err := store.GetConsumer(ctx, tx, sc.Consumer)
	if err != nil || cn.Paused || cn.ConnectionProfileID != h.ConnectionID {
		return ErrConflict
	}
	crt, err := store.GetCertificate(ctx, tx, sc.Certificate)
	if err != nil || crt.Paused || crt.Archived {
		return ErrConflict
	}
	if revoked, err := store.VersionDeliveryBlocked(ctx, tx, sc.Version); err != nil || revoked {
		return ErrConflict
	}
	if _, err := c.Approvals.Check(ctx, tx, j, sc); err != nil {
		var parked *engine.Parked
		if errors.As(err, &parked) {
			return ErrConflict
		}
		return err
	}
	return nil
}

// checkPinRead requires this attempt's own recent preflight, still the last
// relevant leased operation. A pending journal may be resumed only after
// this job itself received the exact same write.
func (c *Channel) checkPinRead(ctx context.Context, tx *sql.Tx, j engine.Job, sc approval.Scope, o Operation, key string) error {
	call, ok := parseCallKey(key)
	if !ok {
		return ErrConflict
	}
	var job, readKey, raw, result, state, status string
	var offered int64
	err := tx.QueryRowContext(ctx, `SELECT job_id,call_key,operation,result,state,reported_status,offered_ms
		FROM worker_operations WHERE host_id=? AND lease<>'' AND
		(json_extract(operation,'$.kind')=? OR `+placeWrites+`) ORDER BY rowid DESC LIMIT 1`,
		sc.WorkerHost, PreflightBinding).Scan(&job, &readKey, &raw, &result, &state, &status, &offered)
	previous, parsed := parseCallKey(readKey)
	age := c.Clock.Now().Sub(store.T(offered))
	if err != nil || job != j.ID || !parsed || previous.prefix != call.prefix || previous.index >= call.index ||
		state != "reported" || status != "ok" || age < 0 || age > ImportCheckValidity {
		return ErrConflict
	}
	var read Operation
	if json.Unmarshal([]byte(raw), &read) != nil || read.Kind != PreflightBinding || read.Binding == nil ||
		bindingKey(*read.Binding) != bindingKey(*o.Binding) || read.Fingerprint != sc.Initialization.Target {
		return ErrConflict
	}
	p, err := ParsePreflightResult(result, read)
	if err != nil || p.ServedNames != nil {
		return ErrConflict
	}
	if p.Pending != nil && p.Pending.Mode == o.Initialize && p.Pending.Fingerprint == o.Fingerprint {
		if own, err := HasPinLease(ctx, tx, j); err == nil && own {
			return nil
		}
		return ErrConflict
	}
	a := AssessSetup(p, read.Fingerprint)
	if a.State != PreflightPinCurrent || !p.SetupAllowed(a.State) || a.Baseline != o.Fingerprint {
		return ErrConflict
	}
	return nil
}

// HasPinLease distinguishes read-back of a possible write from a selection
// or pending setup that appeared independently after the review. A refusal
// that conclusively closed the journal cannot claim a later selection.
func HasPinLease(ctx context.Context, q store.Querier, j engine.Job) (bool, error) {
	sc, err := PinCurrentScope(j)
	if err != nil {
		return false, err
	}
	var host, raw, state, status, result string
	err = q.QueryRowContext(ctx, `SELECT host_id,operation,state,reported_status,result FROM worker_operations
		WHERE job_id=? AND lease<>'' AND json_extract(operation,'$.kind')<>? ORDER BY rowid DESC LIMIT 1`,
		j.ID, PreflightBinding).Scan(&host, &raw, &state, &status, &result)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var op Operation
	if host != sc.WorkerHost || json.Unmarshal([]byte(raw), &op) != nil || op.Validate() != nil || op.Kind != InitializeBinding ||
		op.Initialize != InitializeAdoptServed || op.Previous == nil || !sc.Initialization.Selects(op.Fingerprint, *op.Previous) {
		return false, ErrConflict
	}
	if state == "reported" && status == "failed" {
		var why FailureReason
		if json.Unmarshal([]byte(result), &why) != nil {
			return false, ErrConflict
		}
		if closedSetupReasons[why.Reason] {
			return false, nil
		}
	}
	return true, nil
}

// BindingPreparation returns a current preparation of this binding and
// whether its reservation may be released. A running job or any write
// without a closed failure report keeps the reservation.
func BindingPreparation(ctx context.Context, q store.Querier, bindingID string) (string, bool, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT id FROM jobs WHERE kind=? AND subject_type='binding' AND subject_id=?
		AND state IN ('queued','running','needs_attention') ORDER BY rowid DESC LIMIT 1`, InitializeBinding, bindingID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	j, err := engine.JobIn(ctx, q, id)
	if err != nil || j.State != engine.JobNeedsAttention {
		return id, false, err
	}
	own, err := HasPinLease(ctx, q, j)
	return id, !own && err == nil, err
}

// replaceablePin requires a newer explicit observation on the same host and
// binding. Only the transaction starting another reviewed setup cancels it.
func replaceablePin(ctx context.Context, q store.Querier, rec PreflightRecord) (string, error) {
	var bindingID string
	err := q.QueryRowContext(ctx, `SELECT b.id FROM bindings b JOIN worker_hosts h ON h.connection_id=b.connection_profile_id
		WHERE h.id=? AND b.kind=? AND json_extract(b.params,'$.dc_fqdn')=?`,
		rec.HostID, rec.Binding.Kind, rec.Binding.Params["dc_fqdn"]).Scan(&bindingID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	id, safe, err := BindingPreparation(ctx, q, bindingID)
	if err != nil || !safe {
		return "", err
	}
	var newer bool
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs j JOIN worker_operations o ON o.id=?
		WHERE j.id=? AND json_extract(j.params,'$.worker_host')=o.host_id AND j.updated_ms<=o.offered_ms
		AND o.rowid>COALESCE((SELECT MAX(rowid) FROM worker_operations WHERE job_id=j.id),0)
		AND o.id<>json_extract(json_extract(j.params,'$.initialization'),'$.observation'))`, rec.OperationID, id).Scan(&newer)
	if err != nil || !newer {
		return "", err
	}
	return id, nil
}
