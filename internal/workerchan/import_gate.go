package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The import gate.
//
// A domain controller whose NTDS store gives it no certificate picks one from
// LocalMachine\My on its own, so importing a key there is itself a change of
// what it may serve. An import_pfx of such a delivery therefore needs a current
// read of the binding, made in the same step attempt right before the import:
//
//   - an ordinary delivery with an LDAPS place: an inventory that names the
//     import's leaf and the LDAPS places, where each place served exactly the
//     leaf or what the plan recorded it replaces (the rule of the host agent's
//     CheckLiveSelections);
//   - an initialize_binding job: a preflight_binding of the job's binding for
//     the approved target whose Assess is first_activation. adopt_served
//     imports nothing, so no read admits an import of such a job.
//
// The read is bound to the handover. It must be reported, newer than the last
// restore, not older than ImportCheckValidity at the time of the offer, the
// lease and the artifact request (measured from its lease, which is never
// later than the observation), and no write or agent update may have been
// leased on the host after it. The channel decides all of this from its own
// journal: an import is not handed out because the engine asked for it, and an
// import offered before the read existed (by an earlier release, where it was
// call 1 of the step) is never leased.
//
// Every other import, and every other operation, is unaffected.

// ImportCheckValidity is how long a read admits the import that follows it.
const ImportCheckValidity = 5 * time.Minute

// errImportCheck: no current read admits this import.
var errImportCheck = errors.New("the import of this delivery needs a current read of the binding on the host first")

// placeWrites are the operations that change which certificate a place may
// select. One leased after a read makes the read stale.
const placeWrites = `json_extract(operation,'$.kind') IN ('import_pfx','bind','initialize_binding','remove_old')`

// callKey is the position of an engine call: the step attempt (prefix) and
// the ordinal of the call in it. A key that is not an engine call's (a
// withdrawn offer, a fixture) has none.
type callKey struct {
	prefix string
	index  int
}

func parseCallKey(key string) (callKey, bool) {
	parts := strings.Split(key, "/")
	if len(parts) != 7 {
		return callKey{}, false
	}
	index, err := strconv.Atoi(parts[5])
	if err != nil || index < 1 || strconv.Itoa(index) != parts[5] {
		return callKey{}, false
	}
	return callKey{prefix: strings.Join(parts[:5], "/") + "/", index: index}, true
}

// importNeed is the read an import requires; kind is "" when it needs none.
type importNeed struct {
	kind   string
	places []store.DeploymentBinding // Inventory: the LDAPS places
	init   approval.BindingInitialization
	place  *Binding // PreflightBinding: the job's binding, nil if unknown
}

func importRequirement(ctx context.Context, q store.Querier, j engine.Job, delivery string) (importNeed, error) {
	if j.Params["action"] == approval.ActionInitializeBinding {
		// Always gated: a first setup is never an exception to the rule.
		need := importNeed{kind: PreflightBinding}
		init, ok := approval.ParseBindingInitialization(j.Params[InitializationParam])
		if !ok {
			return need, nil
		}
		b, err := store.GetBinding(ctx, q, j.Params[InitializationBindingParam])
		if errors.Is(err, store.ErrNotFound) {
			return need, nil
		}
		if err != nil {
			return need, err
		}
		if b.Kind == LDAPSBinding {
			need.init, need.place = init, &Binding{Kind: b.Kind, Params: b.Params}
		}
		return need, nil
	}
	if delivery == "" {
		return importNeed{}, nil
	}
	places, err := store.ListDeploymentBindings(ctx, q, delivery)
	if err != nil {
		return importNeed{}, err
	}
	var ldaps []store.DeploymentBinding
	for _, p := range places {
		if p.Kind == LDAPSBinding {
			ldaps = append(ldaps, p)
		}
	}
	if len(ldaps) == 0 {
		return importNeed{}, nil
	}
	return importNeed{kind: Inventory, places: ldaps}, nil
}

// pendingImport is an import_pfx as the gate sees it: its operation, where it
// sits in the step, and its row once it is offered (id "" and row 0 before).
type pendingImport struct {
	host, job, delivery string
	op                  Operation
	key                 callKey
	keyOK               bool
	id                  string
	row                 int64
}

type checkRow struct {
	id, raw, result, status, state, lease string
	expires, offered, row                 int64
	key                                   callKey
}

// checkImport returns nil when the import may be offered or leased at time at,
// errImportCheck when no current read admits it, or another error.
func (c *Channel) checkImport(ctx context.Context, tx *sql.Tx, imp pendingImport, at time.Time) error {
	j, err := engine.JobIn(ctx, tx, imp.job)
	if err != nil {
		return err
	}
	need, err := importRequirement(ctx, tx, j, imp.delivery)
	if err != nil || need.kind == "" {
		return err
	}
	if !imp.keyOK {
		return errImportCheck
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,call_key,operation,result,reported_status,state,lease,expires_ms,offered_ms,rowid FROM worker_operations
		WHERE host_id=? AND job_id=? AND substr(call_key,1,?)=? AND id<>? AND json_extract(operation,'$.kind')=?`,
		imp.host, imp.job, len(imp.key.prefix), imp.key.prefix, imp.id, need.kind)
	if err != nil {
		return err
	}
	var latest *checkRow
	for rows.Next() {
		var r checkRow
		var key string
		if err := rows.Scan(&r.id, &key, &r.raw, &r.result, &r.status, &r.state, &r.lease, &r.expires, &r.offered, &r.row); err != nil {
			rows.Close()
			return err
		}
		k, ok := parseCallKey(key)
		// Only a read made before the import, in call order and in time.
		if !ok || k.index >= imp.key.index || (imp.row != 0 && r.row >= imp.row) {
			continue
		}
		r.key = k
		if latest == nil || k.index > latest.key.index {
			latest = &r
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if latest == nil || latest.state != "reported" || latest.status != "ok" || latest.lease == "" || latest.expires <= 0 {
		return errImportCheck
	}
	observed := store.T(latest.expires).Add(-LeaseDuration)
	if offered := store.T(latest.offered); offered.After(observed) {
		observed = offered
	}
	if observed.After(at) || at.Sub(observed) > ImportCheckValidity {
		return errImportCheck
	}
	var restored int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(ts_ms),0) FROM audit_log WHERE action='backup.restored'`).Scan(&restored); err != nil {
		return err
	}
	if restored != 0 && !observed.After(store.T(restored)) {
		return errImportCheck
	}
	// Leases on a host do not overlap, so anything leased after the read
	// expires after it.
	var superseded bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM worker_operations WHERE host_id=? AND lease<>'' AND id<>? AND id<>? AND expires_ms>? AND `+placeWrites+`)
		OR EXISTS(SELECT 1 FROM worker_agent_updates WHERE host_id=? AND lease<>'' AND updated_ms>=?)`,
		imp.host, latest.id, imp.id, latest.expires, imp.host, store.Ms(observed)).Scan(&superseded); err != nil {
		return err
	}
	if superseded {
		return errImportCheck
	}
	var read Operation
	if json.Unmarshal([]byte(latest.raw), &read) != nil || read.Validate() != nil || read.Kind != need.kind || read.Fingerprint != imp.op.Fingerprint {
		return errImportCheck
	}
	if need.kind == PreflightBinding {
		return admitsFirstActivation(need, read, latest.result)
	}
	return admitsRotation(need.places, imp.op.Fingerprint, latest.result)
}

// admitsRotation is the host agent's CheckLiveSelections rule on the stored
// inventory: each LDAPS place served exactly one leaf, the import's or the one
// the plan recorded it replaces.
func admitsRotation(places []store.DeploymentBinding, fp, result string) error {
	var inv InventoryResult
	if json.Unmarshal([]byte(result), &inv) != nil {
		return errImportCheck
	}
	for _, p := range places {
		planned := bindingKey(Binding{Kind: p.Kind, Params: p.Params})
		var served []string
		for _, s := range inv.Bindings {
			if bindingKey(s.Binding) == planned {
				served = append(served, s.Fingerprint)
			}
		}
		if len(served) != 1 || (served[0] != fp && (p.ReplacesFingerprint == "" || served[0] != p.ReplacesFingerprint)) {
			return errImportCheck
		}
	}
	return nil
}

// admitsFirstActivation: the preflight read the job's binding for the approved
// target and found exactly a first activation of it.
func admitsFirstActivation(need importNeed, read Operation, result string) error {
	if need.place == nil || need.init.Mode != InitializeFirstActivation || read.Fingerprint != need.init.Target ||
		read.Binding == nil || bindingKey(*read.Binding) != bindingKey(*need.place) {
		return errImportCheck
	}
	p, err := ParsePreflightResult(result, read)
	if err != nil || Assess(p, read.Fingerprint).State != PreflightFirstActivation {
		return errImportCheck
	}
	return nil
}

// leasedImport finds the import a step attempt already handed out under
// another position, so that a release which moved the import (call 1 before
// 0.1.27, after the read since) neither leases the key a second time nor
// discards a result, a refusal or an unknown outcome. An offer that was never
// leased is not one: no agent saw it.
func leasedImport(ctx context.Context, tx *sql.Tx, host, job, prefix, fp string) (record, error) {
	return scanOp(tx.QueryRowContext(ctx, `SELECT `+opCols+` FROM worker_operations WHERE host_id=? AND job_id=? AND substr(call_key,1,?)=? AND lease<>''
		AND json_extract(operation,'$.kind')=? AND json_extract(operation,'$.fingerprint')=? ORDER BY rowid DESC LIMIT 1`,
		host, job, len(prefix), prefix, ImportPFX, fp))
}

// importAt loads what the gate needs about an offered or leased import.
func importAt(ctx context.Context, tx *sql.Tx, r record, o Operation) (pendingImport, error) {
	imp := pendingImport{host: r.host, job: r.job, delivery: r.delivery, op: o, id: r.id}
	var key string
	if err := tx.QueryRowContext(ctx, `SELECT call_key,rowid FROM worker_operations WHERE id=?`, r.id).Scan(&key, &imp.row); err != nil {
		return imp, err
	}
	imp.key, imp.keyOK = parseCallKey(key)
	return imp, nil
}

// withdrawImport retires an import that was offered and never leased because
// no current read admits it. Nothing reached a host. Its position is freed, so
// the step that asks for it again is told to read first.
func (c *Channel) withdrawImport(ctx context.Context, tx *sql.Tx, r record) error {
	if err := c.erase(ctx, tx, r); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE worker_operations SET state='unknown',call_key=call_key||'/withdrawn/'||id WHERE id=? AND state='offered' AND lease=''`, r.id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(err, ErrConflict)
	}
	return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "worker.offer_withdrawn", ObjectType: "worker_host", ObjectID: r.host,
		Detail: map[string]any{"operation": r.id, "job": r.job, "delivery": r.delivery, "kind": ImportPFX, "reason": "import_check"}})
}
