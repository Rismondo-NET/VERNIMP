package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	ModeInspect       = "inspect"
	ModeDeliver       = "deliver"
	InspectionKind    = "inspect_host"
	inspectionSubject = "worker_host"
)

func readOnly(kind string) bool {
	return kind == Inventory || kind == ReadBinding || kind == PreflightBinding || kind == ADCSDirectory || kind == ReadRoot
}

// hostWrites selects every operation of a host (host_id=?) that readOnly does
// not call a read, including one without a kind. Narrowing a host to inspection
// invalidates these and keeps its reads, preflights among them.
const hostWrites = `host_id=? AND json_extract(operation,'$.kind') IS NOT 'inventory' AND json_extract(operation,'$.kind') IS NOT 'read_binding'
	AND json_extract(operation,'$.kind') IS NOT 'preflight_binding' AND json_extract(operation,'$.kind') IS NOT 'adcs_directory' AND json_extract(operation,'$.kind') IS NOT 'read_root'`

func (h Host) requireDelivery() error {
	if h.Mode == ModeDeliver {
		return nil
	}
	return &engine.Parked{Code: cause.HostInspectOnly, Reason: cause.Sentence(cause.Cause{Code: cause.HostInspectOnly}, false), Evidence: map[string]any{"workerHost": h.ID}}
}

// CheckDeliveryMode is a planning check only; every write is checked again at
// the channel boundary. A connection without a worker is not affected here.
func CheckDeliveryMode(ctx context.Context, q store.Querier, connectionID string) error {
	var h Host
	err := q.QueryRowContext(ctx, `SELECT id,mode FROM worker_hosts WHERE connection_id=?`, connectionID).Scan(&h.ID, &h.Mode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return h.requireDelivery()
}

func GetHost(ctx context.Context, q store.Querier, id string) (Host, error) {
	h, err := get(ctx, q, id)
	return h.Host, err
}

// SetMode commits approval, mode and invalidation together. It cannot recall an
// operation already received by an agent; its outcome remains unknown.
func (c *Channel) SetMode(ctx context.Context, actor, id, mode string, admit func(*sql.Tx, Host) error) (Host, error) {
	var out Host
	if mode != ModeInspect && mode != ModeDeliver {
		return out, ErrInvalid
	}
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if mode == ModeDeliver {
			if err := ready(ctx, tx); err != nil {
				return err
			}
			// A suspended host is confirmed and reinstated first; reinstating
			// leaves it in inspect, so an approval spent here would be lost.
			if h.State == "suspended" {
				return ErrSuspended
			}
			if !h.active(c.Clock.Now()) || h.ConnectionID == "" {
				return ErrConflict
			}
		}
		out = h.Host
		if mode == h.Mode {
			return nil
		}
		if mode == ModeDeliver {
			if err := admit(tx, h.Host); err != nil {
				return err
			}
		} else if err := c.invalidate(ctx, tx, hostWrites, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET mode=? WHERE id=?`, mode, id); err != nil {
			return err
		}
		out.Mode = mode
		return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "worker.mode_changed", ObjectType: "worker_host", ObjectID: id,
			Detail: map[string]any{"from": h.Mode, "to": mode}})
	})
	return out, err
}

// The first authenticated takeover report can narrow certificate permissions.
// A retry cannot override an administrator's later choice.
func (c *Channel) narrowLegacyMode(ctx context.Context, tx *sql.Tx, h identity) error {
	if err := c.invalidate(ctx, tx, hostWrites, h.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE worker_hosts SET mode='inspect' WHERE id=?`, h.ID); err != nil {
		return err
	}
	return c.Audit.AppendTx(ctx, tx, audit.Event{Actor: h.ID, Action: "worker.mode_changed", ObjectType: "worker_host", ObjectID: h.ID,
		Detail: map[string]any{"from": ModeDeliver, "to": ModeInspect, "reason": "legacy_local_mode"}})
}

// Observation is an accepted inspection report, not an endpoint verification.
// Binding observations expose only validated selectors, fingerprints and sharing.
type Observation struct {
	JobID      string          `json:"job_id"`
	ObservedAt time.Time       `json:"observed_at"`
	Kind       string          `json:"kind"`
	Binding    *Binding        `json:"binding,omitempty"`
	Result     json.RawMessage `json:"result"`
}

type InspectionView struct {
	HostID    string        `json:"host_id"`
	Inventory *Observation  `json:"inventory"`
	Bindings  []Observation `json:"bindings"`
	// Held are the services that the same inspection could not read.
	Held []Selection `json:"held,omitempty"`
}

func (c *Channel) Observations(ctx context.Context, id string) (InspectionView, error) {
	out := InspectionView{HostID: id, Bindings: []Observation{}}
	if _, err := GetHost(ctx, c.DB.SQL(), id); err != nil {
		return out, err
	}
	// Insertion order, not wall-clock order: a corrected clock cannot cause
	// a newer report to be hidden behind an older, future-dated one.
	rows, err := c.DB.SQL().QueryContext(ctx, `SELECT job_id,observed_ms,kind,binding,result FROM (
		SELECT job_id,observed_ms,kind,binding,result,ROW_NUMBER() OVER (PARTITION BY kind,binding ORDER BY rowid DESC) AS newest
		FROM worker_observations WHERE host_id=?) WHERE newest=1 ORDER BY kind,binding`, id)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var o Observation
		var ms int64
		var b, raw string
		if err := rows.Scan(&o.JobID, &ms, &o.Kind, &b, &raw); err != nil {
			return out, err
		}
		o.ObservedAt, o.Result = store.T(ms), json.RawMessage(raw)
		if o.Kind == Inventory {
			out.Inventory = &o
		} else {
			o.Binding = new(Binding)
			if err := json.Unmarshal([]byte(b), o.Binding); err != nil {
				return out, err
			}
			out.Bindings = append(out.Bindings, o)
		}
	}
	if err := rows.Err(); err != nil || out.Inventory == nil {
		return out, err
	}
	out.Held, err = heldReads(ctx, c.DB.SQL(), id, out.Inventory.JobID)
	return out, err
}

func (c *Channel) recordObservation(ctx context.Context, tx *sql.Tx, r record, o Operation, result string) error {
	binding := ""
	if o.Binding != nil {
		binding = bindingKey(*o.Binding)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO worker_observations(operation_id,host_id,job_id,observed_ms,kind,binding,result) VALUES(?,?,?,?,?,?,?)`,
		r.id, r.host, r.job, store.Ms(c.Clock.Now()), o.Kind, binding, result); err != nil || o.Kind != Inventory {
		return err
	}
	return KeepCertificatesInUse(ctx, tx, r.host)
}

// SubmitInspection snapshots the selectors so the job has stable step names
// across restarts. Identical selectors are one place even if paired more than once.
func (c *Channel) SubmitInspection(ctx context.Context, eng *engine.Engine, id, actor, requestKey string) (engine.Job, bool, error) {
	var j engine.Job
	var created bool
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := ready(ctx, tx); err != nil {
			return err
		}
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if !h.active(c.Clock.Now()) || h.ConnectionID == "" {
			return ErrConflict
		}
		key := InspectionKind + ":" + id + ":" + requestKey
		if requestKey == "" {
			key += store.NewID("req")
		}
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT b.kind,b.params FROM bindings b JOIN consumers cn ON cn.id=b.consumer_id
			WHERE cn.connection_profile_id=? ORDER BY b.kind,b.params`, h.ConnectionID)
		if err != nil {
			return err
		}
		var bindings []Binding
		seen := map[string]bool{}
		for rows.Next() {
			var b Binding
			var raw string
			if err := rows.Scan(&b.Kind, &raw); err != nil {
				rows.Close()
				return err
			}
			if StorePlace(b.Kind) {
				// The inventory step reads the store; it has no selection to read.
				continue
			}
			if json.Unmarshal([]byte(raw), &b.Params) != nil {
				rows.Close()
				return ErrInvalid
			}
			b = b.AgentSelection()
			if b.Validate() != nil {
				rows.Close()
				return ErrInvalid
			}
			if k := bindingKey(b); !seen[k] {
				seen[k] = true
				bindings = append(bindings, b)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		// The agent can hold these services for longer, so every other place is
		// read first and they share the last step.
		slices.SortStableFunc(bindings, func(a, b Binding) int {
			held := func(b Binding) int {
				if ServiceTarget(b.Kind) {
					return 1
				}
				return 0
			}
			return held(a) - held(b)
		})
		raw, _ := json.Marshal(bindings)
		j, created, err = eng.SubmitTx(ctx, tx, engine.JobSpec{Kind: InspectionKind, SubjectType: inspectionSubject, SubjectID: id, Actor: actor,
			IdempotencyKey: key, LockKey: inspectionSubject + ":" + id, Params: map[string]string{"connection": h.ConnectionID, "bindings": string(raw)}})
		return err
	})
	return j, created, err
}

func inspectionOperation(j engine.Job, h identity, o Operation) bool {
	if j.Kind != InspectionKind || j.SubjectType != inspectionSubject || j.SubjectID != h.ID || j.Params["connection"] != h.ConnectionID {
		return false
	}
	if read := j.Params[readParam]; read != "" || o.Kind == ADCSDirectory {
		return read == ADCSDirectory && o.Kind == ADCSDirectory
	}
	if o.Kind == Inventory {
		return o.Fingerprint == "" && len(o.Bindings) == 0
	}
	if o.Kind != ReadBinding || o.Binding == nil {
		return false
	}
	var bindings []Binding
	if json.Unmarshal([]byte(j.Params["bindings"]), &bindings) != nil {
		return false
	}
	for _, b := range bindings {
		if bindingKey(b) == bindingKey(*o.Binding) || bindingKey(b.withoutIISMode()) == bindingKey(*o.Binding) {
			return true
		}
	}
	return false
}

func (c *Channel) InspectionHandler() engine.Handler { return inspection{c} }

type inspection struct{ c *Channel }

func (i inspection) Steps(j engine.Job) []engine.Step {
	if j.Params[readParam] == ADCSDirectory {
		return []engine.Step{{Name: "read_directory", Do: func(ctx context.Context, j engine.Job) error {
			_, err := i.c.Call(ctx, j.Params["connection"], Operation{Kind: ADCSDirectory})
			return err
		}}}
	}
	var bindings []Binding
	if err := json.Unmarshal([]byte(j.Params["bindings"]), &bindings); err != nil {
		return []engine.Step{{Name: "inventory", Do: func(context.Context, engine.Job) error {
			return remote.Errorf(remote.Terminal, "invalid inspection job")
		}}}
	}
	step := func(name string, op Operation) engine.Step {
		return engine.Step{Name: name, Do: func(ctx context.Context, j engine.Job) error {
			_, err := i.c.Call(ctx, j.Params["connection"], op)
			// This read holds the same host lock as first setup. An explicit,
			// settled agent report needs operator action. Retrying it here
			// prevents the very preflight that can resolve the condition.
			var coded *cause.Coded
			if errors.As(err, &coded) {
				why := coded.Cause()
				if reason, _ := why.Evidence["hostReason"].(string); reason == why.Code && SettledReadReason(reason) {
					return &engine.Parked{Code: why.Code, Evidence: why.Evidence, Reason: cause.Sentence(why, false)}
				}
			}
			return err
		}}
	}
	steps := []engine.Step{step("inventory", Operation{Kind: Inventory})}
	var services []Binding
	for n, b := range bindings {
		if ServiceTarget(b.Kind) {
			services = append(services, b)
			continue
		}
		steps = append(steps, step(fmt.Sprintf("read_binding_%d", n+1), Operation{Kind: ReadBinding, Binding: &b}))
	}
	if len(services) != 0 {
		steps = append(steps, engine.Step{Name: "read_services", Do: func(ctx context.Context, j engine.Job) error {
			return i.c.readServices(ctx, j.Params["connection"], services)
		}})
	}
	return steps
}

func (i inspection) Gate(ctx context.Context, j engine.Job, _ string) error {
	h, err := get(ctx, i.c.DB.SQL(), j.SubjectID)
	if err != nil {
		return err
	}
	if h.ConnectionID != j.Params["connection"] || !i.c.addressAllowed(h.Host) {
		return remote.Errorf(remote.Terminal, "the enrolled host no longer matches this inspection")
	}
	return h.deliveryStatus(i.c.Clock.Now())
}

func (i inspection) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (i inspection) Finished(context.Context, engine.Job, string, error) error         { return nil }
func (i inspection) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error)   { return nil, nil }
