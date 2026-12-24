package deploy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A service that holds a change can keep it for a long time. When a delivery has
// other places too, the held one gets a delivery of its own, so that each of the
// two says what is true for its places alone. The separate delivery starts with
// the plan again. It reads before it writes, and what is unknown or was refused
// about its place goes with it.

// separated is one place that leaves its delivery.
type separated struct {
	binding string
	// place is set once the delivery has a plan.
	place *store.DeploymentBinding
	why   error
}

// separable reports whether a place can be delivered apart from the others.
func (s subject) separable(p store.DeploymentBinding) bool {
	kind, ok := s.adapter.Manifest().BindingKind(p.Kind)
	return ok && kind.OwnConsumer && !p.ControlChannel
}

// readPlaces is ReadBack for the places of a delivery. A separable place whose
// read is refused for a reason of its own is returned in held, and st says
// nothing about it. A place that is alone fails as every other read does.
func (d *Deployer) readPlaces(ctx context.Context, s subject, t adapters.Target, places []store.DeploymentBinding) (st adapters.State, held map[string]error, err error) {
	var main, apart []store.DeploymentBinding
	for _, p := range places {
		if s.separable(p) {
			apart = append(apart, p)
		} else {
			main = append(main, p)
		}
	}
	if len(apart) == 0 || len(places) < 2 {
		st, err = s.adapter.ReadBack(ctx, t, s.dep.ObjectName, selections(places))
		return st, nil, err
	}
	if st, err = s.adapter.ReadBack(ctx, t, s.dep.ObjectName, selections(main)); err != nil {
		return st, nil, err
	}
	for _, p := range apart {
		one, err := s.adapter.ReadBack(ctx, t, "", []adapters.Binding{selection(p)})
		var alone *adapters.PlaceError
		if errors.As(err, &alone) {
			if held == nil {
				held = map[string]error{}
			}
			held[p.Key] = err
			continue
		}
		if err != nil {
			return st, nil, err
		}
		maps.Copy(st.Bindings, one.Bindings)
		maps.Copy(st.Fingerprints, one.Fingerprints)
		maps.Copy(st.EmptySelections, one.EmptySelections)
	}
	return st, held, nil
}

// apart gives each stuck place of a planned delivery a delivery of its own. One
// place always stays. The returned wait starts the step again with what is left,
// and with new questions to the target. It returns nil when nothing left.
func (d *Deployer) apart(ctx context.Context, job engine.Job, s subject, stuck map[string]error) error {
	var out []separated
	for _, p := range s.places {
		if why := stuck[p.Key]; why != nil && s.separable(p) && len(out) < len(s.places)-1 {
			out = append(out, separated{binding: p.BindingID, place: &p, why: why})
		}
	}
	if len(out) == 0 {
		return nil
	}
	err := d.DB.Tx(ctx, func(tx *sql.Tx) error { return d.separateIn(ctx, tx, job, s, out) })
	if err != nil {
		return remote.New(remote.Retryable, "separate a held place", err)
	}
	return &engine.Wait{Reason: "another service of this delivery is held and continues in a delivery of its own", Free: true, Fresh: true}
}

// apartUnplanned leaves one binding in a delivery whose services are all held.
func (d *Deployer) apartUnplanned(ctx context.Context, job engine.Job, s subject, bindings []store.Binding, held map[string]error) error {
	var out []separated
	for _, b := range bindings[1:] {
		out = append(out, separated{binding: b.ID, why: held[adapters.Binding{Kind: b.Kind, Params: b.Params}.Key()]})
	}
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := d.separateIn(ctx, tx, job, s, out); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_remove(json_set(params,?,?),?) WHERE id=?`,
			"$."+ParamDeliveryTargets, bindings[0].ID, "$."+reviewedBindingsParam, job.ID)
		return err
	})
}

// refusedRead is the refusal of a service while the delivery is planned. A plan
// only reads and the host answered, so nothing is unknown: the delivery can be
// stopped like any other that has written nothing.
func refusedRead(err error) error {
	var why *cause.Coded
	if re, ok := remote.As(err); !ok || re.Kind != remote.Unknown || !errors.As(err, &why) {
		return err
	}
	c := why.Cause()
	return cause.With(remote.Errorf(remote.Retryable, "the host refused to read the service"), c.Code, c.Evidence)
}

func (d *Deployer) separateIn(ctx context.Context, tx *sql.Tx, job engine.Job, s subject, out []separated) error {
	if len(out) == 0 {
		return nil
	}
	root, now := s.dep.ID, d.Clock.Now()
	if s.dep.SeparatedFrom != "" {
		return errors.New("a separate delivery has one place")
	}
	for _, x := range out {
		id := store.NewID("dep")
		next := store.Deployment{ID: id, VersionID: s.dep.VersionID, ConsumerID: s.dep.ConsumerID, CertificateID: s.dep.CertificateID,
			Mode: s.dep.Mode, SeparatedFrom: root,
			// Deliveries are ordered by their creation. This one is as old as the
			// delivery it comes from, so a newer version never counts as older.
			Created: s.dep.Created, Updated: now}
		if x.place != nil {
			next.ObjectName, next.LastBind = s.dep.ObjectName, s.dep.LastBind
		}
		if err := store.CreateDeployment(ctx, tx, next); err != nil {
			return err
		}
		params := maps.Clone(job.Params)
		delete(params, reviewedBindingsParam) // reviewed with the delivery it comes from
		params[ParamDeployment], params[ParamDeliveryTargets] = id, x.binding
		created, _, err := d.Jobs.SubmitTx(ctx, tx, engine.JobSpec{Kind: Kind, IdempotencyKey: job.IdempotencyKey + ":held:" + x.binding + ":" + id,
			SubjectType: "deployment", SubjectID: id, LockKey: job.LockKey, Params: params, Actor: "system",
			// Ahead of newer deliveries for the same service, as it would have been.
			Priority: 1,
			Admit:    func(context.Context, *sql.Tx, string) (string, error) { return job.ApprovalID, nil }})
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE deployments SET job_id=? WHERE id=?`, created.ID, id); err != nil {
			return err
		}
		if x.place != nil {
			if _, err := tx.ExecContext(ctx, `UPDATE deployment_bindings SET deployment_id=? WHERE deployment_id=? AND binding_key=?`, id, root, x.place.Key); err != nil {
				return err
			}
			if x.place.State == store.BindWriting {
				// The write began. Its outcome is read back before anything else.
				if err := d.beginUnknown(ctx, tx, created); err != nil {
					return err
				}
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE request_links SET deployment_id=? WHERE deployment_id=? AND binding_id=?`, id, root, x.binding); err != nil {
			return err
		}
		why := cause.Of(x.why)
		if err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "deployment.place_separated", ObjectType: "deployment", ObjectID: root,
			Detail: map[string]any{"binding": x.binding, "delivery": id, "job": created.ID, "cause": why.Code}}); err != nil {
			return err
		}
		if err := d.supersedeWaiting(ctx, tx, id, x.binding); err != nil {
			return err
		}
	}
	return nil
}

// beginUnknown records the bind step of a new job as one whose outcome is not
// known, before the engine reaches it.
func (d *Deployer) beginUnknown(ctx context.Context, tx *sql.Tx, job engine.Job) error {
	for seq, step := range d.Steps(job) {
		if step.Name == stepBind {
			_, err := tx.ExecContext(ctx, `INSERT INTO steps(job_id,seq,name,state,idempotency_key,outcome) VALUES(?,?,?,?,?,?)`,
				job.ID, seq, step.Name, engine.StepUnknown, job.IdempotencyKey+"/"+step.Name, engine.OutcomeUnknown)
			return err
		}
	}
	return errors.New("the delivery has no bind step")
}

// supersedeWaiting ends an older separate delivery for the binding that waits
// without a plan. It wrote nothing, and the newer one covers its place.
func (d *Deployer) supersedeWaiting(ctx context.Context, tx *sql.Tx, laterID, binding string) error {
	ids, err := store.SupersedeSeparated(ctx, tx, laterID, binding, d.Clock.Now())
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "deployment.superseded",
			ObjectType: "deployment", ObjectID: id, Detail: map[string]any{"supersededBy": laterID}}); err != nil {
			return err
		}
	}
	return nil
}

// rootJob is the job of the delivery that a separate one comes from.
func (d *Deployer) rootJob(ctx context.Context, s subject) (string, error) {
	if s.dep.SeparatedFrom == "" {
		return "", nil
	}
	root, err := store.GetDeployment(ctx, d.DB.SQL(), s.dep.SeparatedFrom)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	return root.JobID, err
}

// refusedHere counts the writes that the host refused before the place got this
// delivery. They count like its own, so nothing is written again by itself.
func refusedHere(said []workerchan.BindOutcome, inherited bool) int {
	count := 0
	for _, out := range said {
		if inherited && out.Failed && out.Current && out.Reason != cause.AgentLeaseExpired {
			count++
		}
	}
	return count
}

// Independent implements the engine's rule for jobs that may pass a waiting one.
// It is true only when both name their places and have none in common.
func (d *Deployer) Independent(ctx context.Context, waiting, later engine.Job) (bool, error) {
	if waiting.Kind != Kind || later.Kind != Kind && later.Kind != KindRollback {
		return false, nil
	}
	first, err := d.jobPlaces(ctx, waiting)
	if err != nil || len(first) == 0 {
		return false, err
	}
	second, err := d.jobPlaces(ctx, later)
	if err != nil || len(second) == 0 {
		return false, err
	}
	for _, a := range first {
		for _, b := range second {
			if a.id == b.id || a.adapter != b.adapter || a.Key() == b.Key() {
				return false, nil
			}
			adapter, err := d.Adapters.Get(a.adapter)
			if err != nil {
				return false, nil
			}
			if o, ok := adapter.(adapters.BindingOverlap); ok && o.BindingOverlap(a.Binding, b.Binding) != "" {
				return false, nil
			}
		}
	}
	return true, nil
}

type jobPlace struct {
	adapters.Binding
	id, adapter string
}

// jobPlaces are the places a job may touch: its plan, else the bindings it was
// admitted for. It is empty when the records do not say.
func (d *Deployer) jobPlaces(ctx context.Context, job engine.Job) ([]jobPlace, error) {
	rows, err := d.DB.SQL().QueryContext(ctx, `SELECT p.binding_id,p.kind,p.params,c.adapter FROM deployments x
			JOIN consumers c ON c.id=x.consumer_id JOIN deployment_bindings p ON p.deployment_id=x.id WHERE x.id=?1
		UNION ALL SELECT b.id,b.kind,b.params,c.adapter FROM deployments x
			JOIN consumers c ON c.id=x.consumer_id JOIN bindings b ON b.consumer_id=x.consumer_id AND b.certificate_id=x.certificate_id
			WHERE x.id=?1 AND NOT EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=x.id)`, job.Params[ParamDeployment])
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []jobPlace
	for rows.Next() {
		var p jobPlace
		var params string
		if err := rows.Scan(&p.id, &p.Kind, &params, &p.adapter); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(params), &p.Params); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	// Before the plan only the admitted bindings belong to the job.
	if targets := job.Params[ParamDeliveryTargets]; targets != "" {
		ids := strings.Split(targets, ",")
		out = slices.DeleteFunc(out, func(p jobPlace) bool { return !slices.Contains(ids, p.id) })
	}
	return out, rows.Err()
}

// StopForApproval ends the wait of a stopped delivery whose approval no longer
// covers it. It stays stopped with the ordinary cause, so that only a person who
// approves it takes it up again.
func (d *Deployer) StopForApproval(ctx context.Context, job engine.Job, need *approval.RequiredError) error {
	why := &engine.Parked{Code: cause.ApprovalMissing, Reason: need.Error(), Evidence: map[string]any{
		"action": approval.ActionDeliver, "objects": need.Need.ProductionObjects, "why": "no approval covers it"}}
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := engine.JobIn(ctx, tx, job.ID)
		if err != nil {
			return err
		}
		if current.State != job.State || current.Attempt != job.Attempt || current.CauseCode != job.CauseCode {
			return nil // somebody was faster
		}
		dep, err := store.GetDeployment(ctx, tx, job.Params[ParamDeployment])
		if err != nil {
			return err
		}
		var step string
		if err := tx.QueryRowContext(ctx, `SELECT name FROM steps WHERE job_id=? ORDER BY seq DESC LIMIT 1`, job.ID).Scan(&step); err != nil {
			return err
		}
		if err := engine.ParkJobIn(ctx, tx, d.Audit, d.Clock.Now(), current, "system", step, why); err != nil {
			return err
		}
		return d.recordDeliveryFailureIn(ctx, tx, dep, StateNeedsAttention, step, why.Reason, why.Cause())
	})
}
