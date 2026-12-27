package httpapi

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The kinds of repair the console has a dialog for. web/static/repair.js decides
// by the same lists which button a cause gets.
const (
	repairCredential = "credential"
	repairSilent     = "silent"
	repairEAB        = "eab"
)

func repairCodes() map[string][]string {
	return map[string][]string{
		repairCredential: {cause.CredentialRejected, cause.DNSProviderAuth, cause.DNSKeyRejected},
		repairSilent:     {cause.DeviceUnreachable, cause.DNSProviderUnreachable, cause.DNSProviderUnavailable},
		repairEAB:        {cause.CAEABRejected, cause.CAEABRequired},
	}
}

// repairObject finds what the repair of a cause is about: its DNS provider, its
// CA, or the connection of the delivery.
func repairObject(c *causeView, connection string) (kind, objectType, id string) {
	if c == nil {
		return "", "", ""
	}
	for k, codes := range repairCodes() {
		if slices.Contains(codes, c.Code) {
			kind = k
		}
	}
	dns, _ := c.Evidence["dnsProfileId"].(string)
	ca, _ := c.Evidence["caProfileId"].(string)
	switch {
	case kind == "":
		return "", "", ""
	case dns != "":
		return kind, "dns_profile", dns
	case ca != "":
		return kind, "ca_profile", ca
	case connection != "":
		return kind, "connection_profile", connection
	}
	return "", "", ""
}

// What became of one piece of work. Those before live are still open.
const (
	workRunning  = "running"  // moves without a person
	workStopped  = "stopped"  // waits for a person, Cause or Reason says why
	workApproval = "approval" // needs an approval
	workWaiting  = "waiting"  // goes on later, Reason says what it waits for
	workDone     = "done"     // finished, but not proven at every place
	workLive     = "live"     // every place was seen live with this version
	workEnded    = "ended"    // closed, replaced or gone, Reason says which
)

type workOutcome struct {
	State string `json:"state"`
	// Reason tells apart what the same state can mean, see api/openapi.yaml.
	Reason string `json:"reason,omitempty"`
	// System is where the delivery is that Reason or Cause is about.
	System string `json:"system,omitempty"`
	// DeliveryID is that delivery.
	DeliveryID string     `json:"deliveryId,omitempty"`
	At         *string    `json:"at"` // when it goes on by itself
	Error      string     `json:"error,omitempty"`
	Cause      *causeView `json:"cause"`
}

type repairItem struct {
	Kind        string   `json:"kind"` // order or delivery
	JobID       string   `json:"jobId"`
	Certificate nameRef  `json:"certificate"`
	Consumer    *nameRef `json:"consumer"`
	Environment string   `json:"environment"`
	Adapter     string   `json:"adapter,omitempty"`
	workOutcome
	// Affected says that this repair is what it needs now. Passed says
	// that it has got past the step at which it had stopped.
	Affected bool `json:"affected"`
	Passed   bool `json:"passed"`
	// CanContinue: the request with this Review starts it. Why not is in State,
	// Reason and Error.
	CanContinue  bool                `json:"canContinue"`
	Review       string              `json:"review"`
	Destinations []repairDestination `json:"destinations"`
	// WindowOpensAt is set while the maintenance window is closed: continued or
	// approved now, the delivery starts then.
	WindowOpensAt *string `json:"windowOpensAt"`
	// Places are where this work has to be seen.
	Places []usedPlace `json:"places"`
}

// deliveredPlan is where a delivery that succeeded went, with which certificate.
type deliveredPlan struct {
	fingerprint string
	places      []store.DeploymentBinding
}

type repairDestination struct {
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Label     string            `json:"label"`
	Params    map[string]string `json:"params"`
	Endpoints []store.Endpoint  `json:"endpoints"`
}

// repairs answers from one reading of the fleet. The jobs are read before it, so
// that what they finished is in it.
type repairs struct {
	s                    *Server
	c                    *call
	f                    *fleet
	now                  time.Time
	kind, objectType, id string
	plans                map[string]deliveredPlan                        // by delivery, of the newest versions
	checks               map[string]map[string]time.Time                 // by certificate and binding
	scheduleOf           func(store.Consumer, string) lifecycle.Schedule // read with the first delivery that did not start
	missing              []usedPlace                                     // of the item that is read: planned places that nothing checks any more
}

// readRepair lists all that stopped for one repair, what a person continued with
// it and the jobs that are named, oldest first: a delivery is not continued while
// a newer one to the same system runs.
func (s *Server) readRepair(c *call) (int, any, error) {
	q := c.r.URL.Query()
	x := &repairs{s: s, c: c, kind: q.Get("kind"), objectType: q.Get("type"), id: q.Get("id"),
		now: s.Service.Clock.Now(), plans: map[string]deliveredPlan{}, checks: map[string]map[string]time.Time{}}
	var since time.Time
	if text := q.Get("since"); text != "" {
		var err error
		if since, err = time.Parse(time.RFC3339, text); err != nil {
			return failed(fmt.Errorf("%w: since is not a time", errBadRequest))
		}
	}
	if (x.id == "") != (x.objectType == "") || (x.id == "") != (x.kind == "") || x.id == "" && len(q["jobId"]) == 0 || x.kind != "" && repairCodes()[x.kind] == nil {
		return failed(fmt.Errorf("%w: name the type, id and kind of a repair, or a job", errBadRequest))
	}
	jobs, err := x.jobs(since, q["jobId"])
	if err != nil {
		return failed(err)
	}
	if x.f, err = s.loadFleet(c, func(q store.Querier) error { return x.readPlans(q, jobs) }); err != nil {
		return failed(err)
	}
	views, err := s.jobViews(c.r.Context(), jobs)
	if err != nil {
		return failed(err)
	}
	items := []repairItem{}
	for i, j := range jobs {
		item, belongs, err := x.item(j, views[i])
		if err != nil {
			return failed(err)
		}
		if belongs || slices.Contains(q["jobId"], j.ID) {
			items = append(items, item)
		}
	}
	return ok(map[string]any{"at": stamp(x.f.now), "items": items})
}

// jobs finds the candidates: the newest order of a certificate and the newest
// delivery to a binding that stopped or wait after a failed attempt, those that
// this repair continued, and the named ones.
func (x *repairs) jobs(since time.Time, named []string) ([]engine.Job, error) {
	ctx := x.c.r.Context()
	scope, args := authz.ReadableSubjects(ctx)
	codes := []string{}
	if x.kind != "" {
		codes = repairCodes()[x.kind]
	}
	if since.IsZero() { // nothing that has ended
		since = x.now.Add(time.Hour)
	}
	rows, err := x.s.db().QueryContext(ctx, `SELECT j.rowid FROM jobs j LEFT JOIN deployments d ON j.subject_type='deployment' AND d.id=j.subject_id
		WHERE j.kind IN (?,?) AND j.rowid IN (SELECT rowid FROM jobs WHERE `+cmp.Or(scope, "1")+`) AND (
			j.id IN (SELECT value FROM json_each(?))
			OR ?<>'' AND (j.state IN ('queued','running') OR j.updated_ms>=?) AND json_extract(j.params,?)=?
			OR j.cause_code IN (SELECT value FROM json_each(?))
				AND (j.state IN ('failed','needs_attention') OR j.state='queued' AND j.last_error<>'' AND j.next_run_ms>MAX(j.updated_ms,?))
				AND (d.id IS NULL AND NOT EXISTS (SELECT 1 FROM jobs n WHERE n.kind=j.kind AND n.subject_id=j.subject_id AND n.rowid>j.rowid)
					OR d.mode='deploy' AND d.superseded_by='' AND d.id NOT IN (SELECT id FROM retired_deliveries) AND EXISTS (
						SELECT 1 FROM bindings b WHERE b.consumer_id=d.consumer_id AND b.certificate_id=d.certificate_id
							AND d.id=(`+store.LatestBindingAttemptSQL+`))))
		ORDER BY j.rowid`, slices.Concat([]any{acme.Kind, deploy.Kind}, args, []any{store.JSONString(append([]string{}, named...)),
		x.id, store.Ms(since), "$." + lifecycle.RepairParam, lifecycle.RepairKey(x.objectType, x.id), store.JSONString(codes), store.Ms(x.now), ""})...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []int64
	for rows.Next() {
		var key int64
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil || len(keys) == 0 {
		return nil, err
	}
	rows.Close()
	return x.s.Service.Engine.JobsAt(ctx, keys)
}

// readPlans reads where the newest versions behind the jobs were delivered. It
// runs in the snapshot of the places that prove them.
func (x *repairs) readPlans(q store.Querier, jobs []engine.Job) error {
	ctx, subjects := x.c.r.Context(), []string{}
	for _, j := range jobs {
		subjects = append(subjects, j.SubjectID)
	}
	rows, err := q.QueryContext(ctx, `WITH named(id) AS (SELECT value FROM json_each(?))
		SELECT d.id,v.fingerprint FROM deployments d JOIN versions v ON v.id=d.version_id
		WHERE d.state=? AND d.certificate_id IN (SELECT id FROM named UNION SELECT certificate_id FROM deployments WHERE id IN (SELECT id FROM named))
			AND v.rowid=(SELECT n.rowid FROM versions n WHERE n.certificate_id=v.certificate_id ORDER BY n.created_ms DESC,n.rowid DESC LIMIT 1)`,
		store.JSONString(subjects), deploy.StateSucceeded)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var plan deliveredPlan
		if err := rows.Scan(&id, &plan.fingerprint); err != nil {
			return err
		}
		x.plans[id] = plan
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	for id, plan := range x.plans {
		if plan.places, err = store.ListDeploymentBindings(ctx, q, id); err != nil {
			return err
		}
		x.plans[id] = plan
	}
	return nil
}

func (x *repairs) item(j engine.Job, v jobView) (item repairItem, belongs bool, err error) {
	ctx := x.c.r.Context()
	w, err := lifecycle.ReadStoppedWork(ctx, x.s.db(), j.ID)
	if err != nil {
		return item, false, err
	}
	w.Job = j // the state that v describes
	item = repairItem{Kind: "order", JobID: j.ID, Destinations: []repairDestination{}, Places: []usedPlace{}, Review: w.Review(x.f.now)}
	x.missing = nil
	certificate, connection := j.SubjectID, ""
	if j.Kind == deploy.Kind {
		certificate = w.Deployment.CertificateID
		item.Kind, item.Adapter = "delivery", w.Consumer.Adapter
		item.Consumer, item.Environment = &nameRef{w.Consumer.ID, w.Consumer.Name}, w.Consumer.Environment
		if !x.f.limited {
			connection = w.Consumer.ConnectionProfileID
		}
		for _, b := range w.Destinations {
			label := b.Kind
			if k, known := x.s.manifest(w.Consumer.Adapter).BindingKind(b.Kind); known {
				label = k.Description
			}
			item.Destinations = append(item.Destinations, repairDestination{b.ID, b.Kind, label, b.Params, append([]store.Endpoint{}, b.Endpoints...)})
		}
	}
	c := x.f.certificates[certificate]
	item.Certificate = nameRef{certificate, c.Name}
	item.Environment = cmp.Or(item.Environment, c.Environment)
	step := j.Params[lifecycle.RepairStepParam]
	continued := x.id != "" && j.Params[lifecycle.RepairParam] == lifecycle.RepairKey(x.objectType, x.id)
	if continued && step != "" {
		var state string
		if err := x.s.db().QueryRowContext(ctx, `SELECT COALESCE((SELECT state FROM steps WHERE job_id=? AND name=?),'')`, j.ID, step).Scan(&state); err != nil {
			return item, false, err
		}
		item.Passed = state == engine.StepDone
	}
	if j.Kind == deploy.Kind {
		item.workOutcome, err = x.delivery(w.Deployment, j, v)
	} else {
		item.workOutcome, err = x.order(j, v)
	}
	if err != nil {
		return item, false, err
	}
	kind, objectType, id := repairObject(v.Cause, connection)
	item.Affected = x.id != "" && kind == x.kind && objectType == x.objectType && id == x.id && (item.State == workStopped || item.State == workWaiting)
	for _, i := range x.f.placesOf[certificate] {
		p := x.f.places[i]
		if j.Kind != deploy.Kind || slices.ContainsFunc(w.Destinations, func(b store.Binding) bool { return b.ID == p.BindingID }) {
			item.Places = append(item.Places, p)
		}
	}
	item.Places = append(item.Places, x.missing...)
	if item.State == workDone && item.Reason == "not_seen" {
		if err := x.nextChecks(ctx, certificate, item.Places); err != nil {
			return item, false, err
		}
	}
	// What it continued and what has stopped for another reason since is history
	// here, and work of another repair.
	if x.id == "" || item.Affected || item.State == workApproval {
		if err := x.continuable(ctx, &item, w); err != nil {
			return item, false, err
		}
	}
	return item, continued || item.Affected, nil
}

// nextChecks says for the places that were not seen when they are looked at again.
func (x *repairs) nextChecks(ctx context.Context, certificate string, places []usedPlace) (err error) {
	next, read := x.checks[certificate]
	if !read {
		if next, err = x.s.Service.NextLiveChecks(ctx, certificate); err != nil {
			return err
		}
		x.checks[certificate] = next
	}
	for i := range places {
		p := &places[i]
		gone := slices.ContainsFunc(x.missing, func(m usedPlace) bool { return m.at() == p.at() })
		if at, planned := next[p.BindingID]; planned && !gone && p.Seen != seenRight && p.Seen != seenCannot {
			p.NextCheckAt = stamp(at)
		}
	}
	return nil
}

func (p *usedPlace) at() [3]string { return [3]string{p.BindingID, p.Endpoint, p.ServerName} }

// continuable says whether the item can be continued, and what else it needs.
func (x *repairs) continuable(ctx context.Context, item *repairItem, w lifecycle.StoppedWork) error {
	waits := item.State == workWaiting && item.Reason == "next_attempt" && w.Job.State == engine.JobQueued
	asks := item.State == workApproval // the job itself stopped for its approval
	if !waits && (item.State != workStopped && !asks || item.Reason != "" || !w.Stopped()) {
		return nil
	}
	if !waits && w.Job.Kind == deploy.Kind {
		reason := ""
		switch opens, short, closed := lifecycle.OutsideDeliveryWindow(w.Schedule, x.f.now); {
		case w.Consumer.Paused || x.f.certificates[w.Deployment.CertificateID].Paused:
			reason = "paused"
		case w.Missing || len(w.Destinations) == 0:
			reason = "destination_removed"
		case closed && (short || opens.IsZero()):
			reason = "window_invalid"
		case closed:
			item.WindowOpensAt = stamp(opens)
		}
		if reason != "" {
			item.State, item.Reason = workStopped, reason
			return nil
		}
	}
	if asks {
		return nil
	}
	approve, err := x.s.Service.RepairNeedsApproval(ctx, w)
	switch {
	case errors.Is(err, lifecycle.ErrInvalid), errors.Is(err, lifecycle.ErrConflict):
		item.Reason, item.Error = "refused", plainRefusal(err)
	case err != nil:
		return err
	case approve:
		item.State = workApproval
	default:
		item.CanContinue = true
	}
	return nil
}

// active is the outcome of a job that has not succeeded, and false for one that has.
func (x *repairs) active(j engine.Job, v jobView) (workOutcome, bool) {
	out := workOutcome{State: workRunning, Cause: v.Cause, Error: j.LastError}
	switch j.State {
	case engine.JobSucceeded:
		if !j.Updated.After(x.f.now) {
			return out, false
		}
		out.Cause, out.Error = nil, "" // the places were read before it ended
	case engine.JobCancelled:
		out.State, out.Reason = workEnded, "closed"
	case engine.JobFailed, engine.JobNeedsAttention:
		out.State = workStopped
		if v.ApprovalQuestion != nil {
			out.State = workApproval
		}
	case engine.JobQueued:
		if j.LastError == "" || v.Cause == nil || v.Cause.Severity == "info" {
			break
		}
		if j.CauseCode == cause.DeliveryWindowClosed { // it looks at the window every few minutes
			opens, _ := v.Cause.Evidence["opensAt"].(string)
			if at := instant(&opens); at.After(x.f.now) {
				out.State, out.Reason, out.At = workWaiting, "window", stamp(at)
			} else if opens == "" {
				out.State, out.Reason = workStopped, "window_invalid"
			}
		} else if j.NextRun.After(x.f.now) {
			out.State, out.Reason, out.At = workWaiting, "next_attempt", stamp(j.NextRun)
		}
	}
	return out, true
}

func (x *repairs) order(j engine.Job, v jobView) (workOutcome, error) {
	out, open := x.active(j, v)
	certificate, visible := x.f.certificates[j.SubjectID]
	switch {
	case !visible:
		return workOutcome{State: workEnded, Reason: "gone"}, nil
	case certificate.Archived:
		return workOutcome{State: workEnded, Reason: "closed"}, nil
	case open && v.IssueRecovery == "closed":
		latest, err := x.s.Service.CurrentIssueJob(x.c.r.Context(), j.SubjectID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return out, err
		}
		if err == nil && latest.ID == j.ID { // the CA ended it, and no other order came after it
			return workOutcome{State: workEnded, Reason: "closed"}, nil
		}
		return workOutcome{State: workEnded, Reason: "replaced"}, nil
	case open && v.IssueRecovery != "" && v.IssueRecovery != "collect" && out.State == workStopped:
		out.Reason = "other_way" // the certificate page offers what this order needs
		return out, nil
	case open:
		return out, nil
	}
	var fingerprint, version string
	err := x.s.db().QueryRowContext(x.c.r.Context(), `SELECT COALESCE(MAX(id),''),COALESCE(MAX(fingerprint),'') FROM versions
		WHERE order_id=? OR order_id IN (SELECT id FROM acme_orders WHERE job_id=?)`, j.ID, j.ID).Scan(&version, &fingerprint)
	if err != nil {
		return out, err
	}
	if version == "" || x.f.newest(j.SubjectID).fingerprint != fingerprint {
		return workOutcome{State: workEnded, Reason: "replaced"}, nil
	}
	if len(x.f.placesOf[j.SubjectID]) == 0 {
		return workOutcome{State: workDone, Reason: "unused"}, nil
	}
	parts := []workOutcome{}
	for _, id := range x.consumersOf(j.SubjectID) {
		part, err := x.deliveredTo(x.f.consumers[id], certificate, version, j.Updated)
		if err != nil {
			return out, err
		}
		part.System = x.f.system[id].Name
		parts = append(parts, part)
	}
	out = worstWork(parts)
	if out.State == workLive && slices.ContainsFunc(x.f.placesOf[j.SubjectID], func(i int) bool { return !provenBy(&x.f.places[i], fingerprint) }) {
		return workOutcome{State: workDone, Reason: "not_seen"}, nil
	}
	return out, nil
}

func (x *repairs) consumersOf(certificate string) []string {
	var out []string
	for _, i := range x.f.placesOf[certificate] {
		if id := x.f.places[i].ConsumerID; !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// deliveredTo says what became of a new version at one consumer. Every binding
// counts with its newest delivery of this version.
func (x *repairs) deliveredTo(consumer store.Consumer, certificate store.Certificate, version string, issued time.Time) (workOutcome, error) {
	ctx, q := x.c.r.Context(), x.s.db()
	bindings, err := store.ListBindings(ctx, q, consumer.ID, certificate.ID)
	if err != nil {
		return workOutcome{}, err
	}
	parts, done := []workOutcome{}, map[string]bool{}
	missing := false
	for _, b := range bindings {
		if b.FirstDelivery == store.FirstDeliveryHold {
			parts = append(parts, workOutcome{State: workWaiting, Reason: "first_delivery"})
			continue
		}
		d, err := store.LatestBindingAttempt(ctx, q, b, deploy.ModeImport)
		if errors.Is(err, store.ErrNotFound) || err == nil && d.VersionID != version {
			closed, err := x.closedDelivery(ctx, b, version)
			if err != nil {
				return workOutcome{}, err
			}
			if closed == "" {
				missing = true
			} else {
				parts = append(parts, notDelivered(closed))
			}
			continue
		}
		if err != nil {
			return workOutcome{}, err
		}
		if done[d.ID] {
			continue
		}
		done[d.ID] = true
		part, err := x.deliveryOf(d)
		if err != nil {
			return workOutcome{}, err
		}
		if part.State == workEnded {
			part = notDelivered(d.ID)
		}
		parts = append(parts, part)
	}
	if missing {
		part, err := x.notStarted(consumer, certificate, issued)
		if err != nil {
			return workOutcome{}, err
		}
		parts = append(parts, part)
	}
	return worstWork(parts), nil
}

// notDelivered is a delivery that a person closed. Nothing brings the version
// there by itself any more.
func notDelivered(id string) workOutcome {
	return workOutcome{State: workStopped, Reason: "not_delivered", DeliveryID: id}
}

// closedDelivery is the closed delivery of a version to a binding, or empty.
func (x *repairs) closedDelivery(ctx context.Context, b store.Binding, version string) (id string, err error) {
	err = x.s.db().QueryRowContext(ctx, `SELECT COALESCE((SELECT d.id FROM deployments d JOIN retired_deliveries r ON r.id=d.id LEFT JOIN jobs j ON j.id=d.job_id
		WHERE d.consumer_id=? AND d.version_id=? AND (EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=d.id AND p.binding_id=?)
			OR instr(','||json_extract(j.params,?)||',', ?)>0)
		ORDER BY d.created_ms DESC,d.rowid DESC LIMIT 1),'')`, b.ConsumerID, version, b.ID, "$."+deploy.ParamDeliveryTargets, ","+b.ID+",").Scan(&id)
	return id, err
}

// notStarted says why there is no delivery of an issued version yet.
func (x *repairs) notStarted(consumer store.Consumer, certificate store.Certificate, issued time.Time) (workOutcome, error) {
	if consumer.Paused || certificate.Paused {
		return workOutcome{State: workWaiting, Reason: "paused"}, nil
	}
	if x.scheduleOf == nil {
		var err error
		if x.scheduleOf, err = lifecycle.Schedules(x.c.r.Context(), x.s.db()); err != nil {
			return workOutcome{}, err
		}
	}
	if opens, short, closed := lifecycle.OutsideDeliveryWindow(x.scheduleOf(consumer, certificate.ID), x.f.now); closed {
		if short || opens.IsZero() {
			return workOutcome{State: workStopped, Reason: "window_invalid"}, nil
		}
		return workOutcome{State: workWaiting, Reason: "window", At: stamp(opens)}, nil
	}
	v, err := store.LatestVersion(x.c.r.Context(), x.s.db(), certificate.ID)
	if err != nil {
		return workOutcome{}, err
	}
	covered, err := x.s.Service.DeliveryApproved(x.c.r.Context(), consumer, v)
	if err != nil {
		return workOutcome{}, err
	}
	if !covered {
		return workOutcome{State: workApproval, Reason: "new_delivery"}, nil
	}
	// The scheduler starts it within a minute. Later than that, something holds
	// it that is not among the reasons above.
	if x.f.now.Sub(issued) > 2*time.Minute {
		return workOutcome{State: workWaiting, Reason: "not_started"}, nil
	}
	return workOutcome{State: workRunning}, nil
}

func (x *repairs) deliveryOf(d store.Deployment) (workOutcome, error) {
	j, err := x.s.Service.Engine.Job(x.c.r.Context(), d.JobID)
	if err != nil {
		return workOutcome{}, err
	}
	views, err := x.s.jobViews(x.c.r.Context(), []engine.Job{j})
	if err != nil {
		return workOutcome{}, err
	}
	out, err := x.delivery(d, j, views[0])
	if out.Reason == "" && (out.State == workStopped || out.State == workApproval) {
		out.Reason = "delivery"
	}
	return out, err
}

// delivery is what became of a delivery and of the services that go on in
// deliveries of their own because their host held them.
func (x *repairs) delivery(d store.Deployment, j engine.Job, v jobView) (result workOutcome, err error) {
	ctx := x.c.r.Context()
	out, open := x.active(j, v)
	defer func() { result.DeliveryID = cmp.Or(result.DeliveryID, d.ID) }()
	newest, err := store.LatestVersion(ctx, x.s.db(), d.CertificateID)
	if err != nil {
		return out, err
	}
	switch {
	case d.Retired:
		return workOutcome{State: workEnded, Reason: "closed", Error: j.LastError}, nil
	case d.SupersededBy != "":
		return workOutcome{State: workEnded, Reason: "replaced"}, nil
	case open && out.State == workStopped && d.VersionID != newest.ID: // it is not continued any more
		return workOutcome{State: workEnded, Reason: "replaced"}, nil
	case open && out.State == workRunning && x.f.consumers[d.ConsumerID].Paused:
		return workOutcome{State: workWaiting, Reason: "paused"}, nil
	case open && out.State == workStopped && slices.Contains(cause.HeldServices(), j.CauseCode):
		// The host holds the service, and VERNIMP asks it again by itself.
		held, err := x.s.Service.HeldDeliveries(ctx)
		if i := slices.IndexFunc(held, func(h lifecycle.HeldDelivery) bool { return h.JobID == j.ID && !h.Next.IsZero() }); i >= 0 {
			out.State, out.Reason, out.At = workWaiting, "held", stamp(held[i].Next)
		}
		return out, err
	case open:
		return out, nil
	case d.State == deploy.StateRollingBack:
		return workOutcome{State: workRunning}, nil
	case d.State == deploy.StateRolledBack:
		places, err := store.ListDeploymentBindings(ctx, x.s.db(), d.ID)
		return workOutcome{State: workStopped, Reason: "rolled_back", Cause: deliveryCause(d, places), Error: d.LastError}, err
	}
	if newest.ID != d.VersionID {
		return workOutcome{State: workEnded, Reason: "replaced"}, nil
	}
	parts := []workOutcome{x.seen(d)}
	separate, err := store.SeparateDeliveries(ctx, x.s.db())
	if err != nil {
		return out, err
	}
	for _, p := range separate {
		if p.Root != d.ID {
			continue
		}
		child, err := store.GetDeployment(ctx, x.s.db(), p.ID)
		for err == nil && child.SupersededBy != "" { // always by a later one
			child, err = store.GetDeployment(ctx, x.s.db(), child.SupersededBy)
		}
		part := notDelivered(p.ID)
		if err == nil {
			part, err = x.deliveryOf(child)
			if part.State == workEnded {
				part = notDelivered(child.ID)
			}
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return out, err
		}
		part.System = cmp.Or(part.System, x.f.consumers[d.ConsumerID].Name)
		parts = append(parts, part)
	}
	return worstWork(parts), nil
}

// provenBy: the newest check of the place shows this certificate.
func provenBy(p *usedPlace, fingerprint string) bool {
	return p.Seen == seenRight && p.ServedFingerprint == fingerprint
}

// seen is live only when the newest check of every place the delivery was
// planned for shows its certificate. A planned place that nothing checks any
// more is no proof either, and x.missing names it.
func (x *repairs) seen(d store.Deployment) workOutcome {
	plan := x.plans[d.ID]
	proven := len(plan.places) > 0
	for _, b := range plan.places {
		open, checked := map[[2]string]bool{}, false
		for _, e := range b.Endpoints {
			open[[2]string{net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), cmp.Or(e.SNI, e.Host)}] = true
		}
		for _, i := range x.f.placesOf[d.CertificateID] {
			p := &x.f.places[i]
			if p.BindingID != b.BindingID {
				continue
			}
			checked, proven = true, proven && provenBy(p, plan.fingerprint)
			if delete(open, [2]string{p.Endpoint, p.ServerName}); p.Seen == seenCannot {
				clear(open)
			}
		}
		if !checked && len(open) == 0 {
			open[[2]string{}] = true
		}
		for _, at := range slices.SortedFunc(maps.Keys(open), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
			proven = false
			x.miss(d, b, at)
		}
	}
	if !proven {
		return workOutcome{State: workDone, Reason: "not_seen"}
	}
	return workOutcome{State: workLive}
}

func (x *repairs) miss(d store.Deployment, b store.DeploymentBinding, at [2]string) {
	label := b.Kind
	if k, known := x.s.manifest(x.f.consumers[d.ConsumerID].Adapter).BindingKind(b.Kind); known {
		label = k.Description
	}
	p := usedPlace{BindingID: b.BindingID, Label: label, Endpoint: at[0], ServerName: at[1],
		Certificate: nameRef{d.CertificateID, x.f.certificates[d.CertificateID].Name}, System: x.f.system[d.ConsumerID], ConsumerID: d.ConsumerID,
		Seen: seenNever, Installed: installedUnknown, CurrentVersion: x.f.newest(d.CertificateID).number, Error: "This place is no longer assigned to the certificate."}
	if !slices.ContainsFunc(x.missing, func(m usedPlace) bool { return m.at() == p.at() }) {
		x.missing = append(x.missing, p)
	}
}

func worstWork(parts []workOutcome) workOutcome {
	if len(parts) == 0 {
		return workOutcome{State: workDone, Reason: "not_seen"}
	}
	order := []string{workRunning, workStopped, workApproval, workWaiting, workDone, workLive}
	return slices.MinFunc(parts, func(a, b workOutcome) int { return slices.Index(order, a.State) - slices.Index(order, b.State) })
}

// plainRefusal is the text of a refusal without its class.
func plainRefusal(err error) string {
	text := err.Error()
	for _, class := range []error{lifecycle.ErrConflict, lifecycle.ErrInvalid} {
		text = strings.TrimPrefix(text, class.Error()+": ")
	}
	return text
}

type continuedWork struct {
	JobID   string `json:"jobId"`
	Started bool   `json:"started"`
	Error   string `json:"error,omitempty"`
}

// continueRepair starts what a person was shown. The decision is taken with the
// request: it is carried out when nobody waits for the answer any more.
func (s *Server) continueRepair(c *call) (int, any, error) {
	var in struct {
		Type  string `json:"type"`
		ID    string `json:"id"`
		Kind  string `json:"kind"`
		Items []struct {
			JobID  string `json:"jobId"`
			Review string `json:"review"`
		} `json:"items"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if (in.ID == "") != (in.Type == "") || (in.ID == "") != (in.Kind == "") || in.Kind != "" && repairCodes()[in.Kind] == nil || in.ID == "" && len(in.Items) == 0 {
		return failed(fmt.Errorf("%w: name the type, id and kind of a repair, or the work to continue", errBadRequest))
	}
	ctx := context.WithoutCancel(c.r.Context())
	shown := make([]lifecycle.ShownWork, len(in.Items))
	for i, x := range in.Items {
		shown[i] = lifecycle.ShownWork{JobID: x.JobID, Review: x.Review}
	}
	done, err := s.as(c).ContinueRepair(ctx, lifecycle.Repair{Type: in.Type, ID: in.ID, Credential: in.Kind == repairCredential}, shown)
	if err != nil {
		return fixedCredentialResult(err)
	}
	out := make([]continuedWork, len(done))
	for i, x := range done {
		out[i] = continuedWork{JobID: x.JobID, Started: x.Started}
		switch {
		case errors.Is(x.Err, store.ErrNotFound):
			out[i].Error = "it no longer exists"
		case x.Err != nil:
			out[i].Error = plainRefusal(x.Err)
		}
	}
	return http.StatusOK, map[string]any{"items": out}, nil
}
