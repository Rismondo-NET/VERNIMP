package deploy

import (
	"context"
	"database/sql"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A probe on demand is the observation of a delivery's verify, made when an
// operator asks. It reads what the endpoints serve and records it. It does not
// call the target's management interface, and it submits no job: nothing is
// written, reissued or rolled back, whatever it sees.

// CurrentPlace is the place of a binding in the newest delivery of its
// certificate to the consumer that recorded one: what the target was last
// planned to hold there. all is newest first.
func CurrentPlace(all []store.Deployment, consumerID, certificateID, bindingID string,
	placesOf func(deploymentID string) ([]store.DeploymentBinding, error)) (store.Deployment, store.DeploymentBinding, bool, error) {
	for _, dep := range all {
		if dep.Retired || dep.ConsumerID != consumerID || dep.CertificateID != certificateID || dep.Mode == ModeImport {
			continue
		}
		places, err := placesOf(dep.ID)
		if err != nil {
			return store.Deployment{}, store.DeploymentBinding{}, false, err
		}
		if i := slices.IndexFunc(places, func(p store.DeploymentBinding) bool { return p.BindingID == bindingID }); i >= 0 {
			return dep, places[i], true, nil
		}
	}
	return store.Deployment{}, store.DeploymentBinding{}, false, nil
}

// Named reports whether an observation is of an endpoint that one of the places
// of its delivery names now. What was seen at an endpoint that has since been
// removed or replaced stays in the history and is evidence of nothing.
func Named(places []store.DeploymentBinding, o store.Observation) bool {
	return slices.ContainsFunc(places, func(p store.DeploymentBinding) bool {
		return p.BindingID == o.BindingID && slices.Contains(p.Endpoints, store.Endpoint{Host: o.Host, Port: o.Port, SNI: o.SNI})
	})
}

// BindingProbe is what a probe on demand saw and what it changed.
type BindingProbe struct {
	Deployment   store.Deployment
	Version      store.Version
	Place        store.DeploymentBinding // with the endpoints that were probed
	Observations []store.Observation
	// Verified says that this probe saw the version at every endpoint and the
	// binding is recorded as verified. Why is empty then.
	Verified bool
	Why      causes.Cause
}

// ProbeCanSettle reports whether no job is at work on a delivery or waiting to be, and
// nothing was put back: only then does a probe on demand change what is
// recorded.
func ProbeCanSettle(dep store.Deployment) bool {
	return !dep.Retired && (dep.State == StateSucceeded || dep.State == StateFailed || dep.State == StateNeedsAttention)
}

func bound(state string) bool { return state == store.BindBound || state == store.BindVerified }

// Check the plan first. Deliveries with read-back-only bindings can stay
// bound for their entire lifetime and need no extra observation history scan.
func allPlacesProbed(places []store.DeploymentBinding) bool {
	return len(places) > 0 && !slices.ContainsFunc(places, func(p store.DeploymentBinding) bool {
		return p.State != store.BindVerified || p.SupersededBy != "" || len(p.Endpoints) == 0
	})
}

// probeAge is how old a result may be that advances a delivery.
const probeAge = 24 * time.Hour

// LatestProbesMatch reports whether the last look at every listener still in the
// plan found the certificate, not before oldest. A verified place alone records a
// past success. Chain and hostname are separate facts from the served fingerprint.
func LatestProbesMatch(places []store.DeploymentBinding, observations []store.Observation, expected string, oldest, now time.Time) bool {
	type listener struct {
		binding  string
		endpoint store.Endpoint
	}
	missing := make(map[listener]time.Time)
	for _, p := range places {
		for _, ep := range p.Endpoints {
			missing[listener{p.BindingID, ep}] = p.ConfiguredRead
		}
	}
	// ListObservations orders equal timestamps by insertion. A rollback or
	// failed check must supersede an earlier match on the same clock tick.
	for _, o := range slices.Backward(observations) {
		key := listener{o.BindingID, store.Endpoint{Host: o.Host, Port: o.Port, SNI: o.SNI}}
		read, ok := missing[key]
		if !ok {
			continue
		}
		if o.Purpose != "deploy" || o.Error != "" || !o.FingerprintMatch || o.Expected != expected || o.ServedLeafFP != expected ||
			o.Checked.Before(read) || o.Checked.Before(oldest) || o.Checked.After(now) {
			return false
		}
		delete(missing, key)
		if len(missing) == 0 {
			return true
		}
	}
	return false
}

// ProbeBinding probes the endpoints of one binding for a delivery and records
// the observations. endpoints are the binding's current ones; the caller has
// checked that there are some. A scheduled probe never changes the outcome of a
// delivery that did not succeed, whatever it sees.
func (d *Deployer) ProbeBinding(ctx context.Context, actor, deploymentID string, b store.Binding, endpoints []store.Endpoint, scheduled bool) (BindingProbe, error) {
	var out BindingProbe
	bindingID := b.ID
	s, err := d.load(ctx, engine.Job{Params: map[string]string{ParamDeployment: deploymentID}})
	if err != nil {
		return out, err
	}
	// A delivery that stopped before its plan has no places yet.
	place := store.DeploymentBinding{DeploymentID: deploymentID, BindingID: b.ID, Kind: b.Kind, Params: b.Params}
	if i := slices.IndexFunc(s.places, func(p store.DeploymentBinding) bool { return p.BindingID == bindingID }); i >= 0 {
		place = s.places[i]
	} else if !scheduled {
		return out, remote.Errorf(remote.Conflict, "the delivery does not include the binding")
	}
	place.Endpoints = endpoints
	kind, known := s.adapter.Manifest().KindAt(place.Kind, place.Params)
	if !known || kind.ReadBackOnly {
		return out, remote.Errorf(remote.Conflict, "the binding does not support a TLS probe")
	}

	// Side by side, so that the answer comes within one probe's time limit.
	results := make([]tlsprobe.Result, len(endpoints))
	var wg sync.WaitGroup
	for i, ep := range endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var failed error
			defer func() {
				if failed != nil { // never a match
					results[i] = tlsprobe.Result{Error: failed.Error()}
				}
			}()
			defer processwork.Contain(ctx, &failed)
			results[i] = d.probe(ctx, s, ep, s.ver.Fingerprint, kind, place.Params)
		}()
	}
	wg.Wait()
	// A request that was given up says nothing about the endpoints.
	if err := ctx.Err(); err != nil {
		return out, remote.New(remote.Retryable, "probe the endpoints", err)
	}
	var mismatch []problem
	matched := len(endpoints) > 0
	for i, ep := range endpoints {
		res := results[i]
		o, err := d.record(ctx, s, place.BindingID, ep, res, "deploy", s.ver.Fingerprint)
		if err != nil {
			return out, err
		}
		out.Observations = append(out.Observations, o)
		at := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
		switch {
		case res.Error != "":
			matched = false
			mismatch = append(mismatch, problem{Endpoint: at, Unobserved: res.Error})
		case !res.FingerprintMatch:
			matched = false
			mismatch = append(mismatch, problem{BindingID: place.BindingID, Endpoint: at, Served: res.ServedLeafFingerprint, Expected: s.ver.Fingerprint})
		}
	}

	var unchanged bool
	err = d.DB.Tx(ctx, func(tx *sql.Tx) error {
		// Read again: a job may have taken the delivery up while the endpoints
		// were probed, or the endpoints may have been changed.
		dep, err := store.GetDeployment(ctx, tx, deploymentID)
		if err != nil {
			return err
		}
		places, err := store.ListDeploymentBindings(ctx, tx, deploymentID)
		if err != nil {
			return err
		}
		ApplyProbePolicy(d.Adapters, s.consumer.Adapter, places)
		current, err := store.ListConsumerBindings(ctx, tx, dep.ConsumerID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(places, func(p store.DeploymentBinding) bool { return p.BindingID == bindingID })
		j := slices.IndexFunc(current, func(b store.Binding) bool { return b.ID == bindingID })
		if i < 0 && !scheduled || j < 0 {
			return store.ErrNotFound
		}
		if i < 0 {
			places, i = append(places, place), len(places)
		}
		unchanged = kind.EndpointFromTarget || slices.Equal(current[j].Endpoints, endpoints)
		out.Verified = matched && unchanged && ProbeCanSettle(dep) && (!scheduled || dep.State == StateSucceeded) && (dep.Stage == "bound" || dep.Stage == "verified") &&
			bound(places[i].State) && places[i].SupersededBy == ""
		if out.Verified && places[i].State != store.BindVerified {
			if err := store.SetDeploymentBindingState(ctx, tx, deploymentID, places[i].Key, store.BindVerified); err != nil {
				return err
			}
			places[i].State = store.BindVerified
		}
		if out.Verified && dep.Stage == "bound" && allPlacesProbed(places) {
			obs, err := store.ListObservations(ctx, tx, dep.ID)
			if err != nil {
				return err
			}
			now := d.Clock.Now()
			if LatestProbesMatch(places, obs, s.ver.Fingerprint, now.Add(-probeAge), now) {
				dep.Stage, dep.Verified, dep.Updated = "verified", now, now
				if dep.State == StateSucceeded && dep.FailureCode == propagationPending {
					dep.LastError, dep.Cause, dep.FailureCode, dep.FailureEvidence = "", "", "", nil
				}
				if err := store.UpdateDeployment(ctx, tx, dep); err != nil {
					return err
				}
				if err := d.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "deployment.verified", ObjectType: "deployment", ObjectID: deploymentID,
					Detail: map[string]any{"consumer": dep.ConsumerID, "version": dep.VersionID}}); err != nil {
					return err
				}
			}
		}
		out.Deployment, out.Place = dep, places[i]
		seen := make([]map[string]any, 0, len(out.Observations))
		for _, o := range out.Observations {
			seen = append(seen, map[string]any{"endpoint": net.JoinHostPort(o.Host, strconv.Itoa(o.Port)), "sni": o.SNI, "served": o.ServedLeafFP,
				"fingerprint_match": o.FingerprintMatch, "chain": o.ChainResult, "name_match": o.NameMatch, "error": o.Error})
		}
		return d.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "binding.probed", ObjectType: "binding", ObjectID: bindingID,
			Detail: map[string]any{"deployment": deploymentID, "expected": s.ver.Fingerprint, "verified": out.Verified, "endpoints": seen}})
	})
	if err != nil {
		return out, err
	}
	out.Version, out.Place.Endpoints = s.ver, endpoints
	switch {
	case !unchanged:
		out.Why = causes.Cause{Code: causes.BindingEndpointsChanged}
	case len(mismatch) > 0:
		out.Why = (&notServing{problems: mismatch}).Cause()
	case !out.Verified:
		out.Why = causes.Cause{Code: causes.BindingNotBound}
	}
	return out, d.SettleAlerts(ctx, deploymentID, true)
}

// SettleAlerts brings the alerts about what is served in step with the latest
// observation of every endpoint a delivery is now verified on. They are closed
// only when every place is bound and every endpoint was seen serving the
// version; with raise they are also opened for what was seen otherwise. A
// delivery that no longer owns any binding leaves them alone.
func (d *Deployer) SettleAlerts(ctx context.Context, deploymentID string, raise bool) error {
	return d.settleDelivery(ctx, deploymentID, raise, false)
}

func (d *Deployer) settleDelivery(ctx context.Context, deploymentID string, raise, finishing bool) error {
	// A scheduled probe can finish alongside a removal. Read current
	// membership and change alert state in the same transaction.
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		dep, err := store.GetDeployment(ctx, tx, deploymentID)
		if err != nil {
			return err
		}
		return d.settleLatest(ctx, tx, dep.ConsumerID, dep.CertificateID, deploymentID, raise, finishing)
	})
}

// BindingRemoved recomputes only the shared live checks. A historical
// delivery failure is a separate condition with its own recovery rules.
func (d *Deployer) BindingRemoved(ctx context.Context, tx *sql.Tx, consumer, certificate string) error {
	return d.settleLatest(ctx, tx, consumer, certificate, "", false, false)
}

type alertPlans struct {
	attempts map[string]string // current deployment ID by active binding
	states   map[string]string // deployment state by deployment ID
	ids      []string
	places   []store.DeploymentBinding
}

// CurrentAlertPlaces collects only places still current for their binding.
// Apply the adapter's probe policy before using their saved endpoints.
func CurrentAlertPlaces(ctx context.Context, q store.Querier, consumer, certificate string) ([]store.DeploymentBinding, error) {
	plans, err := currentAlertPlans(ctx, q, consumer, certificate)
	return plans.places, err
}

func currentAlertPlans(ctx context.Context, q store.Querier, consumer, certificate string) (alertPlans, error) {
	var plans alertPlans
	rows, err := q.QueryContext(ctx, `SELECT b.id,d.id,d.state FROM bindings b
		JOIN deployments d ON d.id=(`+store.LatestBindingAttemptSQL+`)
		WHERE b.consumer_id=? AND b.certificate_id=?`, ModeImport, consumer, certificate)
	if err != nil {
		return plans, err
	}
	defer rows.Close()
	plans.attempts = map[string]string{}
	plans.states = map[string]string{}
	for rows.Next() {
		var binding, id, state string
		if err := rows.Scan(&binding, &id, &state); err != nil {
			return plans, err
		}
		if _, ok := plans.states[id]; !ok && state != StateRolledBack && state != StateSuperseded {
			plans.ids = append(plans.ids, id)
		}
		plans.attempts[binding], plans.states[id] = id, state
	}
	if err := rows.Err(); err != nil || len(plans.ids) == 0 {
		return plans, err
	}
	places, err := store.DeploymentViewPlaces(ctx, q, plans.ids)
	if err != nil {
		return plans, err
	}
	plans.places = slices.DeleteFunc(places, func(p store.DeploymentBinding) bool {
		return p.SupersededBy != "" || plans.attempts[p.BindingID] != p.DeploymentID
	})
	return plans, nil
}

func (d *Deployer) settleLatest(ctx context.Context, tx *sql.Tx, consumer, certificate, deploymentID string, raise, finishing bool) error {
	plans, err := currentAlertPlans(ctx, tx, consumer, certificate)
	if err != nil {
		return err
	}
	removal := deploymentID == ""
	rollback := finishing && plans.states[deploymentID] == StateRolledBack
	canRead := func(id string) bool {
		state := plans.states[id]
		return ProbeCanSettle(store.Deployment{State: state}) || finishing && id == deploymentID && state == StateRunning
	}
	if !removal && !rollback && !canRead(deploymentID) {
		return nil
	}
	// No observation from a superseded, running or restored place may
	// resolve an alert on another service. An attempt without a plan
	// prevents an all-clear until its result is known.
	complete := true
	places := plans.places
	places = slices.DeleteFunc(places, func(p store.DeploymentBinding) bool { return !canRead(p.DeploymentID) })
	inPlan := make(map[string]bool, len(places))
	for _, p := range places {
		inPlan[p.BindingID] = true
	}
	for binding, id := range plans.attempts {
		if !inPlan[binding] && plans.states[id] != StateRolledBack && plans.states[id] != StateSuperseded {
			complete = false
			break
		}
	}
	// A retired probe address must not keep a shared alert open. Preserve
	// the saved plan for identifying old addresses in alert messages.
	var adapter string
	if err := tx.QueryRowContext(ctx, "SELECT adapter FROM consumers WHERE id=?", consumer).Scan(&adapter); err != nil {
		return err
	}
	observations, err := store.DeploymentViewObservations(ctx, tx, plans.ids)
	if err != nil {
		return err
	}
	// An address that an update took from the plan has left its observations.
	// Another alert on a place that was never probed must stay open.
	ignored := slices.ContainsFunc(places, func(p store.DeploymentBinding) bool {
		return d.Adapters.ReadBackOnly(adapter, p.Kind, p.Params) && (len(p.Endpoints) > 0 || slices.ContainsFunc(observations, func(o store.Observation) bool {
			return o.Purpose == "deploy" && o.BindingID == p.BindingID && o.DeploymentID == p.DeploymentID
		}))
	})
	var history []store.DeploymentBinding
	if removal {
		history, err = removedAlertPlaces(ctx, tx, consumer, certificate)
		if err != nil || len(history) == 0 && !ignored {
			return err
		}
		history = append(history, places...)
	}
	ApplyProbePolicy(d.Adapters, adapter, places)
	key := func(bindingID, host string, port int, sni string) string {
		return bindingID + "|" + net.JoinHostPort(host, strconv.Itoa(port)) + "|" + sni
	}
	latest := map[string]store.Observation{}
	for _, o := range observations { // oldest first
		if o.Purpose == "deploy" && plans.attempts[o.BindingID] == o.DeploymentID {
			latest[key(o.BindingID, o.Host, o.Port, o.SNI)] = o
		}
	}
	var wrong, chain, name []string
	for _, p := range places {
		if !bound(p.State) {
			complete = false
			continue
		}
		for _, ep := range p.Endpoints {
			o, ok := latest[key(p.BindingID, ep.Host, ep.Port, ep.SNI)]
			if !ok {
				complete = false
				continue
			}
			at := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
			switch {
			case o.Error != "":
				wrong = append(wrong, problem{Endpoint: at, Unobserved: o.Error}.String())
			case !o.FingerprintMatch:
				wrong = append(wrong, problem{Endpoint: at, Served: o.ServedLeafFP, Expected: o.Expected}.String())
			default:
				if o.ChainResult != tlsprobe.ChainOK {
					chain = append(chain, at+" "+chainWords(o.ChainResult))
				}
				if !o.NameMatch {
					expected := o.SNI
					if expected == "" {
						expected = o.Host
					}
					name = append(name, at+" serves a certificate that does not cover "+expected)
				}
			}
		}
	}
	// A restored listener can share an open alert with a different
	// delivery. Remove its old diagnostic without recording a new probe.
	if rollback && len(wrong) > 0 {
		history, err = store.ListDeploymentBindings(ctx, tx, deploymentID)
		if err != nil {
			return err
		}
	}
	for _, a := range []struct {
		condition string
		problems  []string
	}{{ConditionNotServing, wrong}, {ConditionChain, chain}, {ConditionName, name}} {
		if rollback && a.condition != ConditionNotServing {
			continue
		}
		condition := a.condition + certificate
		switch {
		case len(a.problems) > 0 && raise:
			err = d.Audit.RaiseAlert(ctx, tx, "consumer", consumer, condition, strings.Join(a.problems, "; "))
		case len(a.problems) > 0 && (removal || rollback):
			// Remove stale endpoints from the message without counting a new
			// probe or reopening a previously resolved alert.
			msg := strings.Join(a.problems, "; ")
			var previous string
			err = tx.QueryRowContext(ctx, `SELECT COALESCE((SELECT message FROM alerts WHERE object_type='consumer' AND object_id=? AND condition=? AND state='open'),'')`, consumer, condition).Scan(&previous)
			if err == nil && previous != msg && mentionsRemovedEndpoint(previous, history, places) {
				err = d.Audit.RaiseAlertEpisode(ctx, tx, "consumer", consumer, condition, msg, nil)
			}
		case len(a.problems) == 0 && len(wrong) == 0 && complete:
			reason := ""
			if removal {
				reason = "binding removed"
				if ignored {
					reason = "binding supports read-back only"
				}
			}
			err = d.Audit.CloseAlertWithReason(ctx, tx, "consumer", consumer, condition, reason)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// chainWords say what is wrong with a chain, after the address that serves it.
func chainWords(result string) string {
	switch result {
	case tlsprobe.ChainIncomplete:
		return "does not send its intermediate certificate"
	case tlsprobe.ChainUntrusted:
		return "serves a chain that does not lead to a trusted root"
	case tlsprobe.ChainExpired:
		return "serves a certificate that has expired"
	case tlsprobe.ChainNotYetValid:
		return "serves a certificate that is not valid yet"
	}
	return "serves a chain that could not be verified"
}

// A removed listener may belong to a different delivery than its peers.
// Look up its recorded addresses only during removal/startup reconciliation.
func removedAlertPlaces(ctx context.Context, tx *sql.Tx, consumer, certificate string) ([]store.DeploymentBinding, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT p.binding_id,json_extract(ep.value,'$.host'),json_extract(ep.value,'$.port')
		FROM deployments d JOIN deployment_bindings p ON p.deployment_id=d.id
		JOIN json_each(p.endpoints) ep ON ep.type='object'
		WHERE d.consumer_id=? AND d.certificate_id=? AND d.mode<>?
		AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.id=p.binding_id)
		AND NOT EXISTS (SELECT 1 FROM retired_deliveries r WHERE r.id=d.id)`, consumer, certificate, ModeImport)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var removed []store.DeploymentBinding
	for rows.Next() {
		var p store.DeploymentBinding
		var ep store.Endpoint
		if err := rows.Scan(&p.BindingID, &ep.Host, &ep.Port); err != nil {
			return nil, err
		}
		p.Endpoints = []store.Endpoint{ep}
		removed = append(removed, p)
	}
	return removed, rows.Err()
}

// Only rewrite lists that name a removed endpoint. A surviving service
// may have a more specific diagnostic, e.g. from parkConfiguredMismatch.
// Whether the alert stays open depends solely on observations above.
func mentionsRemovedEndpoint(message string, history, active []store.DeploymentBinding) bool {
	if message == "" {
		return false
	}
	retained := make(map[string]bool, len(active))
	for _, p := range active {
		retained[p.BindingID] = len(p.Endpoints) > 0
	}
	parts := strings.Split(message, "; ")
	for _, p := range history {
		if retained[p.BindingID] {
			continue
		}
		for _, ep := range p.Endpoints {
			at := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
			for _, part := range parts {
				if strings.HasPrefix(part, at+" ") || strings.HasPrefix(part, at+": ") {
					return true
				}
			}
		}
	}
	return false
}
