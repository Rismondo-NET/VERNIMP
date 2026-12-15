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

// A verified place records a past success. Before advancing the delivery,
// require a current deploy observation for every listener still in the plan.
// Chain and hostname are separate facts from the served fingerprint.
func latestProbesMatch(places []store.DeploymentBinding, observations []store.Observation, expected string, now time.Time) bool {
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
			o.Checked.Before(read) || o.Checked.After(now) || now.Sub(o.Checked) > 24*time.Hour {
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
// checked that there are some.
func (d *Deployer) ProbeBinding(ctx context.Context, actor, deploymentID, bindingID string, endpoints []store.Endpoint) (BindingProbe, error) {
	var out BindingProbe
	s, err := d.load(ctx, engine.Job{Params: map[string]string{ParamDeployment: deploymentID}})
	if err != nil {
		return out, err
	}
	i := slices.IndexFunc(s.places, func(p store.DeploymentBinding) bool { return p.BindingID == bindingID })
	if i < 0 {
		return out, remote.Errorf(remote.Conflict, "the delivery does not include the binding")
	}
	place := s.places[i]
	place.Endpoints = endpoints
	kind, _ := s.adapter.Manifest().BindingKind(place.Kind)

	// Side by side, so that the answer comes within one probe's time limit.
	results := make([]tlsprobe.Result, len(endpoints))
	var wg sync.WaitGroup
	for i, ep := range endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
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
		current, err := store.ListConsumerBindings(ctx, tx, dep.ConsumerID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(places, func(p store.DeploymentBinding) bool { return p.BindingID == bindingID })
		j := slices.IndexFunc(current, func(b store.Binding) bool { return b.ID == bindingID })
		if i < 0 || j < 0 {
			return store.ErrNotFound
		}
		unchanged = kind.EndpointFromTarget || slices.Equal(current[j].Endpoints, endpoints)
		out.Verified = matched && unchanged && ProbeCanSettle(dep) && (dep.Stage == "bound" || dep.Stage == "verified") &&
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
			if latestProbesMatch(places, obs, s.ver.Fingerprint, now) {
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
// delivery that is not the newest of its certificate to the consumer, or that a
// job is at work on, leaves them alone.
func (d *Deployer) SettleAlerts(ctx context.Context, deploymentID string, raise bool) error {
	// A scheduled probe can finish alongside a removal. Read current
	// membership and change alert state in the same transaction.
	return d.DB.Tx(ctx, func(tx *sql.Tx) error {
		dep, err := store.GetDeployment(ctx, tx, deploymentID)
		if err != nil {
			return err
		}
		return d.settleLatest(ctx, tx, dep.ConsumerID, dep.CertificateID, deploymentID, raise)
	})
}

// BindingRemoved recomputes only the shared live checks. A historical
// delivery failure is a separate condition with its own recovery rules.
func (d *Deployer) BindingRemoved(ctx context.Context, tx *sql.Tx, consumer, certificate string) error {
	return d.settleLatest(ctx, tx, consumer, certificate, "", false)
}

func (d *Deployer) settleLatest(ctx context.Context, tx *sql.Tx, consumer, certificate, deploymentID string, raise bool) error {
	all, err := store.ListDeployments(ctx, tx, consumer)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(all, func(o store.Deployment) bool {
		return !o.Retired && o.CertificateID == certificate && o.Mode != ModeImport
	})
	if i < 0 || deploymentID != "" && all[i].ID != deploymentID || !ProbeCanSettle(all[i]) {
		return nil
	}
	dep := all[i]
	history, err := store.ListDeploymentBindings(ctx, tx, dep.ID)
	if err != nil || len(history) == 0 {
		return err
	}
	places, err := store.ActivePlaces(ctx, tx, dep, history)
	removal := deploymentID == ""
	if err != nil || removal && len(places) == len(history) {
		return err
	}
	observations, err := store.ListObservations(ctx, tx, dep.ID)
	if err != nil {
		return err
	}
	ver, err := store.GetVersion(ctx, tx, dep.VersionID)
	if err != nil {
		return err
	}
	key := func(bindingID, host string, port int, sni string) string {
		return bindingID + "|" + net.JoinHostPort(host, strconv.Itoa(port)) + "|" + sni
	}
	latest := map[string]store.Observation{}
	for _, o := range observations { // oldest first
		if o.Purpose == "deploy" {
			latest[key(o.BindingID, o.Host, o.Port, o.SNI)] = o
		}
	}
	complete := true // when the final binding is gone there is nothing left to check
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
				wrong = append(wrong, problem{Endpoint: at, Served: o.ServedLeafFP, Expected: ver.Fingerprint}.String())
			default:
				if o.ChainResult != tlsprobe.ChainOK {
					chain = append(chain, at+": chain "+o.ChainResult)
				}
				if !o.NameMatch {
					expected := o.SNI
					if expected == "" {
						expected = o.Host
					}
					name = append(name, at+": the certificate does not cover "+expected)
				}
			}
		}
	}
	for _, a := range []struct {
		condition string
		problems  []string
	}{{ConditionNotServing, wrong}, {ConditionChain, chain}, {ConditionName, name}} {
		condition := a.condition + dep.CertificateID
		switch {
		case len(a.problems) > 0 && raise:
			err = d.Audit.RaiseAlert(ctx, tx, "consumer", dep.ConsumerID, condition, strings.Join(a.problems, "; "))
		case len(a.problems) > 0 && removal:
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
			}
			err = d.Audit.CloseAlertWithReason(ctx, tx, "consumer", dep.ConsumerID, condition, reason)
		}
		if err != nil {
			return err
		}
	}
	return nil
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
		retained[p.BindingID] = true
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
