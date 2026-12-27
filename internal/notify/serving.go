package notify

import (
	"context"
	"maps"
	"net"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A consumer can have several deliveries. Name the one that supplied the
// primary result rather than assuming it was the last delivery to start.
func (s *Service) servingProblem(ctx context.Context, q store.Querier, consumer, certificate string) (cause.Cause, string, error) {
	places, err := deploy.CurrentAlertPlaces(ctx, q, consumer, certificate)
	if err != nil || len(places) == 0 {
		return cause.Cause{}, "", err
	}
	target, err := store.GetDeliveryConsumer(ctx, q, consumer)
	if err != nil {
		return cause.Cause{}, "", err
	}
	deploy.ApplyProbePolicy(s.Adapters, target.Adapter, places)
	problem, err := ReadServingCause(ctx, q, places)
	if binding := stringField(problem.Evidence, "bindingId"); binding != "" {
		for _, place := range places {
			if place.BindingID == binding {
				return problem, place.DeploymentID, nil
			}
		}
	}
	return problem, "", err
}

// ReadServingCause reads the checks of the active, probeable places only.
func ReadServingCause(ctx context.Context, q store.Querier, places []store.DeploymentBinding) (cause.Cause, error) {
	seen := map[string]bool{}
	var ids []string
	for _, p := range places {
		if !seen[p.DeploymentID] {
			seen[p.DeploymentID] = true
			ids = append(ids, p.DeploymentID)
		}
	}
	observations, err := store.DeploymentViewObservations(ctx, q, ids)
	if err != nil {
		return cause.Cause{}, err
	}
	return ServingCause(places, observations), nil
}

// ServingCause uses the most recent check of each named endpoint. No leaf
// means no comparison. Prefer an observed mismatch when both problems exist.
func ServingCause(places []store.DeploymentBinding, observations []store.Observation) cause.Cause {
	type target struct {
		deployment, binding string
		endpoint            store.Endpoint
	}
	latest := map[target]store.Observation{}
	for _, o := range observations {
		if o.Purpose == "deploy" {
			latest[target{o.DeploymentID, o.BindingID, store.Endpoint{Host: o.Host, Port: o.Port, SNI: o.SNI}}] = o
		}
	}
	var problems []map[string]any
	primary := -1
	for _, p := range places {
		for _, ep := range p.Endpoints {
			o, ok := latest[target{p.DeploymentID, p.BindingID, ep}]
			if !ok || (o.Error == "" && o.FingerprintMatch) {
				continue
			}
			var checked *string
			if !o.Checked.IsZero() {
				value := o.Checked.UTC().Format(time.RFC3339Nano)
				checked = &value
			}
			ev := map[string]any{"endpoint": net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)), "bindingId": p.BindingID, "checkedAt": checked}
			mismatch := o.Error == "" && o.ServedLeafFP != "" && o.Expected != "" && o.ServedLeafFP != o.Expected
			if mismatch {
				ev["servedFingerprint"], ev["expectedFingerprint"] = o.ServedLeafFP, o.Expected
			}
			problems = append(problems, ev)
			if mismatch && primary < 0 {
				primary = len(problems) - 1
			}
		}
	}
	if len(problems) == 0 {
		return cause.Cause{}
	}
	code := cause.EndpointNotObservable
	if primary >= 0 {
		code = cause.ServedOtherCertificate
		// The console shows the first endpoint in detail and lists the others.
		problems[0], problems[primary] = problems[primary], problems[0]
	}
	ev := maps.Clone(problems[0])
	ev["endpoints"] = problems
	return cause.Cause{Code: code, Evidence: ev}
}
