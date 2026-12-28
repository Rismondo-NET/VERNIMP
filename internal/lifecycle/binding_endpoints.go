package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Whether a binding is verified on the wire, and where, is the operator's
// choice, and it stays changeable after pairing.

const maxEndpoints = 8

// refusal is an error of the kind of err that carries the cause and says it.
func refusal(kind func(string, ...any) error, code string, evidence map[string]any) error {
	return causes.With(kind("%s", causes.Sentence(causes.Cause{Code: code, Evidence: evidence}, false)), code, evidence)
}

// placedBinding is a binding of the consumer, with what its kind allows.
func (s *Service) placedBinding(ctx context.Context, consumerID, bindingID string) (store.Consumer, store.Binding, adapters.BindingKind, error) {
	var b store.Binding
	var kind adapters.BindingKind
	consumer, err := store.GetConsumer(ctx, s.DB.SQL(), consumerID)
	if err != nil {
		return consumer, b, kind, err
	}
	if b, err = consumerBinding(ctx, s.DB.SQL(), consumer.ID, bindingID); err != nil {
		return consumer, b, kind, err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return consumer, b, kind, err
	}
	kind, ok := adapter.Manifest().KindAt(b.Kind, b.Params)
	if !ok {
		return consumer, b, kind, invalid("unknown binding kind %q", b.Kind)
	}
	return consumer, b, kind, nil
}

func consumerBinding(ctx context.Context, q store.Querier, consumerID, bindingID string) (store.Binding, error) {
	all, err := store.ListConsumerBindings(ctx, q, consumerID)
	if err != nil {
		return store.Binding{}, err
	}
	i := slices.IndexFunc(all, func(b store.Binding) bool { return b.ID == bindingID })
	if i < 0 {
		return store.Binding{}, store.ErrNotFound
	}
	return all[i], nil
}

// doSetBindingEndpoints replaces the endpoints of a binding. It writes nothing
// to the target. An address that was not among the checked ones is not verified
// until a probe has looked there; the scheduler does that next.
func (s *Service) doSetBindingEndpoints(ctx context.Context, actor, consumerID, bindingID string, endpoints []store.Endpoint, revision *string) error {
	consumer, b, kind, err := s.placedBinding(ctx, consumerID, bindingID)
	if err != nil {
		return err
	}
	if kind.EndpointFromTarget {
		return invalid("this binding takes its verification endpoint from the target, not from operator input")
	}
	if kind.ReadBackOnly && len(endpoints) != 0 {
		return refusal(invalid, causes.BindingReadBackOnly, nil)
	}
	if len(endpoints) > maxEndpoints {
		return invalid("at most %d endpoints can be named", maxEndpoints)
	}
	if len(endpoints) == 0 && (kind.AffectsControlChannel || !kind.EndpointOptional && !kind.ReadBackOnly) {
		return refusal(invalid, causes.BindingEndpointRequired, map[string]any{"kind": b.Kind, "controlChannel": kind.AffectsControlChannel})
	}
	if err := checkEndpointSyntax(endpoints); err != nil {
		return err
	}
	if err := s.checkEndpointAddresses(ctx, consumer, adapters.Binding{Kind: b.Kind, Params: b.Params}, endpoints); err != nil {
		return err
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := recheckTeamAuthorization(ctx, tx); err != nil {
			return err
		}
		before, err := consumerBinding(ctx, tx, consumer.ID, b.ID)
		if err != nil {
			return err
		}
		if revision != nil && *revision != deploy.BindingReview(before) {
			return store.ErrSettingsChanged
		}
		// A job that is running may have read the endpoints already.
		working, err := store.DeliveryAtWork(ctx, tx, consumer.ID, b.CertificateID)
		if err != nil {
			return err
		}
		if working {
			return conflictf("a delivery to this binding is being worked on right now; try again in a moment")
		}
		if err := store.SetBindingEndpoints(ctx, tx, b.ID, endpoints); err != nil {
			return err
		}
		adapter, err := s.Adapters.Get(consumer.Adapter)
		if err != nil {
			return err
		}
		if err := setDeliveryEndpoints(ctx, tx, before, endpoints, adapter.Manifest()); err != nil {
			return err
		}
		if !slices.Equal(before.Endpoints, endpoints) {
			if err := s.Audit.CloseAlert(ctx, tx, "consumer", consumer.ID, liveExpiring+b.ID); err != nil {
				return err
			}
		}
		list := func(e []store.Endpoint) []store.Endpoint { return append([]store.Endpoint{}, e...) }
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "binding.endpoints_changed", ObjectType: "binding", ObjectID: b.ID,
			Detail: map[string]any{"consumer": consumer.ID, "kind": b.Kind, "params": b.Params, "before": list(before.Endpoints), "after": list(endpoints)}})
	})
	if err != nil || len(endpoints) > 0 {
		return err
	}
	// An alert about an endpoint that is no longer verified has nothing left
	// that could close it.
	all, err := store.ListDeployments(ctx, s.DB.SQL(), consumer.ID)
	if err != nil {
		return err
	}
	dep, _, found, err := deploy.CurrentPlace(all, consumer.ID, b.CertificateID, b.ID, func(id string) ([]store.DeploymentBinding, error) {
		return store.ListDeploymentBindings(ctx, s.DB.SQL(), id)
	})
	if err != nil || !found {
		return err
	}
	return s.Deployer.SettleAlerts(ctx, dep.ID, false)
}

// checkEndpointAddresses refuses an endpoint that the probe would not be
// allowed to reach: it runs under the policy of the device the binding is on.
func (s *Service) checkEndpointAddresses(ctx context.Context, consumer store.Consumer, place adapters.Binding, endpoints []store.Endpoint) error {
	conn, err := store.GetConnectionProfile(ctx, s.DB.SQL(), consumer.ConnectionProfileID)
	if err != nil {
		return err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return err
	}
	setting := "device_allow_cidrs"
	switch conn.Environment {
	case store.EnvLab:
		setting = "lab_networks"
	case store.EnvStaging:
		setting = "staging_device_networks"
	}
	for _, e := range endpoints {
		evidence := map[string]any{"endpoint": net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), "setting": setting}
		policy, err := s.Deployer.BindingProbePolicy(conn, adapter, place, e)
		if err != nil {
			evidence["address"], evidence["detail"] = e.Host, err.Error()
			return refusal(invalid, causes.EndpointNotAllowed, evidence)
		}
		addrs, err := s.Guard.Resolve(ctx, e.Host)
		if err != nil {
			if s.Environments.Restricted() {
				evidence["reason"] = "tenant_name"
				return refusal(invalid, causes.EndpointNotAllowed, evidence)
			}
			evidence["reason"] = "unresolved"
			return refusal(invalid, causes.EndpointNotAllowed, evidence)
		}
		for _, a := range addrs {
			err := policy.Check(e.Host, a)
			if err == nil {
				continue
			}
			if s.Environments.Restricted() && errors.Is(err, netguard.ErrTenantNetwork) {
				// The administrator of a tenant does not learn where a name leads
				// in the networks of the provider or of another tenant.
				evidence["reason"] = "tenant"
				if _, literal := netip.ParseAddr(e.Host); literal != nil {
					evidence["reason"] = "tenant_name"
				} else if s.Environments.AgentsOnly(conn.Environment, a) {
					evidence["reason"] = "agents_only"
				}
				return refusal(invalid, causes.EndpointNotAllowed, evidence)
			}
			// A resolver can give an IPv4 address in its IPv6 form.
			a = a.Unmap()
			evidence["address"], evidence["detail"] = a.String(), policy.Check(e.Host, a).Error()
			if !s.Environments.Devices(conn.Environment).Allows(e.Host, a) {
				evidence["reason"] = "outside"
			}
			return refusal(invalid, causes.EndpointNotAllowed, evidence)
		}
	}
	return nil
}

// setDeliveryEndpoints brings the copies that later probes read in step: of the
// newest delivery that holds the binding, of the one a rollback would undo, and
// of any that a job is at work on or an operator has still to decide about.
// Older deliveries keep what they were verified on.
func setDeliveryEndpoints(ctx context.Context, tx *sql.Tx, b store.Binding, endpoints []store.Endpoint, manifest adapters.Manifest) error {
	all, err := store.ListDeployments(ctx, tx, b.ConsumerID)
	if err != nil {
		return err
	}
	current, target := false, false
	for _, d := range all { // newest first
		if d.Retired || d.CertificateID != b.CertificateID || d.Mode == deploy.ModeImport {
			continue
		}
		places, err := store.ListDeploymentBindings(ctx, tx, d.ID)
		if err != nil {
			return err
		}
		holds := slices.ContainsFunc(places, func(p store.DeploymentBinding) bool { return p.BindingID == b.ID })
		use := slices.Contains([]string{deploy.StatePending, deploy.StateRunning, deploy.StateRollingBack, deploy.StateNeedsAttention}, d.State)
		if holds && !current {
			current, use = true, true
		}
		if !target && d.JobID != "" && deploy.Restorable(manifest, d, places) {
			target, use = true, true
		}
		if !holds || !use {
			continue
		}
		if err := store.SetDeploymentBindingEndpoints(ctx, tx, d.ID, b.ID, endpoints, d.State == deploy.StateRolledBack); err != nil {
			return err
		}
	}
	return nil
}

// nameAddress brings a place and its saved name in step before a live check: a
// place from before names were saved, or one whose connection got an IP address
// since. A delivery that has begun keeps what it was planned with.
func (s *Service) nameAddress(ctx context.Context, b store.Binding, planned []store.Endpoint) ([]store.Endpoint, error) {
	if len(planned) != 1 {
		return planned, nil
	}
	out := planned
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		cert, err := store.GetCertificate(ctx, tx, b.CertificateID)
		if err != nil {
			return err
		}
		live, err := store.GetBinding(ctx, tx, b.ID)
		if err != nil {
			return err
		}
		ep := deploy.AddressEndpoint(planned[0], live.Endpoints, cert.Names)
		saved := deploy.SavedAddress(ep)
		if ep == planned[0] && slices.Equal(saved, live.Endpoints) {
			return nil
		}
		all, err := store.ListDeployments(ctx, tx, b.ConsumerID)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(all, func(d store.Deployment) bool {
			return d.CertificateID == b.CertificateID && slices.Contains([]string{deploy.StatePending, deploy.StateRunning, deploy.StateRollingBack}, d.State)
		}) {
			return nil
		}
		consumer, err := store.GetConsumer(ctx, tx, b.ConsumerID)
		if err != nil {
			return err
		}
		adapter, err := s.Adapters.Get(consumer.Adapter)
		if err != nil {
			return err
		}
		out = []store.Endpoint{ep}
		if err := setDeliveryEndpoints(ctx, tx, live, out, adapter.Manifest()); err != nil {
			return err
		}
		if !slices.Equal(saved, live.Endpoints) {
			if err := store.SetBindingEndpoints(ctx, tx, b.ID, saved); err != nil {
				return err
			}
		}
		// plan is what the delivery had: a report of a former team reads it, also
		// when only the plan changed.
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "binding.endpoints_changed", ObjectType: "binding", ObjectID: b.ID,
			Detail: map[string]any{"consumer": b.ConsumerID, "kind": b.Kind, "params": b.Params, "before": append([]store.Endpoint{}, live.Endpoints...), "after": append([]store.Endpoint{}, saved...),
				"plan": append([]store.Endpoint{}, planned...)}})
	})
	return out, err
}

// refreshEndpoints gives every place of a delivery the endpoints its binding has
// now, where the operator names them.
func (s *Service) refreshEndpoints(ctx context.Context, tx *sql.Tx, deploymentID string) error {
	dep, err := store.GetDeployment(ctx, tx, deploymentID)
	if err != nil {
		return err
	}
	consumer, err := store.GetConsumer(ctx, tx, dep.ConsumerID)
	if err != nil {
		return err
	}
	adapter, err := s.Adapters.Get(consumer.Adapter)
	if err != nil {
		return err
	}
	bindings, err := store.ListConsumerBindings(ctx, tx, consumer.ID)
	if err != nil {
		return err
	}
	for _, b := range bindings {
		if kind, ok := adapter.Manifest().KindAt(b.Kind, b.Params); !ok || kind.EndpointFromTarget || kind.ReadBackOnly {
			continue
		}
		if err := store.SetDeploymentBindingEndpoints(ctx, tx, dep.ID, b.ID, b.Endpoints, false); err != nil {
			return err
		}
	}
	return nil
}

// doProbeBinding probes what the binding's endpoints serve now.
func (s *Service) doProbeBinding(ctx context.Context, actor, consumerID, bindingID string) (deploy.BindingProbe, error) {
	return s.probeBinding(ctx, actor, consumerID, bindingID, "")
}

// A scheduled probe is scoped to the delivery picked by the due scan. It proves
// a delivery that succeeded and only records what is served after any other.
func (s *Service) probeBinding(ctx context.Context, actor, consumerID, bindingID, scheduledDeployment string) (deploy.BindingProbe, error) {
	var none deploy.BindingProbe
	consumer, b, kind, err := s.placedBinding(ctx, consumerID, bindingID)
	if err != nil {
		return none, err
	}
	if kind.ReadBackOnly {
		if scheduledDeployment != "" {
			return none, nil
		}
		return none, refusal(conflictf, causes.BindingReadBackOnly, nil)
	}
	noEndpoint := func() error {
		return refusal(conflictf, causes.BindingWithoutEndpoint, map[string]any{"binding": b.ID})
	}
	if !kind.EndpointFromTarget && len(b.Endpoints) == 0 {
		return none, noEndpoint()
	}
	all, err := store.ListDeployments(ctx, s.DB.SQL(), consumer.ID)
	if err != nil {
		return none, err
	}
	dep, place, found, err := deploy.CurrentPlace(all, consumer.ID, b.CertificateID, b.ID, func(id string) ([]store.DeploymentBinding, error) {
		return store.ListDeploymentBindings(ctx, s.DB.SQL(), id)
	})
	if err != nil {
		return none, err
	}
	if scheduledDeployment != "" {
		cert, err := store.GetCertificate(ctx, s.DB.SQL(), b.CertificateID)
		if err != nil || cert.Paused || consumer.Paused {
			return none, err
		}
		if !found { // a first delivery that stopped before its plan
			if dep, err = store.LatestBindingAttempt(ctx, s.DB.SQL(), b, deploy.ModeImport); err != nil {
				return none, err
			}
		}
		if dep.ID != scheduledDeployment {
			return none, nil
		}
	} else if !found {
		return none, refusal(conflictf, causes.BindingNotDelivered, map[string]any{"binding": b.ID})
	}
	endpoints := b.Endpoints
	if kind.EndpointFromTarget {
		if endpoints, err = s.nameAddress(ctx, b, place.Endpoints); err != nil {
			return none, err
		}
	}
	if len(endpoints) == 0 {
		return none, noEndpoint()
	}
	result, err := s.Deployer.ProbeBinding(ctx, actor, dep.ID, b, endpoints, scheduledDeployment != "")
	if err != nil || result.Why.Code == causes.BindingEndpointsChanged {
		return result, err
	}
	// A manual check can observe an expiring leaf even when the delivery
	// still needs attention. Leave active and rolled-back deliveries alone.
	if deploy.ProbeCanSettle(result.Deployment) && result.Place.SupersededBy == "" {
		return result, s.checkServedExpiry(ctx, result)
	}
	return result, nil
}
