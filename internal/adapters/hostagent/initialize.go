package hostagent

import (
	"context"
	"crypto/x509"
	"errors"
	"maps"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// The first setup of the local LDAPS binding of a domain controller, under the
// single-use approval of that first setup. The agent decides nothing the
// server did not approve: it is told the intent, the pinned leaf and what was
// selected before, and it applies the preflight rule to a fresh read again
// before it writes.

var _ adapters.BindingInitializer = (*Adapter)(nil)

// InitializationKind: the manifest says which kinds have a first setup (LDAPS
// so far).
func (a *Adapter) InitializationKind(b adapters.Binding) bool {
	k, ok := a.Manifest().BindingKind(b.Kind)
	return ok && k.Initialization
}

// InitializationEndpoint is the controller's LDAPS port under its own name,
// the endpoint ordinary deliveries to the place verify too.
func (a *Adapter) InitializationEndpoint(b adapters.Binding) (adapters.Endpoint, bool) {
	if !a.InitializationKind(b) {
		return adapters.Endpoint{}, false
	}
	return ldapsEndpoint(b)
}

// ldapsEndpoint is where an LDAPS place is verified.
func ldapsEndpoint(b adapters.Binding) (adapters.Endpoint, bool) {
	host := b.Params["dc_fqdn"]
	return adapters.Endpoint{Host: host, Port: 636, SNI: host}, host != ""
}

// CheckInitialization refuses, before anything is sent: a place that is not
// the enrolled controller's own, a leaf without the controller's exact name or
// without explicit server authentication, an adoption of anything but the
// served leaf, and an agent that does not run the first setup.
func (a *Adapter) CheckInitialization(ctx context.Context, t adapters.Target, b adapters.Binding, r adapters.Request, i adapters.Initialization) error {
	evidence := map[string]any{"binding": b.Key()}
	if !a.InitializationKind(b) {
		return refused(cause.InitializeKindUnsupported, evidence)
	}
	if r.Fingerprint == "" || r.Fingerprint != i.Target {
		return remote.Errorf(remote.Terminal, "the version is not the approved target of the first setup")
	}
	switch i.Mode {
	case adapters.InitializeAdoptServed:
		// Adopting pins what is served and nothing else: a version that is
		// another leaf would replace it unseen.
		if i.Baseline != i.Target {
			return refused(cause.InitializeAdoptOtherLeaf, map[string]any{"binding": b.Key(), "baseline": i.Baseline, "target": i.Target})
		}
	case adapters.InitializePinCurrent:
		if i.Baseline == "" || i.Baseline == i.Target {
			return remote.Errorf(remote.Terminal, "preparation needs the served certificate and a different intended version")
		}
	case adapters.InitializeFirstActivation:
		if i.Baseline != "" {
			return remote.Errorf(remote.Terminal, "a first activation replaces nothing")
		}
	default:
		return remote.Errorf(remote.Terminal, "unknown first-setup intent")
	}
	c, err := channel(t)
	if err != nil {
		return err
	}
	h, err := c.OutboundHost(ctx, t.ConnectionID)
	if err != nil {
		var parked *engine.Parked
		if errors.As(err, &parked) {
			return parked
		}
		return remote.Errorf(remote.Terminal, "the enrolled host is unavailable")
	}
	if !h.SupportsBindingInitialization() {
		return refused(cause.InitializeAgentUnsupported, evidence)
	}
	if err := a.CheckTargetBinding(ctx, t, b); err != nil {
		return err
	}
	if err := a.CheckPlaceNames(b, "", adapters.LeafNames(r.Bundle.Leaf)); err != nil {
		return err
	}
	if r.Bundle.Leaf == nil || !slices.Contains(r.Bundle.Leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return refused(cause.InitializeLeafUsage, evidence)
	}
	return nil
}

// ReadInitialization runs one explicit preflight of the place with the
// approved target and applies workerchan.Assess to it. It writes nothing. A
// read the agent could not complete, or a fact it could not observe, is never
// taken for "nothing is there".
func (*Adapter) ReadInitialization(ctx context.Context, t adapters.Target, b adapters.Binding, i adapters.Initialization) (adapters.InitializationFacts, error) {
	var f adapters.InitializationFacts
	p := selection(b)
	o := workerchan.Operation{Kind: workerchan.PreflightBinding, Binding: &p, Fingerprint: i.Target}
	c, err := channel(t)
	if err != nil {
		return f, err
	}
	raw, err := c.Call(ctx, t.ConnectionID, o)
	if err != nil {
		return f, initializationRead(err, b)
	}
	result, err := workerchan.ParsePreflightResult(string(raw), o)
	if err != nil {
		return f, remote.Errorf(remote.Terminal, "the worker preflight report is invalid")
	}
	return initializationFacts(result, b, i, f), nil
}

// initializationFacts maps one assessed preflight to what the job may do.
func initializationFacts(p workerchan.PreflightResult, b adapters.Binding, i adapters.Initialization, f adapters.InitializationFacts) adapters.InitializationFacts {
	assess := workerchan.Assess
	if i.Mode == adapters.InitializePinCurrent {
		assess = workerchan.AssessSetup
	}
	a := assess(p, i.Target)
	f.Evidence = map[string]any{"binding": b.Key(), "approved": i.Mode, "observed": a.State}
	if p.Pending != nil {
		f.Pending, f.PendingMode, f.PendingPins = true, p.Pending.Mode, p.Pending.Fingerprint
		if i.Mode == adapters.InitializePinCurrent && f.PendingMode == workerchan.InitializeAdoptServed {
			f.PendingMode = i.Mode
		}
		f.Reason, f.Settled = cause.InitializePending, true
		f.Evidence["pendingPhase"] = p.Pending.Phase
		return f
	}
	switch a.State {
	case workerchan.PreflightRotation:
		if a.Baseline == i.Pins() {
			f.Done = true
			return f
		}
		f.Reason, f.Settled = cause.InitializeAlreadySelected, true
		f.Evidence["selected"] = a.Baseline
		return f
	case workerchan.PreflightAdoptServed, workerchan.PreflightFirstActivation, workerchan.PreflightPinCurrent:
		f.Mode, f.Baseline, f.NeedsImport = a.State, a.Baseline, a.NeedsImport
		if !a.LocalConsent {
			// The agent asks for it again before it writes; nothing leaves for
			// the host, the key included, before the administrator agreed.
			f.Mode, f.Baseline, f.NeedsImport = "", "", false
			f.Reason, f.Settled = cause.InitializeConsentRequired, true
		}
		return f
	case workerchan.PreflightUnknown:
		// Not observed: it may pass on its own.
		f.Reason, f.Settled = a.Reason, false
		f.Evidence["reason"] = a.Reason
		return f
	}
	f.Reason, f.Settled = a.Reason, true
	if f.Reason == "" {
		f.Reason = cause.InitializeStateChanged
	}
	f.Evidence["reason"] = a.Reason
	return f
}

// initializationRead classifies a failed preflight read. Nothing was written,
// so nothing is reconciled: a reason the same read gives again until a person
// changes the host parks; every other reason waits for the bounded retry.
func initializationRead(err error, b adapters.Binding) error {
	why, reported := hostReadReport(err)
	if !reported {
		return err
	}
	evidence := maps.Clone(why.Evidence)
	evidence["binding"] = b.Key()
	if settledLDAPSRead(why.Code) {
		return &engine.Parked{Code: why.Code, Evidence: evidence, Reason: cause.Sentence(cause.Cause{Code: why.Code, Evidence: evidence}, false)}
	}
	return cause.With(remote.Errorf(remote.Retryable, "the worker could not complete the preflight of the binding"), why.Code, evidence)
}

// Initialize sends the one explicit initialize_binding of the approved intent:
// the pinned leaf over what was selected before ("" for a first activation).
// The agent records its intent before it writes and resumes or undoes exactly
// that intent when the same operation is sent again.
func (a *Adapter) Initialize(ctx context.Context, t adapters.Target, b adapters.Binding, i adapters.Initialization) error {
	if !a.InitializationKind(b) {
		return refused(cause.InitializeKindUnsupported, map[string]any{"binding": b.Key()})
	}
	p := selection(b)
	previous := i.Baseline
	mode := i.Mode
	if mode == adapters.InitializePinCurrent {
		mode = workerchan.InitializeAdoptServed
	}
	return call(ctx, t, workerchan.Operation{Kind: workerchan.InitializeBinding, Binding: &p, Fingerprint: i.Pins(), Previous: &previous, Initialize: mode}, nil)
}
