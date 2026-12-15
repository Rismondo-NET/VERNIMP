package hostagent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

var (
	initServed = strings.Repeat("a", 64)
	initTarget = strings.Repeat("b", 64)
	initOther  = strings.Repeat("c", 64)
)

// initDC is an enrolled domain controller that answers explicit preflights
// from a script and records every operation.
type initDC struct {
	ops       []workerchan.Operation
	preflight workerchan.PreflightResult
	readErr   error
	writeErr  error
	version   string
}

func (h *initDC) Call(_ context.Context, _ string, op workerchan.Operation) (json.RawMessage, error) {
	h.ops = append(h.ops, op)
	switch op.Kind {
	case workerchan.PreflightBinding:
		if h.readErr != nil {
			return nil, h.readErr
		}
		raw, _ := json.Marshal(h.preflight)
		return raw, nil
	case workerchan.InitializeBinding:
		if h.writeErr != nil {
			return nil, h.writeErr
		}
		return json.RawMessage(`{}`), nil
	}
	return nil, remote.Errorf(remote.Terminal, "unexpected operation %s", op.Kind)
}

func (h *initDC) OutboundHost(context.Context, string) (workerchan.Host, error) {
	v := h.version
	if v == "" {
		v = "1.1.31"
	}
	return workerchan.Host{ID: "wh", Hostname: testDC, State: "active", AgentVersion: v, WindowsPayloadVersion: v}, nil
}

func (h *initDC) target() adapters.Target {
	return adapters.Target{ConnectionID: "con", External: h}
}

func pinnable(fp string, managed bool) *workerchan.LeafFacts {
	return &workerchan.LeafFacts{Fingerprint: fp, Present: true, HasKey: true, KeyUsable: true, NamesDC: true, ValidNow: true,
		Usage: workerchan.UsageServerAuth, Managed: managed}
}

// servedUnpinned: NTDS empty, port 636 serves a leaf Windows picked from the
// machine store on its own.
func servedUnpinned() workerchan.PreflightResult {
	served := pinnable(initServed, false)
	return workerchan.PreflightResult{
		Probe:   workerchan.LDAPSProbe{Outcome: workerchan.ProbeCertificate, Fingerprint: initServed},
		NTDS:    workerchan.NTDSStoreFacts{State: workerchan.StoreRead},
		Machine: workerchan.MachineStoreFacts{State: workerchan.StoreRead, Count: 1, Candidates: []workerchan.LeafFacts{*served}},
		Served:  served, Target: pinnable(initServed, false), Consent: true,
	}
}

// nothingServed: NTDS empty, the handshake closed without a certificate and
// nothing Windows could select; the target is not on the host yet.
func nothingServed() workerchan.PreflightResult {
	return workerchan.PreflightResult{
		Probe:   workerchan.LDAPSProbe{Outcome: workerchan.ProbeClosedWithoutCertificate},
		NTDS:    workerchan.NTDSStoreFacts{State: workerchan.StoreAbsent},
		Machine: workerchan.MachineStoreFacts{State: workerchan.StoreRead},
		Target:  &workerchan.LeafFacts{Fingerprint: initTarget}, Consent: true,
	}
}

// pinned: NTDS holds exactly fp and port 636 serves it.
func pinned(fp string) workerchan.PreflightResult {
	return workerchan.PreflightResult{
		Probe:   workerchan.LDAPSProbe{Outcome: workerchan.ProbeCertificate, Fingerprint: fp},
		NTDS:    workerchan.NTDSStoreFacts{State: workerchan.StoreRead, Count: 1, Entries: []workerchan.NTDSEntry{{Fingerprint: fp, HasKey: true}}},
		Machine: workerchan.MachineStoreFacts{State: workerchan.StoreRead},
		Served:  &workerchan.LeafFacts{Fingerprint: fp}, Target: &workerchan.LeafFacts{Fingerprint: initTarget}, Consent: true,
	}
}

var (
	adoptInit    = adapters.Initialization{Mode: adapters.InitializeAdoptServed, Baseline: initServed, Target: initServed}
	activateInit = adapters.Initialization{Mode: adapters.InitializeFirstActivation, Target: initTarget}
)

func leafFor(fp string, eku ...x509.ExtKeyUsage) adapters.Request {
	return adapters.Request{Fingerprint: fp, Bundle: pki.Bundle{Leaf: &x509.Certificate{DNSNames: []string{testDC}, ExtKeyUsage: eku}}}
}

func wantParked(t *testing.T, err error, code string) {
	t.Helper()
	var parked *engine.Parked
	if !errors.As(err, &parked) || parked.Code != code {
		t.Fatalf("got %v (%T), want parked %s", err, err, code)
	}
}

// What can never work is refused before the host is asked anything: another
// kind, an adoption of a version that is not the served leaf, an agent too
// old, a leaf without explicit server authentication or without the
// controller's exact name, a controller other than the enrolled one.
func TestCheckInitializationRefusesBeforeTheHostIsAsked(t *testing.T) {
	t.Parallel()
	a := New()
	serverAuth := x509.ExtKeyUsageServerAuth
	cases := []struct {
		name    string
		b       adapters.Binding
		req     adapters.Request
		init    adapters.Initialization
		version string
		code    string
	}{
		{"other kind", adapters.Binding{Kind: "rdgw", Params: map[string]string{}}, leafFor(initServed, serverAuth), adoptInit, "", cause.InitializeKindUnsupported},
		{"adopt another leaf", ldaps(testDC), leafFor(initTarget, serverAuth),
			adapters.Initialization{Mode: adapters.InitializeAdoptServed, Baseline: initServed, Target: initTarget}, "", cause.InitializeAdoptOtherLeaf},
		{"old agent", ldaps(testDC), leafFor(initServed, serverAuth), adoptInit, "1.1.30", cause.InitializeAgentUnsupported},
		{"no server auth EKU", ldaps(testDC), leafFor(initTarget), activateInit, "", cause.InitializeLeafUsage},
		{"client auth only", ldaps(testDC), leafFor(initTarget, x509.ExtKeyUsageClientAuth), activateInit, "", cause.InitializeLeafUsage},
		{"another controller", ldaps("dc02.corp.example"), leafFor(initTarget, serverAuth), activateInit, "", cause.LDAPSHostMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &initDC{version: tc.version}
			err := a.CheckInitialization(t.Context(), h.target(), tc.b, tc.req, tc.init)
			wantParked(t, err, tc.code)
			if len(h.ops) != 0 {
				t.Fatalf("the host was asked: %v", h.ops)
			}
		})
	}
	t.Run("leaf without the controller's name", func(t *testing.T) {
		h := &initDC{}
		req := leafFor(initTarget, serverAuth)
		req.Bundle.Leaf.DNSNames = []string{"*.corp.example"}
		wantParked(t, a.CheckInitialization(t.Context(), h.target(), ldaps(testDC), req, activateInit), cause.LDAPSCertificateName)
	})
	t.Run("eligible", func(t *testing.T) {
		h := &initDC{}
		if err := a.CheckInitialization(t.Context(), h.target(), ldaps(testDC), leafFor(initTarget, serverAuth), activateInit); err != nil {
			t.Fatal(err)
		}
		if err := a.CheckInitialization(t.Context(), h.target(), ldaps(testDC), leafFor(initServed, serverAuth), adoptInit); err != nil {
			t.Fatal(err)
		}
	})
}

// The fresh read is an explicit preflight with the approved target, and the
// rule of workerchan.Assess decides what it allows.
func TestReadInitializationAppliesTheAssessment(t *testing.T) {
	t.Parallel()
	a := New()
	pending := nothingServed()
	pending.Pending = &workerchan.PendingInitialization{Mode: adapters.InitializeFirstActivation, Fingerprint: initTarget, Phase: workerchan.PendingWritten}
	noConsent := servedUnpinned()
	noConsent.Consent = false
	noNTDSKey := pinned(initTarget)
	noNTDSKey.NTDS.Entries[0].HasKey = false
	probeUnknown := nothingServed()
	probeUnknown.Probe = workerchan.LDAPSProbe{Outcome: workerchan.ProbeUnknown}
	candidates := nothingServed()
	other := pinnable(initOther, false)
	candidates.Machine = workerchan.MachineStoreFacts{State: workerchan.StoreRead, Count: 1, Candidates: []workerchan.LeafFacts{*other}}
	managedTarget := nothingServed()
	managedTarget.Target = pinnable(initTarget, true)
	managedTarget.Machine = workerchan.MachineStoreFacts{State: workerchan.StoreRead, Count: 1, Candidates: []workerchan.LeafFacts{*pinnable(initTarget, true)}}

	for _, tc := range []struct {
		name    string
		p       workerchan.PreflightResult
		init    adapters.Initialization
		check   func(adapters.InitializationFacts) bool
		settled bool
	}{
		{"adopt", servedUnpinned(), adoptInit, func(f adapters.InitializationFacts) bool { return f.Matches(adoptInit) && !f.NeedsImport }, false},
		{"first activation needs import", nothingServed(), activateInit, func(f adapters.InitializationFacts) bool { return f.Matches(activateInit) && f.NeedsImport }, false},
		{"first activation imported", managedTarget, activateInit, func(f adapters.InitializationFacts) bool { return f.Matches(activateInit) && !f.NeedsImport }, false},
		{"done", pinned(initTarget), activateInit, func(f adapters.InitializationFacts) bool { return f.Done && f.Mode == "" }, false},
		{"matching leaf without NTDS key link", noNTDSKey, activateInit, func(f adapters.InitializationFacts) bool {
			return !f.Done && !f.NeedsImport && f.Mode == "" && f.Reason == cause.PreflightNTDSKeyMissing
		}, true},
		{"another selection", pinned(initOther), activateInit, func(f adapters.InitializationFacts) bool { return f.Reason == cause.InitializeAlreadySelected }, true},
		{"pending", pending, activateInit, func(f adapters.InitializationFacts) bool {
			return f.Pending && f.PendingPins == initTarget && f.PendingMode == adapters.InitializeFirstActivation && f.Reason == cause.InitializePending
		}, true},
		{"no consent", noConsent, adoptInit, func(f adapters.InitializationFacts) bool {
			return f.Mode == "" && f.Reason == cause.InitializeConsentRequired
		}, true},
		// A timeout or refused handshake is unknown, never "nothing served".
		{"probe unknown", probeUnknown, activateInit, func(f adapters.InitializationFacts) bool {
			return f.Mode == "" && f.Reason == workerchan.ReasonProbeUnavailable
		}, false},
		{"other candidates", candidates, activateInit, func(f adapters.InitializationFacts) bool {
			return f.Mode == "" && f.Reason == cause.PreflightCandidatesPresent
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &initDC{preflight: tc.p}
			f, err := a.ReadInitialization(t.Context(), h.target(), ldaps(testDC), tc.init)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(f) || f.Settled != tc.settled {
				t.Fatalf("facts %+v", f)
			}
			if len(h.ops) != 1 || h.ops[0].Kind != workerchan.PreflightBinding || h.ops[0].Fingerprint != tc.init.Target || h.ops[0].Previous != nil {
				t.Fatalf("operations %+v", h.ops)
			}
		})
	}
}

// A preflight the host refused for a reason a repeat cannot change parks; a
// stopped NTDS service or an unreadable store keeps the bounded retry.
func TestReadInitializationClassifiesRefusedReads(t *testing.T) {
	t.Parallel()
	a := New()
	for reason, settled := range map[string]bool{
		"binding_ldaps_initialize_pending": true, "binding_ldaps_store_ambiguous": true,
		"binding_ldaps_dc_unavailable": false, "binding_ldaps_store_unavailable": false, "binding_ldaps_probe_unavailable": false,
	} {
		t.Run(reason, func(t *testing.T) {
			h := &initDC{readErr: hostReport(reason)}
			_, err := a.ReadInitialization(t.Context(), h.target(), ldaps(testDC), activateInit)
			var parked *engine.Parked
			if settled != errors.As(err, &parked) || cause.Of(err).Code != reason {
				t.Fatalf("got %v (%T)", err, err)
			}
			if !settled && remote.KindOf(err) != remote.Retryable {
				t.Fatalf("kind %v", remote.KindOf(err))
			}
		})
	}
	plain := remote.Errorf(remote.Unknown, "the worker lease outcome is unknown")
	h := &initDC{readErr: plain}
	if _, err := a.ReadInitialization(t.Context(), h.target(), ldaps(testDC), activateInit); err != plain {
		t.Fatalf("an unreported read error became %v", err)
	}
}

// The write names its choice and fixes what it pins and what it replaces:
// the served leaf over itself when adopting, the target over nothing when
// activating.
func TestInitializeSendsExactlyTheApprovedWrite(t *testing.T) {
	t.Parallel()
	a := New()
	for _, tc := range []struct {
		init           adapters.Initialization
		pins, previous string
	}{
		{adoptInit, initServed, initServed},
		{activateInit, initTarget, ""},
	} {
		h := &initDC{}
		if err := a.Initialize(t.Context(), h.target(), ldaps(testDC), tc.init); err != nil {
			t.Fatal(err)
		}
		if len(h.ops) != 1 {
			t.Fatalf("ops %v", h.ops)
		}
		o := h.ops[0]
		if o.Kind != workerchan.InitializeBinding || o.Initialize != tc.init.Mode || o.Fingerprint != tc.pins || o.Previous == nil || *o.Previous != tc.previous ||
			o.Binding == nil || o.Binding.Kind != workerchan.LDAPSBinding || o.Binding.Params["dc_fqdn"] != testDC {
			t.Fatalf("operation %+v", o)
		}
		if err := o.Validate(); err != nil {
			t.Fatalf("the operation is not valid on the wire: %v", err)
		}
	}
	h := &initDC{}
	wantParked(t, a.Initialize(t.Context(), h.target(), adapters.Binding{Kind: "rdgw", Params: map[string]string{}}, activateInit), cause.InitializeKindUnsupported)
	if len(h.ops) != 0 {
		t.Fatalf("ops %v", h.ops)
	}
}

// The endpoint a first setup verifies comes from the place alone and is the
// one ordinary deliveries to the place verify.
func TestInitializationEndpointIsTheControllersLDAPSPort(t *testing.T) {
	t.Parallel()
	a := New()
	if e, ok := a.InitializationEndpoint(ldaps(testDC)); !ok || e != (adapters.Endpoint{Host: testDC, Port: 636, SNI: testDC}) {
		t.Fatalf("endpoint %+v %v", e, ok)
	}
	if _, ok := a.InitializationEndpoint(adapters.Binding{Kind: workerchan.LDAPSBinding, Params: map[string]string{}}); ok {
		t.Fatal("a place without a controller name has an endpoint")
	}
	if _, ok := a.InitializationEndpoint(adapters.Binding{Kind: "rdgw", Params: map[string]string{"dc_fqdn": testDC}}); ok {
		t.Fatal("another kind has a first-setup endpoint")
	}
}

// The console offers a first setup exactly where the manifest says, and the
// manifest says it for LDAPS only.
func TestManifestNamesTheKindsWithAFirstSetup(t *testing.T) {
	t.Parallel()
	a := New()
	for _, k := range a.Manifest().BindingKinds {
		b := adapters.Binding{Kind: k.Kind, Params: map[string]string{}}
		if k.Initialization != a.InitializationKind(b) || k.Initialization != (k.Kind == workerchan.LDAPSBinding) {
			t.Fatalf("kind %s: manifest %v, initializer %v", k.Kind, k.Initialization, a.InitializationKind(b))
		}
	}
}
