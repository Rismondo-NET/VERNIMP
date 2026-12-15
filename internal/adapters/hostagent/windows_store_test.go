package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// storeHost answers like a Windows agent: a fingerprint inventory reports the
// leaf only when it is the agent's own import with a matching key.
type storeHost struct {
	t        *testing.T
	host     workerchan.Host
	managed  map[string]bool
	selected map[string]string
	fail     error
	ops      []workerchan.Operation
	views    workerchan.InspectionView
}

func (h *storeHost) Call(_ context.Context, _ string, op workerchan.Operation) (json.RawMessage, error) {
	h.t.Helper()
	if err := op.Validate(); err != nil {
		h.t.Fatalf("an invalid operation reached the wire: %#v", op)
	}
	h.ops = append(h.ops, op)
	if h.fail != nil {
		return nil, h.fail
	}
	switch op.Kind {
	case workerchan.Inventory:
		r := workerchan.InventoryResult{Certificates: []workerchan.Installed{}, Bindings: []workerchan.Selection{}}
		if h.managed[op.Fingerprint] {
			r.Certificates = append(r.Certificates, workerchan.Installed{Fingerprint: op.Fingerprint, NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
		}
		for _, b := range op.Bindings {
			if fp := h.selected[b.Kind]; fp != "" && fp == op.Fingerprint && !h.managed[fp] {
				r.Certificates = append(r.Certificates, workerchan.Installed{Fingerprint: fp})
			}
			r.Bindings = append(r.Bindings, workerchan.Selection{Binding: b, Fingerprint: h.selected[b.Kind]})
		}
		return json.Marshal(r)
	case workerchan.ReadBinding:
		fp := h.selected[op.Binding.Kind]
		return json.Marshal(workerchan.ReadResult{Fingerprint: &fp})
	case workerchan.Bind:
		h.selected[op.Binding.Kind] = op.Fingerprint
		return json.RawMessage(`{}`), nil
	case workerchan.ImportPFX:
		h.managed[op.Fingerprint] = true
		return json.RawMessage(`{}`), nil
	}
	h.t.Fatalf("unexpected operation %#v", op)
	return nil, nil
}

func (h *storeHost) OutboundHost(context.Context, string) (workerchan.Host, error) {
	return h.host, nil
}
func (h *storeHost) Observations(context.Context, string) (workerchan.InspectionView, error) {
	return h.views, nil
}

func (h *storeHost) writes() []string {
	var kinds []string
	for _, op := range h.ops {
		if op.Kind == workerchan.Bind || op.Kind == workerchan.ImportPFX {
			kinds = append(kinds, op.Kind)
		}
	}
	return kinds
}

func newStoreHost(t *testing.T) (*storeHost, adapters.Target) {
	h := &storeHost{t: t, host: workerchan.Host{ID: "wrk", AgentVersion: "0.1.26"}, managed: map[string]bool{}, selected: map[string]string{}}
	return h, adapters.Target{ConnectionID: "connection", External: h}
}

var storeBinding = adapters.Binding{Kind: workerchan.WindowsStoreBinding, Params: map[string]string{}}

func TestWindowsStoreManifestAndSelector(t *testing.T) {
	t.Parallel()
	a := New()
	kind, ok := a.Manifest().BindingKind(workerchan.WindowsStoreBinding)
	if !ok || kind.AgentPlatform != "windows" || !kind.ReadBackOnly || !kind.CertificateStore || kind.EndpointOptional ||
		kind.EndpointFromTarget || kind.AffectsControlChannel || len(kind.Params) != 0 || len(kind.Options) != 0 {
		t.Fatalf("windows_store manifest: %#v", kind)
	}
	if err := a.CheckBinding(storeBinding); err != nil {
		t.Fatal(err)
	}
	if err := a.CheckBinding(adapters.Binding{Kind: workerchan.WindowsStoreBinding}); err != nil {
		t.Fatalf("store without a parameter map: %v", err)
	}
	for _, params := range []map[string]string{{"store": "Root"}, {"site": "Default Web Site"}, {"option.x": "y"}, {"certificate": "crt_a"}} {
		if a.CheckBinding(adapters.Binding{Kind: workerchan.WindowsStoreBinding, Params: params}) == nil {
			t.Fatalf("store accepted parameters %v", params)
		}
	}
	// Several certificates share the store and it shares no service place.
	iis := adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": ""}}
	for _, other := range []adapters.Binding{storeBinding, iis, {Kind: "rdgw", Params: map[string]string{}}} {
		if got := a.BindingOverlap(storeBinding, other); got != "" {
			t.Fatalf("store overlaps %s at %q", other.Kind, got)
		}
		if got := a.BindingOverlap(other, storeBinding); got != "" {
			t.Fatalf("%s overlaps store at %q", other.Kind, got)
		}
	}
}

func TestWindowsStoreTargetCheckFollowsTheHostPlatform(t *testing.T) {
	t.Parallel()
	h, target := newStoreHost(t)
	if err := New().CheckTargetBinding(t.Context(), target, storeBinding); err != nil {
		t.Fatalf("windows host: %v", err)
	}
	h.host.Linux = &linuxbinding.HostScope{}
	if err := New().CheckTargetBinding(t.Context(), target, storeBinding); remote.KindOf(err) != remote.Terminal {
		t.Fatalf("linux host: %v", err)
	}
	if len(h.ops) != 0 {
		t.Fatalf("a pairing check contacted the host: %v", h.ops)
	}
}

func TestWindowsStoreChecksOwnershipEvenWhenIISAlreadyUsesTheLeaf(t *testing.T) {
	t.Parallel()
	h, target := newStoreHost(t)
	fp := strings.Repeat("a", 64)
	iis := adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Default Web Site", "ip": "*", "port": "443", "hostname": ""}}
	h.selected[iis.Kind] = fp
	for _, managed := range []bool{false, true} {
		h.ops = nil
		h.managed[fp] = managed
		plan, err := New().Plan(t.Context(), target, adapters.Request{Fingerprint: fp}, []adapters.Binding{iis, storeBinding})
		if err != nil {
			t.Fatal(err)
		}
		if len(h.ops) != 2 || h.ops[1].Kind != workerchan.Inventory || h.ops[1].Fingerprint != fp || len(h.ops[1].Bindings) != 0 {
			t.Fatalf("expected a separate, targeted inventory: %#v", h.ops)
		}
		var want []string
		if !managed {
			want = []string{storeBinding.Key()}
		}
		if plan.ObjectExists != managed || !slices.Equal(plan.Changes, want) || !slices.Equal(plan.Places[0].Current, []string{fp}) {
			t.Fatalf("managed=%t: %#v", managed, plan)
		}
	}
}

func TestWindowsStoreDeliveryUsesImportAndTargetedInventory(t *testing.T) {
	t.Parallel()
	h, target := newStoreHost(t)
	a := New()
	fp := strings.Repeat("b", 64)
	rdp := adapters.Binding{Kind: "rdp_listener", Params: map[string]string{}}
	h.selected["rdp_listener"] = strings.Repeat("c", 64)
	req := adapters.Request{Fingerprint: fp}

	plan, err := a.Plan(t.Context(), target, req, []adapters.Binding{storeBinding, rdp})
	if err != nil {
		t.Fatal(err)
	}
	if len(h.ops) != 1 || h.ops[0].Kind != workerchan.Inventory || h.ops[0].Fingerprint != fp ||
		len(h.ops[0].Bindings) != 1 || h.ops[0].Bindings[0].Kind != "rdp_listener" {
		t.Fatalf("plan operations: %#v", h.ops)
	}
	if plan.ObjectExists || len(plan.Places) != 2 || !slices.Equal(plan.Changes, []string{storeBinding.Key(), rdp.Key()}) {
		t.Fatalf("plan: %#v", plan)
	}
	if store := plan.Places[0]; store.Key != storeBinding.Key() || len(store.Current) != 0 || store.Replaces != "" ||
		store.ReplacesFingerprint != "" || store.Endpoint != nil {
		t.Fatalf("store place: %#v", store)
	}

	// Before the import the store does not hold the leaf, and nothing is written for it.
	st, err := a.ReadBack(t.Context(), target, fp, []adapters.Binding{storeBinding})
	if err != nil || st.ObjectExists || st.Selects(storeBinding.Key(), fp) || st.EmptySelections[storeBinding.Key()] || st.Fingerprints[storeBinding.Key()] != "" {
		t.Fatalf("read-back before import: %#v, %v", st, err)
	}
	h.ops = nil
	err = a.Bind(t.Context(), target, storeBinding, adapters.Change{To: fp})
	if remote.KindOf(err) != remote.Retryable || len(h.writes()) != 0 {
		t.Fatalf("store bind before import: %v, writes %v", err, h.writes())
	}

	if err := a.Import(t.Context(), target, req, fp); err != nil {
		t.Fatal(err)
	}
	h.ops = nil
	st, err = a.ReadBack(t.Context(), target, fp, []adapters.Binding{storeBinding})
	if err != nil || !st.ObjectExists || !st.Selects(storeBinding.Key(), fp) || st.Fingerprints[storeBinding.Key()] != fp || st.EmptySelections[storeBinding.Key()] {
		t.Fatalf("read-back after import: %#v, %v", st, err)
	}
	for _, op := range h.ops {
		if op.Kind != workerchan.Inventory || op.Fingerprint != fp || len(op.Bindings) != 0 || op.Binding != nil {
			t.Fatalf("store read-back sent %#v", op)
		}
	}
	h.ops = nil
	if err := a.Bind(t.Context(), target, storeBinding, adapters.Change{To: fp}); err != nil || len(h.writes()) != 0 {
		t.Fatalf("store bind after import: %v, writes %v", err, h.writes())
	}

	// A second certificate in the same store leaves the first one where it is.
	second := strings.Repeat("d", 64)
	plan, err = a.Plan(t.Context(), target, adapters.Request{Fingerprint: second}, []adapters.Binding{storeBinding})
	if err != nil || plan.ObjectExists || plan.Places[0].Replaces != "" || len(plan.Places[0].Current) != 0 {
		t.Fatalf("second certificate plan: %#v, %v", plan, err)
	}
	if err := a.Import(t.Context(), target, adapters.Request{Fingerprint: second}, second); err != nil {
		t.Fatal(err)
	}
	for _, leaf := range []string{fp, second} {
		st, err := a.ReadBack(t.Context(), target, leaf, []adapters.Binding{storeBinding})
		if err != nil || !st.Selects(storeBinding.Key(), leaf) {
			t.Fatalf("store lost %s: %#v, %v", leaf, st, err)
		}
	}

	// A repeated plan after the import is not a change.
	plan, err = a.Plan(t.Context(), target, req, []adapters.Binding{storeBinding})
	if err != nil || !plan.ObjectExists || len(plan.Changes) != 0 || !slices.Equal(plan.Places[0].Current, []string{fp}) || plan.Places[0].Replaces != "" {
		t.Fatalf("plan after import: %#v, %v", plan, err)
	}
}

func TestWindowsStoreUnknownReadsAreNotSuccess(t *testing.T) {
	t.Parallel()
	h, target := newStoreHost(t)
	a := New()
	fp := strings.Repeat("e", 64)
	h.managed[fp] = true
	h.fail = remote.Errorf(remote.Unknown, "the lease expired before the report")
	st, err := a.ReadBack(t.Context(), target, fp, []adapters.Binding{storeBinding})
	if remote.KindOf(err) != remote.Unknown || st.Selects(storeBinding.Key(), fp) {
		t.Fatalf("read-back: %#v, %v", st, err)
	}
	if err := a.Bind(t.Context(), target, storeBinding, adapters.Change{To: fp}); remote.KindOf(err) != remote.Unknown {
		t.Fatalf("bind: %v", err)
	}
	if err := a.Bind(t.Context(), target, storeBinding, adapters.Change{}); remote.KindOf(err) != remote.Terminal {
		t.Fatalf("bind without a leaf: %v", err)
	}
	// A leaf that is installed with a key VERNIMP did not deliver is not reported by the agent.
	h.fail, h.managed[fp] = nil, false
	if st, err := a.ReadBack(t.Context(), target, fp, []adapters.Binding{storeBinding}); err != nil || st.Selects(storeBinding.Key(), fp) {
		t.Fatalf("foreign leaf: %#v, %v", st, err)
	}
	// Without a leaf name the store cannot say anything.
	h.ops = nil
	if st, err := a.ReadBack(t.Context(), target, "", []adapters.Binding{storeBinding}); err != nil || len(st.Bindings) != 0 || len(h.ops) != 0 {
		t.Fatalf("unnamed read-back: %#v, %v, %v", st, err, h.ops)
	}
}

func TestWindowsStoreRollbackRefusesWithoutWriting(t *testing.T) {
	t.Parallel()
	h, target := newStoreHost(t)
	rdp := adapters.Binding{Kind: "rdp_listener", Params: map[string]string{}}
	old, current := strings.Repeat("1", 64), strings.Repeat("2", 64)
	err := New().Rollback(t.Context(), target, []adapters.Binding{storeBinding}, map[string]adapters.Change{storeBinding.Key(): {From: current, To: old}})
	if remote.KindOf(err) != remote.Terminal || len(h.ops) != 0 {
		t.Fatalf("store rollback: %v, %v", err, h.ops)
	}
	// Other places of the same host still roll back normally.
	if err := New().Rollback(t.Context(), target, []adapters.Binding{rdp, storeBinding}, map[string]adapters.Change{rdp.Key(): {From: current, To: old}}); err != nil {
		t.Fatal(err)
	}
	if len(h.ops) != 1 || h.ops[0].Kind != workerchan.Bind || h.ops[0].Binding.Kind != "rdp_listener" || h.selected["rdp_listener"] != old {
		t.Fatalf("service rollback: %#v", h.ops)
	}
}

func TestWindowsStorePreviewNeedsNoBindingObservation(t *testing.T) {
	t.Parallel()
	h, target := newStoreHost(t)
	fp := strings.Repeat("f", 64)
	raw, _ := json.Marshal(workerchan.InventoryResult{Certificates: []workerchan.Installed{{Fingerprint: fp}}, Bindings: []workerchan.Selection{}})
	at := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	h.views = workerchan.InspectionView{Inventory: &workerchan.Observation{JobID: "inspect", ObservedAt: at, Result: raw}}
	plan, inv, observed, err := New().PreviewFromInspection(t.Context(), target, adapters.Request{Fingerprint: fp}, []adapters.Binding{storeBinding})
	if err != nil || !observed.Equal(at) || len(inv.Objects) != 1 {
		t.Fatalf("preview: %#v, %#v, %v", plan, inv, err)
	}
	// The inspection lists any leaf with a key, so the store stays a planned change.
	if len(plan.Places) != 1 || len(plan.Places[0].Current) != 0 || !slices.Equal(plan.Changes, []string{storeBinding.Key()}) {
		t.Fatalf("preview plan: %#v", plan)
	}
	if len(h.ops) != 0 {
		t.Fatalf("preview contacted the host: %v", h.ops)
	}
	h.views.Inventory = nil
	if _, _, _, err := New().PreviewFromInspection(t.Context(), target, adapters.Request{Fingerprint: fp}, []adapters.Binding{storeBinding}); !errors.Is(err, adapters.ErrPreviewNeedsInspection) {
		t.Fatalf("preview without inspection: %v", err)
	}
}
