package f5

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/f5double"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func target(t *testing.T) (*Adapter, *f5double.Double, adapters.Target, adapters.Binding) {
	t.Helper()
	return targetPartition(t, f5double.Partition)
}

func targetPartition(t *testing.T, partition string) (*Adapter, *f5double.Double, adapters.Target, adapters.Binding) {
	t.Helper()
	clk := clock.Real()
	d := f5double.StartPartition(t, clk, partition)
	cert, err := netguard.DeviceTLS("127.0.0.1", []string{d.Pin}, "", clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	var guard netguard.Guard
	http := guard.Client(netguard.Policy{AllowLoopback: true, PrivateOnly: true}, netguard.Options{TLS: cert, DisableKeepAlives: true})
	b := adapters.Binding{Kind: KindClientSSL, Params: map[string]string{ParamProfile: "/" + partition + "/site"}}
	return New().(*Adapter), d, adapters.Target{BaseURL: d.URL, HTTP: http, Token: vault.SecretString(d.Credential), Now: clk.Now}, b
}

func TestF5RefusedAuthAndRateLimit(t *testing.T) {
	a, d, target, _ := target(t)
	d.SetFaults(f5double.Faults{RejectAuth: true})
	if _, err := a.Identity(t.Context(), target); remote.KindOf(err) != remote.Unauthorized {
		t.Fatalf("authentication result = %v", err)
	}
	r := f5double.NewDelivery(t, clock.Real())
	name, err := a.Stage(t.Context(), target, r)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(f5double.Faults{Busy: true})
	err = a.Import(t.Context(), target, r, name)
	e, ok := remote.As(err)
	if !ok || e.Kind != remote.RateLimited || e.RetryAfter <= 0 || d.Count("upload") != 0 {
		t.Fatalf("rate-limited operation was not classified or reached a write: %v", err)
	}
}

func TestF5BindingDisappearanceIsDrift(t *testing.T) {
	a, d, target, b := target(t)
	const name = "vn-0000000000000000000000000000000000000000000000000000000000000000"
	d.RemoveBinding()
	state, err := a.ReadBack(t.Context(), target, name, []adapters.Binding{b})
	if err != nil || len(state.Bindings[b.Key()]) != 0 {
		t.Fatalf("missing binding was reported selected: %+v, %v", state, err)
	}
	if err := a.Bind(t.Context(), target, b, adapters.Change{To: name}); remote.KindOf(err) != remote.Conflict {
		t.Fatalf("binding recreation was not refused: %v", err)
	}
}

func TestF5RefusesPlaceholderChassis(t *testing.T) {
	a, d, target, _ := target(t)
	d.SetFaults(f5double.Faults{NoIdentity: true})
	if id, err := a.Identity(t.Context(), target); id != "" || remote.KindOf(err) != remote.Conflict {
		t.Fatalf("identity accepted with a placeholder chassis: %q, %v", id, err)
	}
}

func TestF5InstallsCertificateBeforeKeyWithoutReadingUploads(t *testing.T) {
	a, d, target, _ := target(t)
	r := f5double.NewDelivery(t, clock.Real())
	name, err := a.Stage(t.Context(), target, r)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFaults(f5double.Faults{RejectKey: true})
	if err := a.Import(t.Context(), target, r, name); remote.KindOf(err) != remote.Terminal || d.Count("install:"+cryptoCert) != 1 || d.Count("upload-read") != 0 {
		t.Fatalf("certificate install must precede the rejected key, with no upload reads: %v", err)
	}
	d.SetFaults(f5double.Faults{})
	if err := a.Import(t.Context(), target, r, name); err != nil || d.Count("install") != 2 || d.Count("upload-read") != 0 || d.Count("overwrite") != 0 {
		t.Fatalf("import did not reconcile the installed certificate: %v", err)
	}
}

func TestF5KeepsAConflictingVersionedKey(t *testing.T) {
	a, d, target, _ := target(t)
	r := f5double.NewDelivery(t, clock.Real())
	name, err := a.Stage(t.Context(), target, r)
	if err != nil {
		t.Fatal(err)
	}
	d.SetFile(ref(f5double.Partition, name+".key"), f5double.NewDelivery(t, clock.Real()).Key.Reveal())
	if err := a.Import(t.Context(), target, r, name); remote.KindOf(err) != remote.Conflict || d.Count("overwrite") != 0 || d.Count("upload") != 1 || d.Count("install") != 1 {
		t.Fatalf("an existing mismatched BIG-IP key reached installation: %v", err)
	}
}

func TestF5ChecksThePreviousSelectionBeforeBind(t *testing.T) {
	a, d, target, b := target(t)
	r := f5double.NewDelivery(t, clock.Real())
	plan, err := a.Plan(t.Context(), target, r, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	change := adapters.Change{From: plan.Places[0].Replaces, To: plan.ObjectName}
	if err := a.Import(t.Context(), target, r, plan.ObjectName); err != nil {
		t.Fatal(err)
	}
	d.MoveCurrentFiles()
	if err := a.Bind(t.Context(), target, b, change); remote.KindOf(err) != remote.Conflict || d.Count("patch") != 0 {
		t.Fatalf("BIG-IP profile changed since preview but reached bind: %v", err)
	}
}

func TestF5RechecksInstalledObjectAfterUpload(t *testing.T) {
	a, d, target, _ := target(t)
	r := f5double.NewDelivery(t, clock.Real())
	d.SetFaults(f5double.Faults{ConcurrentInstall: true})
	if err := a.Import(t.Context(), target, r, "vn-"+r.Fingerprint); err != nil || d.Count("overwrite") != 0 || d.Count("install") != 1 {
		t.Fatalf("install did not reconcile the object created while uploading: %v", err)
	}
}

func TestF5InstallRequiresConfirmedObject(t *testing.T) {
	a, d, target, _ := target(t)
	r := f5double.NewDelivery(t, clock.Real())
	d.SetFaults(f5double.Faults{DiscardInstall: true})
	if err := a.Import(t.Context(), target, r, "vn-"+r.Fingerprint); err == nil || remote.KindOf(err) != remote.Unknown || d.Count("install") != 1 {
		t.Fatalf("BIG-IP accepted installation with no metadata: %v", err)
	}
}

func TestF5TransactionConflictIsRetryable(t *testing.T) {
	a, d, target, _ := target(t)
	r := f5double.NewDelivery(t, clock.Real())
	d.SetFaults(f5double.Faults{TransactionBusy: true})
	err := a.Import(t.Context(), target, r, "vn-"+r.Fingerprint)
	got, ok := remote.As(err)
	if !ok || got.Kind != remote.RateLimited || got.RetryAfter != time.Second || d.Count("install") != 0 {
		t.Fatalf("pending transaction conflict was not classified as temporary: %v", err)
	}
}

func TestF5ProfileChangesRequireReadBack(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	d.SetFaults(f5double.Faults{DiscardPatch: true})
	if err := a.Bind(t.Context(), target, b, change); err == nil || remote.KindOf(err) != remote.Unknown || d.Count("patch") != 1 {
		t.Fatalf("PATCH without a visible selection was accepted: %v", err)
	}
}

func TestF5RollbackRefusesExpiredCertificate(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	if err := a.Bind(t.Context(), target, b, change); err != nil {
		t.Fatal(err)
	}
	old, err := priorSelection(change.From, f5double.Partition)
	if err != nil {
		t.Fatal(err)
	}
	c, err := connect(target)
	if err != nil {
		t.Fatal(err)
	}
	cert, found, err := c.file(t.Context(), certRoot, old.Pair.Cert)
	if err != nil || !found {
		t.Fatalf("cannot read expiry: %v", err)
	}
	target.Now = func() time.Time { return time.Unix(cert.Expiry, 0) }
	if err := a.Rollback(t.Context(), target, []adapters.Binding{b}, map[string]adapters.Change{b.Key(): {From: change.To, To: change.From}}); remote.KindOf(err) != remote.Conflict || d.Count("patch") != 1 {
		t.Fatalf("rollback allowed an expired certificate: %v", err)
	}
}

func TestF5PreviewListsVirtualsAndWarnsForCommon(t *testing.T) {
	a, _, target, b := targetPartition(t, "Common")
	r := f5double.NewDelivery(t, clock.Real())
	plan, err := a.Plan(t.Context(), target, r, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	message := strings.Join(plan.Changes, " ")
	for _, text := range []string{"/Common/vip-east", "/Common/apps/vip-west", "shared Common partition", "other partitions may be missing", "uploads stay on the BIG-IP"} {
		if !strings.Contains(message, text) {
			t.Fatalf("preview omitted %q: %v", text, plan.Changes)
		}
	}
	if strings.Contains(message, "/Common/other") {
		t.Fatalf("unrelated virtual server listed: %v", plan.Changes)
	}
}

func TestF5RefusesInheritedChild(t *testing.T) {
	a, d, target, b, change := stagedDelivery(t)
	d.SetFaults(f5double.Faults{InheritedChildren: true})
	r := f5double.NewDelivery(t, clock.Real())
	_, planErr := a.Plan(t.Context(), target, r, []adapters.Binding{b})
	bindErr := a.Bind(t.Context(), target, b, change)
	for _, err := range []error{planErr, bindErr} {
		if remote.KindOf(err) != remote.Conflict || !strings.Contains(err.Error(), "/Tenant/child") || strings.Contains(err.Error(), "/Tenant/overrides") {
			t.Fatalf("expected the affected child profile in the refusal: %v", err)
		}
	}
	if d.Count("patch") != 0 {
		t.Fatal("BIG-IP PATCH proceeded with an affected child")
	}
}

func stagedDelivery(t *testing.T) (*Adapter, *f5double.Double, adapters.Target, adapters.Binding, adapters.Change) {
	t.Helper()
	a, d, target, b := target(t)
	r := f5double.NewDelivery(t, clock.Real())
	plan, err := a.Plan(t.Context(), target, r, []adapters.Binding{b})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Import(t.Context(), target, r, plan.ObjectName); err != nil {
		t.Fatal(err)
	}
	return a, d, target, b, adapters.Change{From: plan.Places[0].Replaces, To: plan.ObjectName}
}

func TestF5PlansWithEmptyVirtualCollections(t *testing.T) {
	for name, fault := range map[string]f5double.Faults{
		"omitted items": {OmitVirtualItems: true}, "empty items": {EmptyVirtuals: true},
	} {
		t.Run(name, func(t *testing.T) {
			a, d, target, b := target(t)
			d.SetFaults(fault)
			r := f5double.NewDelivery(t, clock.Real())
			plan, err := a.Plan(t.Context(), target, r, []adapters.Binding{b})
			if err != nil || !strings.Contains(strings.Join(plan.Changes, " "), "No virtual servers") {
				t.Fatalf("preview did not report an empty virtual server inventory: %v, %v", plan.Changes, err)
			}
		})
	}
}

func TestF5PreviewReportsIncompleteVirtualProfiles(t *testing.T) {
	a, d, target, b := target(t)
	d.SetFaults(f5double.Faults{IncompleteVirtualProfiles: true})
	r := f5double.NewDelivery(t, clock.Real())
	_, err := a.Plan(t.Context(), target, r, []adapters.Binding{b})
	if remote.KindOf(err) != remote.Retryable || !strings.Contains(err.Error(), "incomplete") ||
		!strings.Contains(err.Error(), "/Tenant/vip-east") {
		t.Fatalf("preview did not identify an incomplete virtual server profile list: %v", err)
	}
}

func TestF5SaysThatAProfileIsMissing(t *testing.T) {
	a, _, target, b := target(t)
	b.Params = map[string]string{ParamProfile: "/" + f5double.Partition + "/gone"}
	_, err := a.Plan(t.Context(), target, f5double.NewDelivery(t, clock.Real()), []adapters.Binding{b})
	if e, ok := remote.As(err); !ok || !e.Missing {
		t.Fatalf("a place the device does not have: %v", err)
	}
}
