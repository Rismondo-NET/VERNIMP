package hostagent

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// farmHost is the enrolled primary server of a farm. answer is what the agent
// reports for the read that asks about the other servers.
type farmHost struct {
	host       workerchan.Host
	restricted []string
	short      []string
	unenrolled []string
	answer     error
	ops        []workerchan.Operation
}

func (h *farmHost) Call(_ context.Context, _ string, op workerchan.Operation) (json.RawMessage, error) {
	h.ops = append(h.ops, op)
	if op.Kind == workerchan.ReadBinding && op.Fingerprint != "" && h.answer != nil {
		return nil, h.answer
	}
	return json.RawMessage(`{"fingerprint":""}`), nil
}

func (h *farmHost) OutboundHost(context.Context, string) (workerchan.Host, error) { return h.host, nil }

func (h *farmHost) FarmServers(_ context.Context, _ workerchan.Host, nodes []string) (workerchan.FarmServers, error) {
	return workerchan.FarmServers{ShortNamed: h.short, Unenrolled: h.unenrolled,
		Restricted: slices.DeleteFunc(slices.Clone(nodes), func(n string) bool { return !slices.Contains(h.restricted, n) })}, nil
}

func farm(nodes string) adapters.Binding {
	return adapters.Binding{Kind: workerchan.FederationBinding, Params: map[string]string{"nodes": nodes}}
}

func primaryHost() *farmHost {
	return &farmHost{host: workerchan.Host{ID: "wrk", Hostname: "fs1.example.test", State: "active", AgentVersion: "1.1.43",
		WindowsPayloadVersion: "1.1.43", AgentUpdateSupported: true, WindowsRoles: "adfs", WindowsRoleReport: "managed:adfs"}}
}

func TestFarmBindingNamesItsHostAndNoProtectedServer(t *testing.T) {
	t.Parallel()
	a, both := New(), farm("fs1.example.test,fs2.example.test")
	check := func(change func(*farmHost), b adapters.Binding) error {
		h := primaryHost()
		change(h)
		return a.CheckTargetBinding(t.Context(), adapters.Target{ConnectionID: "con", External: h}, b)
	}
	if err := check(func(*farmHost) {}, both); err != nil {
		t.Fatal(err)
	}
	if err := check(func(h *farmHost) { h.host.Hostname = "FS1.Example.Test" }, both); err != nil {
		t.Errorf("another case of the same name: %v", err)
	}
	wantParked(t, check(func(*farmHost) {}, farm("fs2.example.test,fs3.example.test")), cause.FederationHostMissing)
	wantParked(t, check(func(h *farmHost) { h.host.Hostname = "fs1" }, both), cause.FederationHostMissing)
	wantParked(t, check(func(h *farmHost) { h.host.WindowsPayloadVersion = "1.1.42" }, both), cause.ServiceTargetPayloadRequired)
	wantParked(t, check(func(h *farmHost) { h.host.WindowsRoles = "wap" }, both), "worker_role_consent_required")
	err := check(func(h *farmHost) { h.restricted = []string{"fs2.example.test"} }, both)
	wantParked(t, err, cause.FederationNodeRestricted)
	if !strings.Contains(err.Error(), "fs2.example.test") {
		t.Errorf("the refusal does not name the server: %v", err)
	}
	err = check(func(h *farmHost) { h.short = []string{"fs2"} }, both)
	wantParked(t, err, cause.FederationNodeShortName)
	if !strings.Contains(err.Error(), "complete DNS name") {
		t.Errorf("the refusal does not say how to go on: %v", err)
	}
	// A transport that cannot tell is no permission.
	h := &countingHost{hostname: "fs1.example.test"}
	if err := a.CheckTargetBinding(t.Context(), adapters.Target{ConnectionID: "con", External: h}, both); err == nil {
		t.Error("the farm was not checked, and the binding was accepted")
	}
	if a.BindingOverlap(both, farm("fs1.example.test")) == "" {
		t.Error("one farm per host")
	}
	wantParked(t, a.CheckPlaceKey(both, pki.ECDSAP256), cause.ServiceKeyType)
}

func TestFarmChangeWaitsForTheOtherServers(t *testing.T) {
	t.Parallel()
	fp := strings.Repeat("a", 64)
	reported := func(code string) error {
		return cause.With(remote.Errorf(remote.Unknown, "read"), code, map[string]any{"hostReason": code, "hostDetail": "fs2.example.test"})
	}
	bind := func(answer error, to string) (*farmHost, error) {
		h := primaryHost()
		h.answer = answer
		target, change := adapters.Target{ConnectionID: "con", External: h}, adapters.Change{From: strings.Repeat("b", 64), To: to}
		if err := New().CheckWrite(t.Context(), target, farm("fs1.example.test,fs2.example.test"), change); err != nil {
			return h, err
		}
		return h, New().Bind(t.Context(), target, farm("fs1.example.test,fs2.example.test"), change)
	}
	// A read that ran out of time is no answer about the farm.
	if h, err := bind(reported(cause.AgentLeaseExpired), fp); remote.KindOf(err) != remote.Unknown || len(h.ops) != 1 {
		t.Errorf("a read that ran out of time: %v, %v", h.ops, err)
	}
	for _, code := range []string{cause.FederationNodeNotReady, cause.FederationFarmUnreadable} {
		h, err := bind(reported(code), fp)
		waits, ok := remote.As(err)
		if !ok || waits.Kind != remote.Retryable || waits.RetryAfter < farmWait || cause.Of(err).Code != code || cause.Of(err).Evidence["hostDetail"] != "fs2.example.test" {
			t.Errorf("%s: %v", code, err)
		}
		if len(h.ops) != 1 {
			t.Errorf("%s: a change was sent: %v", code, h.ops)
		}
	}
	h, err := bind(reported("binding_adfs_farm_differs"), fp)
	wantParked(t, err, "binding_adfs_farm_differs")
	if len(h.ops) != 1 {
		t.Errorf("a change was sent: %v", h.ops)
	}
	if h, err = bind(nil, fp); err != nil || len(h.ops) != 2 || h.ops[1].Kind != workerchan.Bind {
		t.Errorf("a ready farm: %v, %v", h.ops, err)
	}
	// Nothing has to be ready on the other servers before a selection is cleared.
	if h, err = bind(nil, ""); err != nil || len(h.ops) != 1 {
		t.Errorf("a return to no certificate: %v, %v", h.ops, err)
	}
}

// A server can become protected while a delivery waits, and also after it. The
// change and the way back both stop before anything is sent.
func TestProtectedFarmServerIsNeitherChangedNorPutBack(t *testing.T) {
	t.Parallel()
	b, change := farm("fs1.example.test,fs2.example.test"), adapters.Change{From: strings.Repeat("b", 64), To: strings.Repeat("a", 64)}
	for name, protect := range map[string]func(*farmHost){
		cause.FederationNodeRestricted: func(h *farmHost) { h.restricted = []string{"fs2.example.test"} },
		cause.FederationNodeShortName:  func(h *farmHost) { h.short = []string{"fs2"} },
	} {
		h := primaryHost()
		protect(h)
		target := adapters.Target{ConnectionID: "con", External: h}
		wantParked(t, New().CheckWrite(t.Context(), target, b, change), name)
		wantParked(t, New().Bind(t.Context(), target, b, change), name)
		wantParked(t, New().Rollback(t.Context(), target, []adapters.Binding{b}, map[string]adapters.Change{b.Key(): change}), name)
		if len(h.ops) != 0 {
			t.Errorf("%s: %v was sent", name, h.ops)
		}
	}
}

// The primary server alone can have the new certificate already, after a change
// that reached only some servers. The agent then reports the farm and no
// certificate, and no reader takes that for a finished delivery.
func TestFarmIsNotCurrentWhileAServerIsBehindOrSilent(t *testing.T) {
	t.Parallel()
	both := []adapters.Binding{farm("fs1.example.test,fs2.example.test")}
	request := adapters.Request{Fingerprint: strings.Repeat("a", 64)}
	request.Bundle.Leaf = &x509.Certificate{DNSNames: []string{"sts.example.test"}}
	for _, tc := range []struct {
		code string
		kind remote.Kind
	}{
		{cause.FederationFarmUnreadable, remote.Retryable},
		{"binding_adfs_node_differs", remote.Unknown},
	} {
		target := adapters.Target{ConnectionID: "con", External: &silentFarm{farmHost: primaryHost(), answer: hostReport(tc.code)}}
		if p, err := New().Plan(t.Context(), target, request, both); remote.KindOf(err) != tc.kind || cause.Of(err).Code != tc.code || p.ObjectName != "" {
			t.Errorf("plan, %s: %+v, %v", tc.code, p, err)
		}
		st, err := New().ReadBack(t.Context(), target, "", both)
		if remote.KindOf(err) != tc.kind || cause.Of(err).Code != tc.code || st.Selects(both[0].Key(), request.Fingerprint) {
			t.Errorf("read-back, %s: %+v, %v", tc.code, st, err)
		}
		if waits, ok := remote.As(err); tc.kind == remote.Retryable && (!ok || waits.RetryAfter < farmWait) {
			t.Errorf("%s does not wait: %v", tc.code, err)
		}
	}
	// What only a person can change is not asked again and again.
	for _, code := range []string{"binding_adfs_mode_unclear", "binding_adfs_record_missing", "binding_adfs_farm_differs", "binding_adfs_not_primary"} {
		target := adapters.Target{ConnectionID: "con", External: &silentFarm{farmHost: primaryHost(), answer: hostReport(code)}}
		_, err := New().Plan(t.Context(), target, request, both)
		wantParked(t, err, code)
	}
}

// silentFarm fails every read of the farm with its answer.
type silentFarm struct {
	*farmHost
	answer error
}

func (h *silentFarm) Call(_ context.Context, _ string, op workerchan.Operation) (json.RawMessage, error) {
	h.ops = append(h.ops, op)
	return nil, h.answer
}

func TestFarmPreviewNamesEveryServer(t *testing.T) {
	t.Parallel()
	b := farm("fs1.example.test,fs2.example.test")
	p := adapters.Plan{Changes: []string{b.Key()}}
	if err := nameServiceEffects(t.Context(), nil, &p, workerchan.Host{}, nil, []adapters.Binding{b}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.Changes[1:], " "); !strings.Contains(got, "fs1.example.test, fs2.example.test") ||
		!strings.Contains(got, "service communications certificate changes too") ||
		!strings.Contains(got, "does not restart AD FS") || !strings.Contains(got, "event 358") || !strings.Contains(got, "not confirmed") || !strings.Contains(got, "Web Application Proxy needs") {
		t.Errorf("preview %q", p.Changes)
	}
}
