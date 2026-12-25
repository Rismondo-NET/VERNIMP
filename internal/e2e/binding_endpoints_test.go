package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

// ---- helpers ----

func endpointsPath(consumerID, bindingID string) string {
	return "/api/v1/consumers/" + consumerID + "/bindings/" + bindingID + "/endpoints"
}

func probePath(consumerID, bindingID string) string {
	return "/api/v1/consumers/" + consumerID + "/bindings/" + bindingID + "/probe"
}

func (w *world) endpointList(eps ...endpoint) map[string]any {
	list := []map[string]any{}
	for _, e := range eps {
		list = append(list, map[string]any{"host": w.dev.Host, "port": e.port, "sni": e.sni})
	}
	return map[string]any{"endpoints": list}
}

func (w *world) setEndpoints(bindingID string, eps ...endpoint) {
	w.t.Helper()
	w.admin().must(204, "PUT", endpointsPath(w.consumerID, bindingID), w.endpointList(eps...))
}

func (w *world) probeBinding(bindingID string) map[string]any {
	w.t.Helper()
	return w.admin().must(200, "POST", probePath(w.consumerID, bindingID), nil)
}

func (w *world) bindingView(consumerID, bindingID string) map[string]any {
	w.t.Helper()
	for _, b := range objects(w.get("/api/v1/consumers/" + consumerID)["bindings"]) {
		if b["id"] == bindingID {
			return b
		}
	}
	w.t.Fatalf("no binding %s", bindingID)
	return nil
}

// endpointChanges are the audit rows of changed endpoints, oldest first.
func (w *world) endpointChanges() []map[string]any {
	w.t.Helper()
	var out []map[string]any
	for _, e := range objects(w.get("/api/v1/audit")["entries"]) {
		if e["action"] == "binding.endpoints_changed" {
			out = append(out, e)
		}
	}
	slices.Reverse(out)
	return out
}

func (w *world) jobCount() int {
	w.t.Helper()
	jobs, err := w.app.Engine.Jobs(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	return len(jobs)
}

// closedPort is a loopback port nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func (w *world) authOnly(eps ...endpoint) string {
	w.t.Helper()
	w.configure(options{noBinding: true})
	return w.bindKind(fortios.KindAuthCert, nil, eps)
}

// ---- changing and removing a probe ----

func TestAProbeIsRemovedAndAddedAgainAfterPairing(t *testing.T) {
	w := newWorld(t)
	portal := endpoint{w.dev.AuthPort, "auth.lab.example.test"}
	binding := w.authOnly(portal)
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.bindingView(w.consumerID, binding), "verification", "probe")
	calls, jobs := len(w.dev.CallsList()), w.jobCount()

	w.setEndpoints(binding)
	view := w.bindingView(w.consumerID, binding)
	w.expect(view, "verification", "none")
	if got := objects(view["endpoints"]); len(got) != 0 {
		t.Errorf("endpoints after removal: %v", got)
	}
	// What was recorded stays recorded.
	dep := w.deployment()
	w.expect(dep, "stage", "verified")
	w.expect(w.places(dep)[fortios.KindAuthCert], "state", "verified")
	w.expect(w.places(dep)[fortios.KindAuthCert], "verifiable", false)
	status, out := w.admin().do("POST", probePath(w.consumerID, binding), nil, nil)
	if status != 409 {
		t.Fatalf("a probe without an endpoint: %d %v", status, out)
	}
	w.expectCause(out["cause"], "binding_has_no_endpoint", "warning")

	changed := endpoint{w.dev.AuthPort, "portal.lab.example.test"}
	w.setEndpoints(binding, changed)
	view = w.bindingView(w.consumerID, binding)
	w.expect(view, "verification", "probe")
	if got := objects(view["endpoints"]); len(got) != 1 || got[0]["sni"] != "portal.lab.example.test" || got[0]["fingerprintMatch"] != nil || got[0]["checkedAt"] != nil {
		t.Errorf("a new endpoint has not been looked at yet: %v", got)
	}
	got := w.probeBinding(binding)
	w.expect(got, "verified", true)
	w.expect(got, "state", "verified")
	w.expect(got, "versionFingerprint", w.fingerprint())
	w.expect(got, "versionNumber", float64(1))
	w.expect(got, "cause", nil)
	seen := objects(got["endpoints"])
	if len(seen) != 1 {
		t.Fatalf("probe: %v", got)
	}
	w.expect(seen[0], "fingerprintMatch", true)
	w.expect(seen[0], "chainResult", "trusted")
	w.expect(seen[0], "nameMatch", true)
	w.expect(objects(w.bindingView(w.consumerID, binding)["endpoints"])[0], "fingerprintMatch", true)

	if len(w.dev.CallsList()) != calls || w.jobCount() != jobs {
		t.Errorf("changing or probing endpoints reached the target or started a job: %v", w.dev.CallsList()[calls:])
	}

	rows := w.endpointChanges()
	if len(rows) != 2 {
		t.Fatalf("audit rows: %v", rows)
	}
	for i, want := range []struct{ before, after string }{{"auth.lab.example.test", ""}, {"", "portal.lab.example.test"}} {
		row := rows[i]
		w.expect(row, "actor", "admin")
		w.expect(row, "objectType", "binding")
		w.expect(row, "objectId", binding)
		detail, _ := row["detail"].(map[string]any)
		w.expect(detail, "consumer", w.consumerID)
		w.expect(detail, "kind", fortios.KindAuthCert)
		for field, sni := range map[string]string{"before": want.before, "after": want.after} {
			list, ok := detail[field].([]any)
			switch {
			case !ok:
				t.Errorf("row %d: %s is not a list: %v", i, field, detail)
			case sni == "" && len(list) != 0:
				t.Errorf("row %d: %s = %v, want empty", i, field, list)
			case sni != "" && (len(list) != 1 || list[0].(map[string]any)["sni"] != sni || list[0].(map[string]any)["port"] != float64(w.dev.AuthPort)):
				t.Errorf("row %d: %s = %v", i, field, list)
			}
		}
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

// The endpoint cannot be reached, the delivery is rolled back, the operator
// removes the probe and retries: the delivery ends at "bound".
func TestRetryOfARolledBackDeliveryUsesTheEndpointsOfNow(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{closedPort(t), "auth.lab.example.test"})
	w.issue()
	w.drive()
	dep := w.deployment()
	// The rollback's own probe cannot reach the endpoint either.
	w.expect(dep, "state", "needs_attention")

	w.setEndpoints(binding)
	var rollback string
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["kind"] == "rollback" {
			rollback = j["id"].(string)
		}
	}
	w.admin().must(202, "POST", "/api/v1/jobs/"+rollback+"/retry", nil)
	w.drive()
	dep = w.deployment()
	w.expect(dep, "state", "rolled_back")
	w.expect(w.places(dep)[fortios.KindAuthCert], "restoredUnverified", true)

	// Naming an endpoint now must not turn a restore nobody probed into a
	// proved one.
	w.setEndpoints(binding, endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.expect(w.places(w.deployment())[fortios.KindAuthCert], "restoredUnverified", true)

	w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	w.drive()
	dep = w.deployment()
	w.expect(dep, "state", "succeeded")
	w.expect(dep, "stage", "verified")
	w.expect(w.endpointOn(dep, w.dev.AuthPort), "fingerprintMatch", true)
}

func TestRemovingAnUnreachableProbeLetsTheParkedDeliveryFinishAtBound(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{closedPort(t), "auth.lab.example.test"})
	w.setPolicy(false)
	w.issue()
	w.drive()
	dep := w.deployment()
	if dep["state"] == "succeeded" {
		t.Fatalf("delivered although the endpoint cannot be reached: %v", dep)
	}
	if got := w.openAlerts(); !slices.Contains(got, "not_serving") {
		t.Fatalf("open alerts: %v", got)
	}
	w.setEndpoints(binding)
	w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	w.drive()
	dep = w.deployment()
	w.expect(dep, "state", "succeeded")
	w.expect(dep, "stage", "bound")
	w.expect(w.places(dep)[fortios.KindAuthCert], "state", "bound")
	if got := w.openAlerts(); slices.Contains(got, "not_serving") || slices.Contains(got, "deploy_failed") {
		t.Errorf("open alerts: %v", got)
	}
}

// A corrected endpoint verifies the binding on probe only once the delivery has
// reached bound; before that the observation is recorded and no more.
func TestAProbeDoesNotVerifyADeliveryThatHasNotReachedBound(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{closedPort(t), "auth.lab.example.test"})
	w.setPolicy(false)
	w.issue()
	w.drive()
	w.setEndpoints(binding, endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	got := w.probeBinding(binding)
	w.expect(got, "verified", false)
	w.expect(got, "state", "bound")
	w.expectCause(got["cause"], "binding_not_bound", "warning")
	w.expect(objects(got["endpoints"])[0], "fingerprintMatch", true)
	w.expect(w.places(w.deployment())[fortios.KindAuthCert], "state", "bound")

	// The retry verifies it the ordinary way.
	w.admin().must(202, "POST", "/api/v1/deployments/"+w.deployment()["id"].(string)+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

// The rollback of a delivery probes the endpoints the operator names now.
func TestARollbackProbesTheChangedEndpoint(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.deployedTwice()
	older := objects(w.get("/api/v1/deployments")["deployments"])[1]
	w.setEndpoints(binding, endpoint{w.dev.AuthPort, "portal.lab.example.test"})
	// A superseded delivery keeps what it was verified on.
	kept := w.get("/api/v1/deployments/" + older["id"].(string))
	if got := objects(kept["endpoints"]); len(got) != 1 || got[0]["sni"] != "auth.lab.example.test" || got[0]["fingerprintMatch"] != true {
		t.Errorf("the older delivery's endpoints: %v", got)
	}
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": binding})
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	back := objects(dep["rollbackEndpoints"])
	if len(back) != 1 || back[0]["sni"] != "portal.lab.example.test" || back[0]["fingerprintMatch"] != true {
		t.Errorf("rollback probes: %v", back)
	}
}

// ---- the probe on demand ----

// A probe that sees another certificate records it and alerts. It verifies
// nothing, and starts no rollback although the policy has rollbacks on.
func TestAProbeThatSeesAnotherCertificateAlertsAndChangesNothing(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	calls, jobs := len(w.dev.CallsList()), w.jobCount()
	_, auth, _, _ := w.dev.Selected()

	got := w.probeBinding(binding)
	w.expect(got, "verified", false)
	ev := w.expectCause(got["cause"], "served_other_certificate", "warning")
	if ev["expectedFingerprint"] != w.fingerprint() || ev["servedFingerprint"] == w.fingerprint() {
		t.Errorf("evidence: %v", ev)
	}
	w.expect(objects(got["endpoints"])[0], "fingerprintMatch", false)
	if got := w.openAlerts(); !slices.Contains(got, "not_serving") {
		t.Errorf("open alerts: %v", got)
	}
	// No job, so no rollback and no reissue, and the target was not called.
	w.drive()
	if n := w.jobCount(); n != jobs {
		t.Errorf("a probe started %d jobs\n%s", n-jobs, w.jobs())
	}
	if len(w.dev.CallsList()) != calls {
		t.Errorf("a probe called the target: %v", w.dev.CallsList()[calls:])
	}
	if _, now, _, _ := w.dev.Selected(); now != auth {
		t.Errorf("selection changed from %s to %s", auth, now)
	}
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	w.expect(w.places(dep)[fortios.KindAuthCert], "state", "verified")

	w.dev.SetFaults(fortiosdouble.Faults{})
	w.expect(w.probeBinding(binding), "verified", true)
	if got := w.openAlerts(); slices.Contains(got, "not_serving") {
		t.Errorf("the alert stays open: %v", got)
	}
}

func TestAProbeVerifiesABindingThatWasDeliveredWithoutOne(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	auth := w.bindKind(fortios.KindAuthCert, nil, nil)
	w.bindKind(fortios.KindInspectionCert, map[string]string{fortios.ParamEntry: fortiosdouble.InspectionEntry}, nil)
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "bound")
	w.expect(w.bindingView(w.consumerID, auth), "verification", "none")

	w.setEndpoints(auth, endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.expect(w.probeBinding(auth), "verified", true)
	dep := w.deployment()
	w.expect(w.places(dep)[fortios.KindAuthCert], "state", "verified")
	// The other place is still not probed, so the delivery is not verified.
	w.expect(dep, "stage", "bound")
	w.expect(w.get("/api/v1/certificates/"+w.certID), "verifiedBindings", float64(1))
}

func TestAProbeThatVerifiesTheLastPlaceVerifiesTheDelivery(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly()
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "bound")
	w.setEndpoints(binding, endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.expect(w.probeBinding(binding), "verified", true)
	dep := w.deployment()
	w.expect(dep, "stage", "verified")
	if dep["verifiedAt"] == nil {
		t.Errorf("verifiedAt is not recorded: %v", dep)
	}
	w.expect(w.get("/api/v1/certificates/"+w.certID), "verifiedBindings", float64(1))
}

func TestAProbeIsRefusedWithoutADeliveryOrForAnotherConsumersBinding(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	c := w.admin()
	status, out := c.do("POST", probePath(w.consumerID, binding), nil, nil)
	if status != 409 {
		t.Fatalf("a probe before any delivery: %d %v", status, out)
	}
	w.expectCause(out["cause"], "binding_not_delivered", "warning")
	other := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "lab fw too", "adapter": fortios.Type,
		"connectionProfileId": w.connID, "environment": "lab"}))
	c.must(404, "POST", probePath(other, binding), nil)
	c.must(404, "PUT", endpointsPath(other, binding), w.endpointList())
	c.must(404, "PUT", endpointsPath(w.consumerID, "bnd_none"), w.endpointList())
}

// ---- what is refused ----

func TestEndpointsAreRefusedWhereTheBindingNeedsThem(t *testing.T) {
	w := newWorld(t)
	w.cfg.Listen = "127.0.0.1:8443"
	w.restart()
	w.configure(options{noBinding: true})
	admin := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	auth := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})

	c := w.admin()
	connID := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "this server", "adapter": vernimpconsole.Type, "environment": "lab", "allowLoopback": true}))
	consumerID := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "console", "adapter": vernimpconsole.Type, "connectionProfileId": connID, "environment": "lab"}))
	c.must(409, "DELETE", "/api/v1/consumers/"+consumerID, nil)
	params := map[string]string{vernimpconsole.ParamName: "console.lab.example.test"}
	w.approvePair(c, w.certID, consumerID, vernimpconsole.KindName, params)
	console := id(w, c.must(201, "POST", "/api/v1/consumers/"+consumerID+"/bindings", map[string]any{"certificateId": w.certID, "kind": vernimpconsole.KindName,
		"params": params, "endpoints": []map[string]any{{"host": "127.0.0.1", "port": 8443, "sni": "console.lab.example.test"}}}))

	for _, tt := range []struct {
		name, consumer, binding, says string
		control                       bool
	}{
		{"management binding", w.consumerID, admin, "management connection", true},
		{"a kind that is always served", consumerID, console, "needs an endpoint", false},
	} {
		status, out := c.do("PUT", endpointsPath(tt.consumer, tt.binding), map[string]any{"endpoints": []any{}}, nil)
		if status != 400 {
			t.Fatalf("%s emptied: %d %v", tt.name, status, out)
		}
		ev := w.expectCause(out["cause"], "binding_endpoint_required", "warning")
		if ev["controlChannel"] != tt.control || !strings.Contains(out["error"].(string), tt.says) {
			t.Errorf("%s: %v", tt.name, out)
		}
		if got := objects(w.bindingView(tt.consumer, tt.binding)["endpoints"]); len(got) != 1 {
			t.Errorf("%s: the endpoints were changed: %v", tt.name, got)
		}
		c = w.admin()
	}

	// Naming no list at all must not be read as an empty one.
	for _, body := range []any{map[string]any{}, map[string]any{"endpoints": nil}} {
		if status, out := c.do("PUT", endpointsPath(w.consumerID, auth), body, nil); status != 400 {
			t.Errorf("body %v: %d %v", body, status, out)
		}
	}
	for _, bad := range []map[string]any{
		{"host": "127.0.0.1", "port": 0, "sni": ""},
		{"host": "https://127.0.0.1", "port": 443, "sni": ""},
		{"host": "127.0.0.1", "port": 443, "sni": "not a name"},
	} {
		if status, out := c.do("PUT", endpointsPath(w.consumerID, auth), map[string]any{"endpoints": []any{bad}}, nil); status != 400 {
			t.Errorf("%v: %d %v", bad, status, out)
		}
	}
	nine := make([]endpoint, 9)
	for i := range nine {
		nine[i] = endpoint{w.dev.AuthPort, "auth.lab.example.test"}
	}
	c.must(400, "PUT", endpointsPath(w.consumerID, auth), w.endpointList(nine...))
	if got := objects(w.bindingView(w.consumerID, auth)["endpoints"]); len(got) != 1 {
		t.Errorf("a refused change was applied: %v", got)
	}
	if rows := w.endpointChanges(); len(rows) != 0 {
		t.Errorf("refused changes were audited as changes: %v", rows)
	}
}

// optionalEverywhere is an adapter whose manifest lets every kind go without an
// endpoint, which no shipped adapter says of a management binding.
type optionalEverywhere struct{ adapters.Adapter }

func (a optionalEverywhere) Manifest() adapters.Manifest {
	m := a.Adapter.Manifest()
	m.BindingKinds = slices.Clone(m.BindingKinds)
	for i := range m.BindingKinds {
		m.BindingKinds[i].EndpointOptional = true
	}
	return m
}

// The control channel keeps its endpoint whatever else a manifest says.
func TestAManagementBindingKeepsAnEndpointEvenIfItsKindCouldGoWithout(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	binding := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	registry := adapters.NewRegistry(optionalEverywhere{fortios.New()})
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry

	status, out := w.admin().do("PUT", endpointsPath(w.consumerID, binding), map[string]any{"endpoints": []any{}}, nil)
	if status != 400 {
		t.Fatalf("management binding emptied: %d %v", status, out)
	}
	if ev := w.expectCause(out["cause"], "binding_endpoint_required", "warning"); ev["controlChannel"] != true {
		t.Errorf("evidence: %v", ev)
	}
	if got := objects(w.bindingView(w.consumerID, binding)["endpoints"]); len(got) != 1 {
		t.Errorf("the endpoints were changed: %v", got)
	}
}

type fixedResolver map[string][]netip.Addr

func (r fixedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return a, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestAnEndpointOutsideTheAllowlistIsRefusedByAddress(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	// A name with one address inside the list and one outside is refused.
	w.app.Service.Guard.Resolver = fixedResolver{"two.lab.example.test": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.77")},
		// Some resolvers give an IPv4 address in its IPv6 form.
		"mapped.lab.example.test": {netip.MustParseAddr("::ffff:192.0.2.1")}}
	c := w.admin()
	for _, tt := range []struct{ host, address string }{
		{"192.0.2.10", "192.0.2.10"},
		{"two.lab.example.test", "192.0.2.77"},
		{"mapped.lab.example.test", "192.0.2.1"},
		{"gone.lab.example.test", ""},
	} {
		status, out := c.do("PUT", endpointsPath(w.consumerID, binding), map[string]any{"endpoints": []map[string]any{{"host": tt.host, "port": 443, "sni": ""}}}, nil)
		if status != 400 {
			t.Fatalf("%s: %d %v", tt.host, status, out)
		}
		ev := w.expectCause(out["cause"], "endpoint_not_allowed", "warning")
		msg := out["error"].(string)
		if ev["setting"] != "lab_networks" || !strings.Contains(msg, "the lab device networks of this server") || !strings.Contains(msg, tt.host) {
			t.Errorf("%s: %q %v", tt.host, msg, ev)
		}
		if tt.address != "" && (ev["address"] != tt.address || !strings.Contains(msg, "The address "+tt.address)) {
			t.Errorf("%s: the address is not named: %q %v", tt.host, msg, ev)
		}
		if strings.Contains(fmt.Sprint(msg, ev), "::ffff:") {
			t.Errorf("%s: an IPv4 address in its IPv6 form: %q %v", tt.host, msg, ev)
		}
	}
	if got := objects(w.bindingView(w.consumerID, binding)["endpoints"]); len(got) != 1 || got[0]["port"] != float64(w.dev.AuthPort) {
		t.Errorf("a refused change was applied: %v", got)
	}
}

// A production device is checked against device_allow_cidrs, and setting the
// endpoint contacts nothing.
func TestAProductionEndpointIsCheckedAgainstTheProductionList(t *testing.T) {
	w := newWorldWith(t, worldOptions{productionDevices: []string{"198.51.100.0/24"}})
	w.configure(options{noBinding: true})
	c := w.admin()
	conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "production fw", "adapter": fortios.Type, "host": "198.51.100.1", "port": 443,
		"environment": "production", "pins": []string{w.dev.FactoryPin()}, "token": "x"}))
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "production fw", "adapter": fortios.Type, "connectionProfileId": conn, "environment": "production"}))
	w.approvePair(c, w.certID, consumer, fortios.KindAuthCert, nil)
	binding := id(w, c.must(201, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAuthCert, "endpoints": []any{}}))

	status, out := c.do("PUT", endpointsPath(consumer, binding), map[string]any{"endpoints": []map[string]any{{"host": "127.0.0.1", "port": 443, "sni": ""}}}, nil)
	if status != 400 || !strings.Contains(out["error"].(string), "127.0.0.1") || !strings.Contains(out["error"].(string), "the production device networks of this server (Settings > Server settings > Device networks)") {
		t.Fatalf("outside the production list: %d %v", status, out)
	}
	c.must(204, "PUT", endpointsPath(consumer, binding), map[string]any{"endpoints": []map[string]any{{"host": "198.51.100.2", "port": 443, "sni": "fw.lab.example.test"}}})
}

// ---- while a delivery is at work ----

func TestEndpointsCannotChangeWhileADeliveryIsBeingPlanned(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.issue()
	w.drive()
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1})
	state := func(from, to string) {
		res, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE jobs SET state=? WHERE kind='deploy' AND state=?`, to, from)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("%d jobs moved from %s to %s\n%s", n, from, to, w.jobs())
		}
	}
	// As the engine marks it before the plan step reads the pairing.
	state("queued", "running")
	status, out := w.admin().do("PUT", endpointsPath(w.consumerID, binding), w.endpointList(), nil)
	if status != 409 || !strings.Contains(out["error"].(string), "being worked on") {
		t.Fatalf("while planning: %d %v", status, out)
	}
	state("running", "queued")
	// A delivery that is only queued takes the change with it.
	w.setEndpoints(binding)
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	w.expect(dep, "stage", "bound")
}

// ---- a binding whose endpoint the target names ----

func TestAnEndpointFromTheTargetIsProbedAndNotEditable(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	c := w.admin()
	d, conn := configureEntra(w, c, graphdouble.Options{Delay: time.Hour})
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "published application", "adapter": entra.New().Manifest().Type, "connectionProfileId": conn}))
	params := map[string]string{entra.ParamApplication: d.Apps[0].ID}
	w.approvePair(c, w.certID, consumer, entra.Kind, params)
	binding := id(w, c.must(201, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": entra.Kind, "params": params}))
	w.expect(w.bindingView(consumer, binding), "verification", "probe")
	w.bindingID = binding
	w.standing(c, 60, "deliver", "retry", "rollback_compensating")
	c.must(202, "POST", "/api/v1/consumers/"+consumer+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1})
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	if dep.Stage != "bound" || dep.FailureCode != "verification_propagation_pending" {
		t.Fatalf("not waiting for propagation: %s/%s %s\n%s", dep.Stage, dep.State, dep.FailureCode, w.jobs())
	}

	c = w.admin()
	status, out := c.do("PUT", endpointsPath(consumer, binding), map[string]any{"endpoints": []any{}}, nil)
	if status != 400 || !strings.Contains(out["error"].(string), "from the target") {
		t.Fatalf("an endpoint the target names was edited: %d %v", status, out)
	}
	attempts, uploads, tokens, pages := d.Counts()
	got := c.must(200, "POST", probePath(consumer, binding), nil)
	w.expect(got, "verified", false)
	// The edge serves it later; the probe then verifies and settles what was open.
	w.clk.Set(w.clk.Now().Add(2 * time.Hour))
	got = w.admin().must(200, "POST", probePath(consumer, binding), nil)
	w.expect(got, "verified", true)
	if a, u, tk, p := d.Counts(); a != attempts || u != uploads || tk != tokens || p != pages {
		t.Errorf("a probe called the management interface of the target")
	}
	dep = w.deploymentFor(consumer)
	if dep.Stage != "verified" || dep.FailureCode != "" || dep.LastError != "" {
		t.Errorf("delivery: %s/%s %q %q", dep.Stage, dep.State, dep.FailureCode, dep.LastError)
	}
	if got := w.openAlerts(); slices.Contains(got, "not_serving") {
		t.Errorf("open alerts: %v", got)
	}
}

// ---- what a removed endpoint leaves behind ----

// namedIn are the endpoints the evidence of a cause cites.
func namedIn(cause any) []string {
	ev, _ := cause.(map[string]any)["evidence"].(map[string]any)
	var out []string
	if one, ok := ev["endpoint"].(string); ok {
		out = append(out, one)
	}
	for _, e := range objects(ev["endpoints"]) {
		at, _ := e["endpoint"].(string)
		out = append(out, at)
	}
	return out
}

// A retry after an endpoint was replaced reports the endpoint named now, not
// what was last seen at the removed one.
func TestAlertEvidenceCitesOnlyTheEndpointsNamedNow(t *testing.T) {
	w := newWorld(t)
	removed, kept := endpoint{w.dev.AuthPort, "auth.lab.example.test"}, endpoint{w.dev.ServicePort, "vpn.lab.example.test"}
	binding := w.authOnly(removed)
	w.admin().must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": false, "renewalAttempts": 3, "renewalSpacingMinutes": 120})
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	oldAt, newAt := net.JoinHostPort(w.dev.Host, strconv.Itoa(removed.port)), net.JoinHostPort(w.dev.Host, strconv.Itoa(kept.port))
	if got := namedIn(w.alertFor("not_serving")["cause"]); !slices.Contains(got, oldAt) {
		t.Fatalf("before the change: %v", got)
	}

	// The service port serves another certificate, so the retry fails as well.
	w.setEndpoints(binding, kept)
	w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "state", "needs_attention")
	for _, condition := range []string{"not_serving", "deploy_failed"} {
		got := namedIn(w.alertFor(condition)["cause"])
		if slices.Contains(got, oldAt) {
			t.Errorf("%s cites the removed endpoint: %v", condition, got)
		}
		if condition == "not_serving" && !slices.Contains(got, newAt) {
			t.Errorf("%s does not cite the endpoint named now: %v", condition, got)
		}
	}
}

// A chain or name problem of a removed endpoint does not come back with the
// delivery that is retried.
func TestARetryRaisesNoProblemOfARemovedEndpoint(t *testing.T) {
	w := newWorld(t)
	uncovered := endpoint{w.dev.AuthPort, "other.example.test"}
	// Nothing listens there, so the first attempt fails.
	binding := w.authOnly(uncovered, endpoint{1, "auth.lab.example.test"})
	w.admin().must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": false, "renewalAttempts": 3, "renewalSpacingMinutes": 120})
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	alert := w.alertFor("not_serving")
	ev := w.expectCause(alert["cause"], "endpoint_not_observable", "error")
	if ev["bindingId"] != binding || ev["servedFingerprint"] != nil || ev["expectedFingerprint"] != nil {
		t.Errorf("connection failure should identify the binding without claiming a different leaf: %v", ev)
	}
	w.expectCause(w.get("/api/v1/consumers/" + w.consumerID)["attentionCause"], "endpoint_not_observable", "error")

	w.setEndpoints(binding, endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	if got := w.openAlerts(); slices.Contains(got, "name_mismatch") || slices.Contains(got, "chain_problem") {
		t.Errorf("a removed endpoint still raises an alert: %v", got)
	}
}

// ---- the same allowlist check at pairing ----

func TestPairingRefusesAnAddressOutsideTheAllowlist(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.app.Service.Guard.Resolver = fixedResolver{}
	c := w.admin()
	w.approvePair(c, w.certID, w.consumerID, fortios.KindAuthCert, nil)
	path := "/api/v1/consumers/" + w.consumerID + "/bindings"
	pair := func(host string) (int, map[string]any) {
		return c.do("POST", path, map[string]any{"certificateId": w.certID, "kind": fortios.KindAuthCert,
			"endpoints": []map[string]any{{"host": host, "port": w.dev.AuthPort, "sni": "auth.lab.example.test"}}}, nil)
	}
	for _, tt := range []struct{ host, says string }{
		{"192.0.2.10", "The address 192.0.2.10"},
		{"gone.lab.example.test", "cannot be resolved"},
	} {
		status, out := pair(tt.host)
		if status != 400 {
			t.Fatalf("%s: %d %v", tt.host, status, out)
		}
		ev := w.expectCause(out["cause"], "endpoint_not_allowed", "warning")
		if msg := out["error"].(string); ev["setting"] != "lab_networks" || !strings.Contains(msg, tt.says) ||
			!strings.Contains(msg, "the lab device networks of this server") {
			t.Errorf("%s: %q %v", tt.host, msg, ev)
		}
	}
	if got := objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]); len(got) != 0 {
		t.Fatalf("a refused pairing was stored: %v", got)
	}
	// The refusals spent nothing: the one approval still pairs.
	if status, out := pair(w.dev.Host); status != 201 {
		t.Fatalf("pairing inside the list: %d %v", status, out)
	}
}

// ---- renewals with a binding that is not probed ----

func (w *world) renewalsCompleted() int {
	w.t.Helper()
	var n int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM notification_renewals WHERE completed_ms IS NOT NULL`).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) exec(query string, args ...any) {
	w.t.Helper()
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, query, args...); err != nil {
		w.t.Fatal(err)
	}
}

// renew forces a renewal and stops as soon as the new version exists.
func (w *world) renew() {
	w.t.Helper()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	if err := w.driveUntil(func() bool {
		var n int
		if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM versions`).Scan(&n); err != nil {
			w.t.Fatal(err)
		}
		return n == 2
	}); err != nil {
		w.t.Fatal(err)
	}
}

func TestARenewalCompletesAtBoundForBindingsThatAreNotProbed(t *testing.T) {
	const unprobedNext = "Check the services without a live check yourself, for example by connecting a client."
	for _, tt := range []struct {
		name                       string
		probeAuth, withInspection  bool
		code, says, next, summary  string
		verified, unprobed, places int
	}{
		{"all probed", true, false, "renewal_verified", "every required delivery was verified", "No action is required.", "Renewed and required deliveries verified", 1, 0, 1},
		{"none probed", false, false, "renewal_bound_not_probed", "Bound, not probed (no endpoint): 1 of 1 required deliveries.", unprobedNext, "Renewed; bound, not probed (no endpoint)", 0, 1, 1},
		{"one of two probed", true, true, "renewal_bound_not_probed", "Bound, not probed (no endpoint): 1 of 2 required deliveries. The rest were verified.", unprobedNext, "Renewed; bound, not probed (no endpoint)", 1, 1, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			w.configure(options{noBinding: true})
			var eps []endpoint
			if tt.probeAuth {
				eps = []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}}
			}
			w.bindKind(fortios.KindAuthCert, nil, eps)
			if tt.withInspection {
				w.bindKind(fortios.KindInspectionCert, map[string]string{fortios.ParamEntry: fortiosdouble.InspectionEntry}, nil)
			}
			h := notifydouble.StartWebhook(t, w.clk.Now(), nil)
			c := w.admin()
			ch := id(w, c.must(201, "POST", channelPath, webhookInput("Renewals", h, "")))
			c.must(201, "POST", rulePath, map[string]any{"name": "Renewals", "events": []string{notify.Success}, "channel_ids": []string{ch}, "delivery": notify.Immediately})
			c.must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": true, "renewalAttempts": 5, "renewalSpacingMinutes": 720, "backupMaxAgeDays": 0})
			w.issue()
			w.drive()
			w.renew()
			if n := w.renewalsCompleted(); n != 0 {
				t.Fatalf("complete before anything was delivered: %d", n)
			}
			w.drive()
			if n := w.renewalsCompleted(); n != 1 {
				t.Fatalf("renewals completed: %d\n%s", n, w.jobs())
			}
			cert := w.get("/api/v1/certificates/" + w.certID)
			w.expect(cert, "verifiedBindings", float64(tt.verified))
			w.expect(cert, "unprobedBindings", float64(tt.unprobed))
			w.expect(cert, "totalBindings", float64(tt.places))

			notifyTick(w)
			requests := h.Requests()
			if len(requests) != 1 {
				t.Fatalf("messages: %d", len(requests))
			}
			var m notify.Message
			if err := json.Unmarshal(requests[0].Body, &m); err != nil {
				t.Fatal(err)
			}
			if m.Event != notify.Success || m.Cause == nil || m.Cause.Code != tt.code || !strings.Contains(m.Cause.Summary, tt.says) || m.NextAction != tt.next {
				t.Errorf("message: %+v %+v", m, m.Cause)
			}

			// The weekly summary says the same of the renewal.
			rules, err := w.app.Service.Notifications.Rules(w.ctx)
			if err != nil {
				t.Fatal(err)
			}
			var due time.Time
			for _, r := range rules {
				if r.NextAt != nil {
					due = *r.NextAt
				}
			}
			w.clk.Set(due)
			notifyTick(w)
			var details []string
			for _, r := range h.Requests()[1:] {
				var s notify.Message
				if err := json.Unmarshal(r.Body, &s); err != nil {
					t.Fatal(err)
				}
				if s.Summary != nil {
					for _, item := range s.Summary.Renewals {
						details = append(details, item.Detail)
					}
				}
			}
			if !slices.Equal(details, []string{tt.summary}) {
				t.Errorf("summary: %q", details)
			}
		})
	}
}

// A binding that is not probed completes with its delivery, not before: a
// delivery that failed, or one that still waits for an endpoint, does not count.
func TestAnUnfinishedDeliveryDoesNotCompleteARenewal(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	auth := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.bindKind(fortios.KindInspectionCert, map[string]string{fortios.ParamEntry: fortiosdouble.InspectionEntry}, nil)
	w.admin().must(204, "PUT", "/api/v1/policy", map[string]any{"autoRollback": false, "renewalAttempts": 5, "renewalSpacingMinutes": 720})
	w.issue()
	w.drive()
	w.renew()
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	depID := dep["id"].(string)
	// What a delivery's success announces, asked again out of turn.
	reconsider := func() {
		t.Helper()
		if err := w.app.Audit.Append(w.ctx, audit.Event{Actor: "system", Action: "deployment.state", ObjectType: "deployment", ObjectID: depID,
			Detail: map[string]any{"to": "succeeded"}}); err != nil {
			t.Fatal(err)
		}
	}
	reconsider()
	if n := w.renewalsCompleted(); n != 0 {
		t.Fatal("a failed delivery completed the renewal")
	}

	// The shape of a delivery whose endpoint has not served the certificate yet:
	// succeeded, at bound, with a probed place that is only bound.
	stage := dep["stage"].(string)
	w.exec(`UPDATE deployments SET state='succeeded', stage='bound' WHERE id=?`, depID)
	reconsider()
	if n := w.renewalsCompleted(); n != 0 {
		t.Fatal("a delivery still waiting for an endpoint completed the renewal")
	}
	w.exec(`UPDATE deployments SET state='needs_attention', stage=? WHERE id=?`, stage, depID)

	// Without the probe every place is done, but the delivery still is not, also
	// where it failed after it had reached bound.
	w.setEndpoints(auth)
	w.exec(`UPDATE deployments SET stage='bound' WHERE id=?`, depID)
	reconsider()
	if n := w.renewalsCompleted(); n != 0 {
		t.Fatal("removing the probe completed a failed delivery")
	}
	w.exec(`UPDATE deployments SET stage=? WHERE id=?`, stage, depID)
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.admin().must(202, "POST", "/api/v1/deployments/"+depID+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	if n := w.renewalsCompleted(); n != 1 {
		t.Fatalf("renewals completed: %d\n%s", n, w.jobs())
	}
}

// ---- while something is at work ----

// relay listens on loopback and passes connections on to a listener of the
// double, running first on each before it does: what happens "while the server
// is probing this endpoint".
func relay(t *testing.T, to int, first func()) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer in.Close()
				first()
				out, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(to)))
				if err != nil {
					return
				}
				defer out.Close()
				go func() { _, _ = io.Copy(out, in) }()
				_, _ = io.Copy(in, out)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// atBound runs until the delivery has recorded bound.
func (w *world) atBound() map[string]any {
	w.t.Helper()
	if err := w.driveUntil(func() bool {
		all := objects(w.get("/api/v1/deployments")["deployments"])
		return len(all) > 0 && all[0]["stage"] == "bound"
	}); err != nil {
		w.t.Fatal(err)
	}
	return w.deployment()
}

// Between the switch of the management certificate and the check of it, a probe
// that sees the new certificate leaves the delivery to its job.
func TestAProbeDoesNotVerifyWhileTheDeliveryIsRunning(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	binding := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{closedPort(t), "fw.lab.example.test"}})
	w.issue()
	w.atBound()
	// The job waits for its next attempt; the endpoint now answers.
	w.setEndpoints(binding, endpoint{w.dev.Port, "fw.lab.example.test"})
	w.expect(w.deployment(), "state", "running")

	got := w.probeBinding(binding)
	w.expect(objects(got["endpoints"])[0], "fingerprintMatch", true)
	w.expect(got, "verified", false)
	w.expect(got, "state", "bound")
	w.expectCause(got["cause"], "binding_not_bound", "warning")
	w.expect(got, "deploymentState", "running")
	w.expect(got, "attention", nil)
	dep := w.deployment()
	w.expect(dep, "stage", "bound")
	w.expect(w.places(dep)[fortios.KindAdminServerCert], "state", "bound")

	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}

func TestAProbeDoesNotVerifyAgainstEndpointsThatChangedUnderIt(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly()
	w.issue()
	w.drive()
	// The relay's goroutine reads the client the test replaces below: hand it over atomically.
	var c atomic.Pointer[client]
	c.Store(w.admin())
	changed := make(chan int, 1)
	var once sync.Once
	port := relay(t, w.dev.AuthPort, func() {
		once.Do(func() {
			status, _ := c.Load().do("PUT", endpointsPath(w.consumerID, binding), w.endpointList(endpoint{w.dev.AuthPort, "auth.lab.example.test"}), nil)
			changed <- status
		})
	})
	w.setEndpoints(binding, endpoint{port, "auth.lab.example.test"})
	c.Store(w.admin())

	got := w.probeBinding(binding)
	if status := <-changed; status != 204 {
		t.Fatalf("the change during the probe: %d", status)
	}
	w.expect(objects(got["endpoints"])[0], "fingerprintMatch", true)
	w.expect(got, "verified", false)
	w.expect(got, "state", "bound")
	w.expectCause(got["cause"], "binding_endpoints_changed", "warning")
	w.expect(w.places(w.deployment())[fortios.KindAuthCert], "state", "bound")

	// What is named now is verified by the next probe.
	got = w.probeBinding(binding)
	w.expect(got, "verified", true)
	w.expect(got, "deploymentState", "succeeded")
	w.expect(got, "attention", nil)
}

func TestAProbeOfAParkedDeliverySaysItStillNeedsAttention(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	binding := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{closedPort(t), "fw.lab.example.test"}})
	w.setPolicy(false)
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	w.expect(dep, "stage", "bound")

	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	w.clk.Set(v.NotAfter.Add(-10 * 24 * time.Hour))
	w.setEndpoints(binding, endpoint{w.dev.Port, "fw.lab.example.test"})
	got := w.probeBinding(binding)
	w.expect(got, "verified", true)
	if !slices.Contains(w.openAlerts(), "live_expiring") {
		t.Fatal("a parked delivery hid the observed near-expiry leaf")
	}
	w.expect(got, "deploymentState", "needs_attention")
	w.expectCause(got["attention"], "delivery_needs_attention", "warning")
	w.expect(w.deployment(), "state", "needs_attention")
}

// The step that probes has read the endpoints, so they cannot change under it.
func TestEndpointsCannotChangeWhileADeliveryIsBeingChecked(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	var c *client
	var binding string
	var mu sync.Mutex
	var answers []string
	port := relay(t, w.dev.AuthPort, func() {
		mu.Lock()
		defer mu.Unlock()
		status, out := c.do("PUT", endpointsPath(w.consumerID, binding), w.endpointList(), nil)
		message, _ := out["error"].(string)
		answers = append(answers, strconv.Itoa(status)+" "+message)
	})
	binding = w.bindKind(fortios.KindAuthCert, nil, []endpoint{{port, "auth.lab.example.test"}})
	c = w.admin()
	w.issue()
	w.drive()
	mu.Lock()
	defer mu.Unlock()
	if len(answers) == 0 {
		t.Fatal("the endpoint was never probed")
	}
	for _, a := range answers {
		if !strings.HasPrefix(a, "409 ") || !strings.Contains(a, "being worked on") {
			t.Errorf("a change while the delivery was checked: %s", a)
		}
	}
	w.expect(w.deployment(), "stage", "verified")
	if got := objects(w.bindingView(w.consumerID, binding)["endpoints"]); len(got) != 1 {
		t.Errorf("the endpoints changed: %v", got)
	}
}

func TestEndpointsAreHeldDuringRestoreQuarantine(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"); err != nil {
		t.Fatal(err)
	}
	c := w.admin()
	status, out := c.do("PUT", endpointsPath(w.consumerID, binding), w.endpointList(), nil)
	if message, _ := out["error"].(string); status != 409 || !strings.Contains(message, "restored from a backup") {
		t.Fatalf("a change during quarantine: %d %v", status, out)
	}
	if got := objects(w.bindingView(w.consumerID, binding)["endpoints"]); len(got) != 1 {
		t.Errorf("the endpoints changed: %v", got)
	}
	c = w.admin()
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	w.setEndpoints(binding)
}

// An address nobody has looked at yet is not verified. The edit itself raises
// nothing, starts nothing and restores nothing; the next pass looks there.
func TestAnEditedAddressIsNotVerifiedBeforeItIsProbed(t *testing.T) {
	w := newWorld(t)
	portal := endpoint{w.dev.AuthPort, "auth.lab.example.test"}
	second := endpoint{w.dev.AuthPort, "portal.lab.example.test"}
	binding := w.authOnly(portal, second)
	w.issue()
	w.drive()
	state := func(stage, place string) {
		t.Helper()
		dep := w.deployment()
		w.expect(dep, "state", "succeeded")
		w.expect(dep, "stage", stage)
		w.expect(w.places(dep)[fortios.KindAuthCert], "state", place)
		if (dep["verifiedAt"] == nil) != (stage == "bound") {
			t.Fatalf("verifiedAt at stage %s: %v", stage, dep["verifiedAt"])
		}
	}
	state("verified", "verified")
	calls, jobs := len(w.dev.CallsList()), w.jobCount()
	quiet := func() {
		t.Helper()
		if slices.Contains(w.openAlerts(), "not_serving") || w.jobCount() != jobs || len(w.dev.CallsList()) != calls {
			t.Fatalf("alerts %v, jobs %s, calls %v", w.openAlerts(), w.jobs(), w.dev.CallsList()[calls:])
		}
	}

	// Fewer addresses, or the same ones in another order, are still the checked ones.
	w.setEndpoints(binding, second, portal)
	state("verified", "verified")
	w.setEndpoints(binding, portal)
	state("verified", "verified")

	wrong := endpoint{closedPort(t), "auth.lab.example.test"}
	w.setEndpoints(binding, wrong)
	state("bound", "bound")
	quiet()

	// Back at an address with a recent result: it is probed at once, not in six hours.
	w.setEndpoints(binding, portal)
	state("bound", "bound")
	w.clk.Advance(time.Minute)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	state("verified", "verified")
	quiet()

	// Only what the probe then sees is a problem. It is told, and nothing is rolled back.
	w.setEndpoints(binding, portal, wrong)
	state("bound", "bound")
	w.clk.Advance(time.Minute)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	state("bound", "bound")
	if !slices.Contains(w.openAlerts(), "not_serving") || w.jobCount() != jobs || len(w.dev.CallsList()) != calls {
		t.Fatalf("alerts %v, jobs %s", w.openAlerts(), w.jobs())
	}
	// One result per pass and half hour, not one every minute.
	seen := w.count(`SELECT count(*) FROM observations`)
	w.clk.Advance(time.Minute)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if got := w.count(`SELECT count(*) FROM observations`); got != seen {
		t.Fatalf("an address that does not answer is probed every minute: %d, then %d", seen, got)
	}
}
