package e2e_test

import (
	"bytes"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"log/slog"
	"os"
	"path/filepath"

	"context"
	"fmt"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// The third review's findings on the production gate.

// standingFor gives a standing approval for the named bindings.
func (w *world) standingFor(c *client, minutes int, bindings []string, actions ...string) map[string]any {
	w.t.Helper()
	return w.approve(c, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": bindings,
		"actions": actions, "expiresInMinutes": minutes, "reason": "test"})
}

// productionTwoBindings is a production certificate with the management listener
// and the authentication portal bound, and one single-use approval for the first
// issuance.
func productionTwoBindings(t *testing.T) (w *world, admin, auth string) {
	t.Helper()
	w = productionWorld(t, options{noBinding: true})
	admin = w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	auth = w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	return w, admin, auth
}

func (w *world) jobsOfKind(kind string) []map[string]any {
	var out []map[string]any
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["kind"] == kind {
			out = append(out, j)
		}
	}
	return out
}

// Finding 1. A failed production delivery is undone when its standing approval
// allows only renew and deliver: every approval that allows a delivery allows
// undoing it.
func TestCompensatingRollbackRunsUnderAStandingApprovalWithoutItsName(t *testing.T) {
	w, admin, auth := productionTwoBindings(t)
	c := w.admin()
	w.standingFor(c, 60*24, []string{admin, auth}, "renew", "deliver")
	factory := w.dev.FactoryFingerprint()
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()

	w.expect(w.deployment(), "state", "rolled_back")
	rb := w.jobsOfKind("rollback")
	if len(rb) != 1 || rb[0]["state"] != "succeeded" {
		t.Fatalf("the compensating rollback: %v\n%s", rb, w.jobs())
	}
	if _, auth, _, _ := w.dev.Selected(); auth != fortiosdouble.FactoryName {
		t.Errorf("the device still selects %s at the authentication portal", auth)
	}
	if got := w.probe(w.dev.AuthPort); got.ServedLeafFingerprint != factory {
		t.Errorf("the portal serves %s, want the previous certificate %s", got.ServedLeafFingerprint, factory)
	}
}

// Finding 1, the other way it parked: the standing approval is revoked after the
// delivery began, before the rollback.
func TestCompensatingRollbackRunsAfterTheStandingApprovalWasRevokedMidDelivery(t *testing.T) {
	w, admin, auth := productionTwoBindings(t)
	c := w.admin()
	standing := w.standingFor(c, 60*24, []string{admin, auth}, "renew", "deliver", "retry")
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	revoked := false
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "deploy" && step == "bind" && at == engine.BeforeOutcome && !revoked {
			revoked = true
			if err := w.app.Approvals.Revoke(w.ctx, "test", standing["id"].(string)); err != nil {
				t.Errorf("revoke: %v", err)
			}
		}
		return false
	}
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if !revoked {
		t.Fatal("the approval was never revoked: the hook did not fire")
	}

	rb := w.jobsOfKind("rollback")
	if len(rb) != 1 || rb[0]["state"] != "succeeded" {
		t.Fatalf("the compensating rollback: %v\n%s", rb, w.jobs())
	}
	w.expect(w.deployment(), "state", "rolled_back")
	if _, auth, _, _ := w.dev.Selected(); auth != fortiosdouble.FactoryName {
		t.Errorf("the device still selects %s at the authentication portal", auth)
	}
}

// deliveredTwiceInProduction delivers two versions of a production certificate to
// the management listener and the authentication portal.
func deliveredTwiceInProduction(t *testing.T) (w *world, admin, auth, first string) {
	t.Helper()
	w, admin, auth = productionTwoBindings(t)
	c := w.admin()
	w.standingFor(c, 60*24, []string{admin, auth}, "renew", "deliver", "retry")
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	first = w.fingerprint()
	w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	return w, admin, auth, first
}

func refsOf(v any) [][2]string {
	var out [][2]string
	for _, r := range objects(v) {
		out = append(out, [2]string{r["type"].(string), r["id"].(string)})
	}
	return out
}

// Finding 2. A rollback is the rollback of a delivery: the preview and the
// approval name the delivery and every place it changed, the management binding
// called out, and an approval that names only the binding that was asked for does
// not cover it.
func TestRollbackApprovalNamesTheDeliveryAndEveryPlaceItRestores(t *testing.T) {
	w, admin, auth, first := deliveredTwiceInProduction(t)
	c := w.admin()
	dep := w.deployment()["id"].(string)
	ask := map[string]any{"action": "rollback", "consumerId": w.consumerID, "bindingId": auth}

	need := c.must(200, "POST", "/api/v1/approvals/preview", ask)
	w.expect(need, "required", "single_use")
	named := refsOf(need["named"])
	for _, want := range [][2]string{{"deployment", dep}, {"binding", admin}, {"binding", auth}} {
		if !slices.Contains(named, want) {
			t.Errorf("the approval does not name %v: %v", want, named)
		}
	}
	if len(named) != 3 {
		t.Errorf("named: %v", named)
	}
	places := objects(need["places"])
	if len(places) != 2 {
		t.Fatalf("places: %v", need["places"])
	}
	for _, p := range places {
		isAdmin := p["bindingId"] == admin
		if p["controlChannel"] != isAdmin || p["kind"] == "" || p["current"] == "" {
			t.Errorf("place: %v", p)
		}
		if p["restores"] == "" {
			t.Errorf("the place does not say what it is restored to: %v", p)
		}
	}
	if msg, _ := need["message"].(string); !strings.Contains(msg, admin) || !strings.Contains(msg, "management binding") {
		t.Errorf("the message does not call out the management binding: %q", msg)
	}

	// An approval for the binding that was asked for does not cover the rollback
	// of the delivery, nor does one for the delivery and that binding.
	for _, objs := range [][][2]string{{{"binding", auth}}, {{"deployment", dep}, {"binding", auth}}, {{"deployment", dep}, {"binding", admin}}} {
		a := w.singleUse(c, "rollback", objs...)
		before := len(w.dev.Writes())
		w.refusedFor(c, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": auth}, "rollback")
		w.expect(w.approvals(c)[a["id"].(string)], "state", "active")
		if len(w.dev.Writes()) != before {
			t.Error("the device was written to although the approval named less than the rollback restores")
		}
		c.must(200, "POST", "/api/v1/approvals/"+a["id"].(string)+"/revoke", w.approvalRevokeBody(a["id"].(string)))
	}
	if _, authSel, _, _ := w.dev.Selected(); authSel == "vernimp-"+first[:12] {
		t.Fatal("the device was rolled back without an approval that covers it")
	}

	// The approval the preview describes covers it, and both places are restored.
	a := w.singleUse(c, "rollback", named...)
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": auth})
	w.drive()
	w.expect(w.approvals(c)[a["id"].(string)], "state", "used")
	previous := "vernimp-" + first[:12]
	if adminSel, authSel, _, _ := w.dev.Selected(); adminSel != previous || authSel != previous {
		t.Errorf("selected after the rollback: %s %s", adminSel, authSel)
	}
	w.expect(w.deployment(), "state", "rolled_back")

	// The audit rows name what was restored.
	for _, action := range []string{"approval.used", "deployment.rollback_requested"} {
		var detail string
		err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT detail FROM audit_log WHERE action=? ORDER BY seq DESC LIMIT 1`, action).Scan(&detail)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if !strings.Contains(detail, admin) || !strings.Contains(detail, auth) {
			t.Errorf("the %s row does not name both bindings: %s", action, detail)
		}
	}
}

// Finding 9. An approval to pair names the place it pays for: the binding kind
// and its parameters. One for an inspection profile does not pay for the
// management listener, and one for a SAML entry does not pay for another entry.
func TestPairApprovalNamesTheBindingKindAndParametersItPaysFor(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	body := func(kind string, params map[string]string, port int) map[string]any {
		b := map[string]any{"certificateId": w.certID, "kind": kind, "endpoints": []map[string]any{{"host": w.dev.Host, "port": port, "sni": "x.lab.example.test"}}}
		if params != nil {
			b["params"] = params
		}
		return b
	}
	// The question has to say which place; without it nothing can be named.
	if status, _ := c.do("POST", "/api/v1/approvals/preview", map[string]any{"action": "pair", "certificateId": w.certID, "consumerId": w.consumerID}, nil); status != 400 {
		t.Errorf("a pairing question without a binding kind: %d", status)
	}
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "pair", "certificateId": w.certID, "consumerId": w.consumerID,
		"bindingKind": fortios.KindSAMLCert, "bindingParams": map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry}})
	named := refsOf(need["named"])
	if len(named) != 3 || !slices.Contains(named, [2]string{"binding_place", fortios.KindSAMLCert + ` {"entry":"` + fortiosdouble.SAMLEntry + `"}`}) {
		t.Errorf("a pair approval names: %v", named)
	}

	// An approval for the SAML entry pays for that entry only.
	a := w.approvePair(c, w.certID, w.consumerID, fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry})
	w.refusedFor(c, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", body(fortios.KindAdminServerCert, nil, w.dev.Port), "pair")
	w.refusedFor(c, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", body(fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: "another-entry"}, w.dev.SAMLPort), "pair")
	w.expect(w.approvals(c)[a["id"].(string)], "state", "active")
	c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", body(fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry}, w.dev.SAMLPort))
	w.expect(w.approvals(c)[a["id"].(string)], "state", "used")
}

// Finding 10. A job a single-use approval was spent for is retried by a person
// under that approval for 24 hours after it was spent, with the role the action
// needed; after that it needs a new approval. Recovery by the engine itself is
// not limited.
func TestRetryOfASingleUseJobIsLimitedToADayAndToTheOriginalRole(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	standing := w.standing(c, 60, "deliver")
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	c.must(200, "POST", "/api/v1/approvals/"+standing["id"].(string)+"/revoke", w.approvalRevokeBody(standing["id"].(string)))

	// An import-only delivery is an administrator's action, paid for once.
	w.dev.SetFaults(fortiosdouble.Faults{Status: 500})
	paid := w.singleUse(c, "import_only", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/import", map[string]any{"certificateId": w.certID, "versionNumber": 1})
	w.drive()
	var job map[string]any
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["approvalId"] == paid["id"] {
			job = j
		}
	}
	if job == nil || job["state"] != "needs_attention" {
		t.Fatalf("the import job did not park: %v\n%s", job, w.jobs())
	}
	jobPath := "/api/v1/jobs/" + job["id"].(string) + "/retry"
	spent := w.clk.Now()

	// An operator cannot retry what only an administrator could start.
	if status, _ := w.user("operator").do("POST", jobPath, nil, nil); status != 403 {
		t.Errorf("an operator retried an import-only job: %d", status)
	}
	// Nor through the delivery the job belongs to: every route to a retry
	// checks the role against the job.
	var delivery string
	for _, d := range objects(w.get("/api/v1/deployments")["deployments"]) {
		if d["jobId"] == job["id"] {
			delivery = d["id"].(string)
		}
	}
	if delivery == "" {
		t.Fatalf("the import job has no delivery\n%s", w.jobs())
	}
	if status, _ := w.user("operator").do("POST", "/api/v1/deployments/"+delivery+"/retry", nil, nil); status != 403 {
		t.Errorf("an operator retried an import-only job through its delivery: %d", status)
	}
	w.expect(w.jobByID(job["id"].(string)), "state", "needs_attention")
	// Inside the day the administrator retries under the spent approval.
	w.clk.Set(spent.Add(approvalRetryWindow - time.Hour))
	c = w.admin()
	retry := map[string]any{"action": "retry", "jobId": job["id"]}
	preview := c.must(200, "POST", "/api/v1/approvals/preview", retry)
	w.expect(preview, "covered", true)
	w.expect(preview, "coveredBy", paid["id"])
	w.expect(preview, "coveredByKind", "single_use")
	w.expect(c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{
		"action": "retry", "jobId": job["id"], "mcpPreview": true,
	}), "covered", false)
	c.must(202, "POST", jobPath, nil)
	w.drive()
	job = w.jobByID(job["id"].(string))
	w.expect(job, "state", "needs_attention")
	// After the day it needs a new approval, and names the job.
	w.clk.Set(w.approvalUsedAt(paid["id"].(string)).Add(approvalRetryWindow + time.Hour))
	c = w.admin()
	w.expect(c.must(200, "POST", "/api/v1/approvals/preview", retry), "covered", false)
	w.refusedFor(c, "POST", jobPath, nil, "retry")
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.singleUse(c, "retry", [2]string{"job", job["id"].(string)})
	c.must(202, "POST", jobPath, nil)
	w.drive()
	w.expect(w.jobByID(job["id"].(string)), "state", "succeeded")
}

const approvalRetryWindow = 24 * time.Hour

func (w *world) jobByID(id string) map[string]any {
	w.t.Helper()
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["id"] == id {
			return j
		}
	}
	w.t.Fatalf("no job %s", id)
	return nil
}

func (w *world) approvalUsedAt(id string) time.Time {
	w.t.Helper()
	a, err := w.app.Approvals.Get(w.ctx, w.app.DB.SQL(), id)
	if err != nil {
		w.t.Fatal(err)
	}
	return a.Used
}

// namesTo answers host name lookups from a table.
type namesTo map[string][]netip.Addr

func (n namesTo) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := n[host]; ok {
		return a, nil
	}
	return nil, fmt.Errorf("no such host %s", host)
}

// Finding 3. One device has one connection profile: a second one for the same
// adapter, host and port, however the host is written, or for another name of an
// address and port an existing profile reaches, is refused in words.
func TestOneDeviceHasOneConnectionProfile(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.app.Service.Guard.Resolver = namesTo{"fw-alias.lab.example.test": {netip.MustParseAddr("127.0.0.1")}}
	c := w.admin()
	create := func(name, host string, port int) (int, map[string]any) {
		return c.do("POST", "/api/v1/connection-profiles", map[string]any{"name": name, "adapter": fortios.Type, "host": host, "port": port,
			"environment": "lab", "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": true}, nil)
	}
	for _, host := range []string{w.dev.Host, "::ffff:" + w.dev.Host} {
		status, out := create(fmt.Sprintf("second %d", len(host)), host, w.dev.Port)
		if msg, _ := out["error"].(string); status != 409 || !strings.Contains(msg, "lab fw") || !strings.Contains(msg, "one connection profile") {
			t.Errorf("a second profile for %s: %d %v", host, status, out)
		}
	}
	status, out := create("by name", "fw-alias.lab.example.test", w.dev.Port)
	if msg, _ := out["error"].(string); status != 409 || !strings.Contains(msg, "127.0.0.1") {
		t.Errorf("a second profile for a name of the same address and port: %d %v", status, out)
	}
	// Another port on the same host is another device.
	other := fortiosdouble.Start(t)
	if status, out := create("other port", other.Host, other.Port); status != 201 {
		t.Errorf("another device: %d %v", status, out)
	}
	// A profile whose name stops resolving cannot be ruled out as the same
	// device: "cannot tell" is a refusal, not a pass.
	third := fortiosdouble.Start(t)
	w.app.Service.Guard.Resolver = namesTo{"fw-alias.lab.example.test": {netip.MustParseAddr("127.0.0.1")}, "fw3.lab.example.test": {netip.MustParseAddr("127.0.0.1")}}
	if status, out := create("third by name", "fw3.lab.example.test", third.Port); status != 201 {
		t.Fatalf("a third device by name: %d %v", status, out)
	}
	w.app.Service.Guard.Resolver = namesTo{"fw-alias.lab.example.test": {netip.MustParseAddr("127.0.0.1")}}
	status, out = create("same port other address", "127.0.0.2", third.Port)
	if msg, _ := out["error"].(string); status != 409 || !strings.Contains(msg, "does not resolve") || !strings.Contains(msg, "third by name") {
		t.Errorf("a profile on the port of one whose name no longer resolves: %d %v", status, out)
	}
	var n int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM connection_profiles`).Scan(&n); err != nil || n != 3 {
		t.Errorf("connection profiles: %d %v", n, err)
	}
}

// Finding 4. The device lists take networks and addresses only. The server does
// not start with a host name in one of them, and says which entry, so a name that
// leads into another environment's network cannot hide from the overlap check.
func TestAHostNameInADeviceListIsRefusedAtStart(t *testing.T) {
	for _, key := range []string{"lab_networks", "staging_device_networks", "device_allow_cidrs"} {
		t.Run(key, func(t *testing.T) {
			w := newWorld(t)
			w.close()
			cfg := w.cfg
			cfg.Database = filepath.Join(w.dir, "other.db")
			entries := []string{"10.20.0.0/16", "fw.corp.example"}
			switch key {
			case "lab_networks":
				cfg.LabNetworks = entries
			case "staging_device_networks":
				cfg.StagingDeviceNetworks = entries
			default:
				cfg.DeviceAllowCIDRs = entries
			}
			a, err := app.New(w.ctx, cfg, app.Options{Clock: w.clk, Adapters: adapters.NewRegistry(fortios.New()), DNS: dnsprovider.NewRegistry(),
				Log: logging.New(w.logs, slog.LevelDebug), Version: "test"})
			if err == nil {
				_ = a.Close()
				t.Fatal("the server started with a host name in a device list")
			}
			if msg := err.Error(); !strings.Contains(msg, key) || !strings.Contains(msg, `"fw.corp.example"`) || !strings.Contains(msg, "host name") {
				t.Errorf("the message does not name the list and the entry: %v", err)
			}
		})
	}
}

// Finding 5. The pins of a connection profile are not replaced while a job for
// the device is running or queued; the refusal says which job.
func TestPinsAreNotReplacedWhileAJobHoldsTheDevice(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	if err := w.driveUntil(func() bool { return w.versionCount() > 0 }); err != nil {
		t.Fatal(err)
	}
	w.app.Engine.Wait()
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	var queued string
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["kind"] == "deploy" && (j["state"] == "queued" || j["state"] == "running") {
			queued = j["id"].(string)
		}
	}
	if queued == "" {
		t.Fatalf("no delivery is waiting for the device\n%s", w.jobs())
	}
	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/pins"
	newPin := strings.Repeat("cd", 32)
	before := stringsOf(c.must(200, "GET", path, nil)["pins"])
	status, out := c.do("PUT", path, map[string]any{"pins": append([]string{newPin}, before...)}, nil)
	if msg, _ := out["error"].(string); status != 409 || !strings.Contains(msg, queued) {
		t.Fatalf("replacing pins during a delivery: %d %v, want a 409 that names job %s", status, out, queued)
	}
	if now := stringsOf(c.must(200, "GET", path, nil)["pins"]); !slices.Equal(now, before) {
		t.Errorf("the refused change changed the pins: %v", now)
	}
	w.drive()
	c = w.admin()
	c.must(200, "PUT", path, map[string]any{"pins": append([]string{newPin}, before...)})
}

// cfDerived makes a profile for the Cloudflare double without saying what
// environment it is in.
func (w *world) cfDerived(name string, zones ...string) (int, map[string]any) {
	w.t.Helper()
	for _, z := range zones {
		w.cf.AddZone(z)
	}
	return w.admin().do("POST", "/api/v1/dns-profiles", map[string]any{"name": name, "provider": "cloudflare", "zones": zones,
		"credential": map[string]any{"api_token": cloudflaredouble.Token}}, nil)
}

// Finding 8. The environment of a DNS profile follows from its provider and its
// zones: lab for a lab provider, staging only when every zone is inside a
// staging zone, production otherwise. A label that says something else is
// refused with the reason, and none can make a production zone staging.
func TestADNSProfilesEnvironmentIsDerivedAndALabelCannotChangeIt(t *testing.T) {
	w := dnsWorldWith(t, worldOptions{productionDNS: true, stagingZones: []string{"staging.example.test"}})
	c := w.admin()
	for _, z := range []string{"staging.example.test", "x.staging.example.test", "prod.example.test", "notstaging.example.test"} {
		w.cf.AddZone(z)
	}
	serial := 0
	body := func(env string, zones ...string) map[string]any {
		serial++
		b := map[string]any{"name": fmt.Sprintf("p%d", serial), "provider": "cloudflare", "zones": zones, "credential": map[string]any{"api_token": cloudflaredouble.Token}}
		if env != "" {
			b["environment"] = env
		}
		return b
	}
	cases := []struct {
		label string
		zones []string
		want  string // the derived environment, or "" when the label is refused
		why   string
	}{
		{"", []string{"staging.example.test"}, "staging", ""},
		{"", []string{"x.staging.example.test"}, "staging", ""},
		{"staging", []string{"staging.example.test", "x.staging.example.test"}, "staging", ""},
		{"", []string{"prod.example.test"}, "production", ""},
		{"", []string{"staging.example.test", "prod.example.test"}, "production", ""},
		{"", []string{"notstaging.example.test"}, "production", ""}, // a suffix of the text is not inside the zone
		{"staging", []string{"prod.example.test"}, "", "prod.example.test"},
		{"staging", []string{"staging.example.test", "prod.example.test"}, "", "prod.example.test"},
		{"lab", []string{"staging.example.test"}, "", "staging"},
		{"lab", []string{"prod.example.test"}, "", "production"},
		{"production", []string{"staging.example.test"}, "", "staging"},
	}
	for _, tc := range cases {
		status, out := c.do("POST", "/api/v1/dns-profiles", body(tc.label, tc.zones...), nil)
		if tc.want == "" {
			if msg, _ := out["error"].(string); status != 403 || !strings.Contains(msg, tc.why) {
				t.Errorf("label %q on %v: %d %v, want a refusal that says %q", tc.label, tc.zones, status, out, tc.why)
			}
			continue
		}
		if status != 201 || w.dnsProfile(id(w, out))["environment"] != tc.want {
			t.Errorf("label %q on %v: %d %v, want %s", tc.label, tc.zones, status, out, tc.want)
		}
	}
	// The lab provider is lab whatever the zones.
	labOnly := dnsWorld(t)
	out := labOnly.admin().must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "lab", "provider": challtestsrv.ID, "zones": []string{"prod.example.test"}, "allowLoopback": true,
		"credential": map[string]any{"management_url": labOnly.ca.ManagementURL, "dns_address": labOnly.ca.DNSAddress}})
	labOnly.expect(labOnly.dnsProfile(id(labOnly, out)), "environment", "lab")
}

// A DNS profile that is production by derivation needs a single-use approval for
// its test and for issuing with it, and nothing reaches the DNS service before.
func TestAProductionDNSProfileNeedsApprovalsForItsTestAndForIssuance(t *testing.T) {
	w := dnsWorldWith(t, worldOptions{productionDNS: true, loopback: true})
	c := w.admin()
	status, out := w.cfDerived("cloudflare prod", "cf.example.test")
	if status != 201 {
		t.Fatalf("a profile for a zone nobody listed as staging: %d %v", status, out)
	}
	p := id(w, out)
	w.expect(w.dnsProfile(p), "environment", "production")
	w.mirror()
	w.serveZones("cf.example.test")
	w.mustCert("cf cert", []string{"a.cf.example.test"}, p)
	w.markLegacyLabCertificate(w.certID)

	// The test of the profile.
	testPath := "/api/v1/dns-profiles/" + p + "/test"
	if status, out := c.do("POST", testPath, map[string]any{}, nil); status != 403 || w.cf.Calls("") != 0 {
		t.Fatalf("testing without an approval: %d %v (%d calls)", status, out, w.cf.Calls(""))
	}
	w.singleUse(c, "dns_test", [2]string{"dns_profile", p})
	w.expect(c.must(200, "POST", testPath, map[string]any{}), "ok", true)

	// Issuing: the certificate and the CA are lab, the DNS profile is production.
	w.refusedFor(c, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil, "single-use")
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "issue", "certificateId": w.certID})
	w.expect(need, "production", true)
	if objs := stringsOf(need["productionObjects"]); len(objs) != 1 || !strings.Contains(objs[0], p) {
		t.Errorf("production objects: %v", need["productionObjects"])
	}
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.issued()
	if w.cf.Records() != 0 {
		t.Errorf("%d records are left in the zone", w.cf.Records())
	}
}

// Finding 11. A DNS profile test whose request goes away after the record was
// written still removes it, and the audit row that says the test started names
// the record and its value.
func TestDNSProfileTestRemovesItsRecordWhenTheRequestIsCancelled(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("cloudflare lab", "cf.example.test")
	w.serveZones("cf.example.test")
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	w.cf.OnChange(func(_, _ string, present bool) {
		if present {
			cancel() // the client goes away as soon as the record exists
		}
	})
	if _, err := w.app.Service.As(lifecycle.Actor{ID: "admin", Role: authz.Admin}).TestDNSProfile(ctx, p, ""); err != nil {
		t.Fatal(err)
	}
	if n := w.cf.Records(); n != 0 {
		t.Fatalf("%d test records are left in the zone", n)
	}
	if w.auditActions()["dns_profile.test.finished"] != 1 {
		t.Error("cancelled test did not record its final cleanup outcome")
	}
	var detail string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT detail FROM audit_log WHERE action='dns_profile.test.started' ORDER BY seq DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, `"record":"_acme-challenge.cf.example.test"`) || !strings.Contains(detail, `"value":"vernimp-dns-test-`) {
		t.Errorf("the audit row does not name the record and its value: %s", detail)
	}
}

// Finding 13. The head of the audit chain is stored as soon as the first row
// exists, so a crash soon after the first administrator was made is not read, at
// the next start, as the removal of the anchor.
func TestACrashRightAfterBootstrapDoesNotRaiseAnAnchorAlert(t *testing.T) {
	w := newWorld(t)
	w.admin() // the bootstrap writes the first audit rows
	anchor, err := os.ReadFile(w.cfg.Database + ".audit-anchor")
	if err != nil || len(bytes.TrimSpace(anchor)) == 0 {
		t.Fatalf("no head is stored although the chain has rows: %v", err)
	}
	// What a crash leaves: the database as it is now, the anchor as it is now,
	// and nothing from a clean shutdown.
	crashed := filepath.Join(w.dir, "crashed.db")
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `VACUUM INTO ?`, crashed); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crashed+".audit-anchor", anchor, 0o600); err != nil {
		t.Fatal(err)
	}
	w.close()
	w.cfg.Database = crashed
	w.open()
	if got := w.openAlerts(); slices.Contains(got, "audit_chain") {
		t.Errorf("open alerts after the restart: %v", got)
	}
}

// After a partial synchronous bind, read-back can settle the write journal
// even when the approval ended before recovery.
func TestCompensatingRollbackAfterRevokedApprovalAndPartialReadBack(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	saml := w.bindKind(fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry},
		[]endpoint{{w.dev.SAMLPort, "saml.lab.example.test"}})
	auth := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	standing := w.standingFor(c, 60*24, []string{saml, auth}, "renew", "deliver")
	w.dev.SetFaults(fortiosdouble.Faults{BindFailsOn: "user/setting"})
	revoked := false
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "deploy" && step == "bind" && at == engine.BeforeOutcome && !revoked {
			revoked = true
			if err := w.app.Approvals.Revoke(w.ctx, "test", standing["id"].(string)); err != nil {
				t.Errorf("revoke: %v", err)
			}
			if _, auth, saml, _ := w.dev.Selected(); saml == fortiosdouble.FactoryName || auth != fortiosdouble.FactoryName {
				t.Errorf("want the partial device write before revocation, got SAML %s and authentication %s", saml, auth)
			}
		}
		return false
	}
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if !revoked {
		t.Fatal("the hook never revoked the standing approval")
	}
	w.expect(w.deployment(), "state", "rolled_back")
	if jobs := w.jobsOfKind("rollback"); len(jobs) != 1 || jobs[0]["state"] != "succeeded" {
		t.Fatalf("compensating rollback: %v\n%s", jobs, w.jobs())
	}
	if _, auth, saml, _ := w.dev.Selected(); saml != fortiosdouble.FactoryName || auth != fortiosdouble.FactoryName {
		t.Fatalf("want the previous selections, got SAML %s and authentication %s", saml, auth)
	}
}
