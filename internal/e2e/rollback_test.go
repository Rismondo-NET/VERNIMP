package e2e_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

// fourBindings pairs the certificate with every kind the adapter offers: the
// management listener on two addresses, the authentication portal, one SAML
// entry, and one inspection profile that nothing can be probed for.
func (w *world) fourBindings() {
	w.t.Helper()
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}, {w.dev.ServicePort, "vpn.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.bindKind(fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry}, nil)
	w.bindKind(fortios.KindInspectionCert, map[string]string{fortios.ParamEntry: fortiosdouble.InspectionEntry}, nil)
}

func (w *world) places(dep map[string]any) map[string]map[string]any {
	w.t.Helper()
	out := map[string]map[string]any{}
	for _, p := range objects(dep["bindings"]) {
		out[p["kind"].(string)] = p
	}
	return out
}

// TestFourBindingsAreDeliveredAndTheManagementBindingComesLast is the product
// path of the adapter: the certificate, its intermediate, four places, each
// verified by the server's own probe where something can be probed.
func TestFourBindingsAreDeliveredAndTheManagementBindingComesLast(t *testing.T) {
	w := newWorld(t)
	w.fourBindings()
	w.issue()
	w.drive()

	fp := w.fingerprint()
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	places := w.places(dep)
	for _, kind := range []string{fortios.KindAdminServerCert, fortios.KindAuthCert} {
		w.expect(places[kind], "state", "verified")
	}
	w.expect(places[fortios.KindSAMLCert], "state", "bound")
	w.expect(places[fortios.KindSAMLCert], "readBackOnly", true)
	w.expect(places[fortios.KindSAMLCert], "verifiable", false)
	w.expect(places[fortios.KindSAMLCert], "configuredFingerprint", fp)
	// Nothing is known to serve an inspection profile's certificate: the
	// binding is made and read back, and honestly stays "bound".
	w.expect(places[fortios.KindInspectionCert], "state", "bound")
	w.expect(places[fortios.KindInspectionCert], "verifiable", false)
	w.expect(dep, "stage", "bound")

	for _, port := range []int{w.dev.Port, w.dev.ServicePort, w.dev.AuthPort, w.dev.SAMLPort} {
		got := w.probe(port)
		if got.ServedLeafFingerprint != fp {
			t.Errorf("port %d serves %s, want %s", port, got.ServedLeafFingerprint, fp)
		}
		if got.PresentedCerts < 2 {
			t.Errorf("port %d presents %d certificates; the intermediate is missing", port, got.PresentedCerts)
		}
	}
	admin, auth, saml, inspection := w.dev.Selected()
	want := "vernimp-" + fp[:12]
	if admin != want || auth != want || saml != want || !slices.Equal(inspection, []string{want}) {
		t.Errorf("selected: %s %s %s %v", admin, auth, saml, inspection)
	}
	if n := w.dev.Calls(fortiosdouble.CallCAImport); n != 1 {
		t.Errorf("intermediate imports: %d", n)
	}
	// The binding of the management channel is changed after every other one.
	writes := w.dev.Writes()
	last := ""
	for _, c := range writes {
		if strings.HasPrefix(c, "PUT ") {
			last = c
		}
	}
	if !strings.HasPrefix(last, fortiosdouble.CallBind) {
		t.Errorf("the last binding written is %q, want the management one; writes: %v", last, writes)
	}
	firstManagement := slices.IndexFunc(writes, func(c string) bool { return strings.HasPrefix(c, fortiosdouble.CallBind) })
	for i, c := range writes {
		if strings.HasPrefix(c, "PUT ") && i < firstManagement {
			continue
		}
		if strings.HasPrefix(c, "PUT ") && i > firstManagement && !strings.HasPrefix(c, fortiosdouble.CallBind) {
			t.Errorf("%q was written after the management binding", c)
		}
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

// A failed verification is a failed delivery: with the policy default the
// server restores what it replaced and proves it with its own probe.
func TestFailedVerificationIsRolledBackAndProvenByProbe(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	factory := w.dev.FactoryFingerprint()
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.issue()
	w.drive()

	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	if dep["cause"] == nil || dep["cause"] == "" {
		t.Errorf("no cause: %v", dep)
	}
	places := w.places(dep)
	w.expect(places[fortios.KindAuthCert], "state", "restored")
	// The listener that failed to verify serves the previous certificate again,
	// and the management listener was never changed.
	for _, port := range []int{w.dev.AuthPort, w.dev.Port} {
		if got := w.probe(port); got.ServedLeafFingerprint != factory {
			t.Errorf("port %d serves %s, want the previous certificate %s", port, got.ServedLeafFingerprint, factory)
		}
	}
	admin, auth, _, _ := w.dev.Selected()
	if admin != fortiosdouble.FactoryName || auth != fortiosdouble.FactoryName {
		t.Errorf("selected: %s %s", admin, auth)
	}
	if n := w.dev.Calls(fortiosdouble.CallBind); n != 0 {
		t.Errorf("the management binding was written %d times although an earlier binding failed", n)
	}
	if got := w.openAlerts(); !slices.Contains(got, "deploy_failed") {
		t.Errorf("open alerts: %v", got)
	}
	w.expect(w.get("/api/v1/certificates/"+w.certID), "verifiedBindings", float64(0))
}

// A final read proves the second bind did not apply, so compensation can
// restore the first while leaving the second at its previous selection.
func TestSecondBindingFailingRestoresTheFirst(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.bindKind(fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: fortiosdouble.SAMLEntry}, nil)
	w.dev.SetFaults(fortiosdouble.Faults{BindFailsOn: "user/setting"})
	w.issue()
	w.drive()

	w.expect(w.deployment(), "state", "rolled_back")
	if jobs := w.jobsOfKind("rollback"); len(jobs) != 1 || jobs[0]["state"] != "succeeded" {
		t.Fatalf("want successful compensation after the last bind is read back, got %v", jobs)
	}
	admin, auth, saml, _ := w.dev.Selected()
	if admin != fortiosdouble.FactoryName || auth != fortiosdouble.FactoryName || saml != fortiosdouble.FactoryName {
		t.Errorf("selected after the rollback: %s %s %s", admin, auth, saml)
	}
	factory := w.dev.FactoryFingerprint()
	for _, port := range []int{w.dev.Port, w.dev.AuthPort, w.dev.SAMLPort} {
		if got := w.probe(port); got.ServedLeafFingerprint != factory {
			t.Errorf("port %d serves %s", port, got.ServedLeafFingerprint)
		}
	}
	if !slices.Contains(w.connection().Pins, w.dev.FactoryPin()) {
		t.Errorf("the management pin was lost: %v", w.connection().Pins)
	}
}

// deployedTwice delivers a first version, then a second one, so that a
// rollback has something to restore.
func (w *world) deployedTwice() (first string) {
	w.t.Helper()
	w.issue()
	w.drive()
	first = w.fingerprint()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	if w.fingerprint() == first {
		w.t.Fatal("force renewal did not produce a new version")
	}
	w.expect(w.deployment(), "stage", "verified")
	return first
}

// The manual rollback is an admin action, journalled, and asking twice does
// not do it twice.
func TestManualRollbackRestoresThePreviousVersionOnce(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	first := w.deployedTwice()

	w.user("operator").must(403, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": "x"})
	var bindingID string
	for _, b := range objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]) {
		if b["kind"] == fortios.KindAuthCert {
			bindingID = b["id"].(string)
		}
	}
	c := w.admin()
	one := c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": bindingID})
	two := c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": bindingID})
	w.expect(one, "created", true)
	w.expect(two, "created", false)
	w.expect(two, "jobId", one["jobId"])
	writes := len(w.dev.Writes())
	w.drive()

	// The rollback restores the previous version's object everywhere the
	// delivery selected it, and the probes show it.
	for _, port := range []int{w.dev.Port, w.dev.AuthPort} {
		if got := w.probe(port); got.ServedLeafFingerprint != first {
			t.Errorf("port %d serves %s, want the first version %s", port, got.ServedLeafFingerprint, first)
		}
	}
	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	if after := len(w.dev.Writes()); after == writes {
		t.Error("the rollback wrote nothing")
	}
	// Once rolled back, asking again changes nothing on the device.
	before := len(w.dev.Writes())
	c = w.admin()
	status, _ := c.do("POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": bindingID}, nil)
	if status != 409 && status != 202 {
		t.Errorf("a second rollback answered %d", status)
	}
	w.drive()
	if after := len(w.dev.Writes()); after != before {
		t.Errorf("the repeated rollback wrote %d more requests", after-before)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

// A rollback whose answer is lost is read back, not repeated.
func TestRollbackWithLostAnswerIsReadBack(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	first := w.deployedTwice()
	binds := w.dev.Calls(fortiosdouble.CallAnyBind)

	w.dev.SetFaults(fortiosdouble.Faults{DropAfterApply: true})
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingIDOf(fortios.KindAuthCert)})
	w.drive()

	if got := w.probe(w.dev.AuthPort); got.ServedLeafFingerprint != first {
		t.Errorf("serves %s, want %s", got.ServedLeafFingerprint, first)
	}
	if n := w.dev.Calls(fortiosdouble.CallAnyBind) - binds; n != 1 {
		t.Errorf("binding writes for the rollback: %d, want 1", n)
	}
	w.expect(w.deployment(), "state", "rolled_back")
}

func (w *world) bindingIDOf(kind string) string {
	w.t.Helper()
	for _, b := range objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"]) {
		if b["kind"] == kind {
			return b["id"].(string)
		}
	}
	w.t.Fatalf("no binding of kind %s", kind)
	return ""
}

// When the rollback itself cannot be done, the delivery parks for a person
// with both causes, and an alert says so.
func TestFailedRollbackParksWithBothCauses(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal, FailBindsAfter: 1})
	w.issue()
	w.drive()

	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	msg, _ := dep["error"].(string)
	cause, _ := dep["cause"].(string)
	if msg == "" || cause == "" || msg == cause {
		t.Errorf("both causes are named: error %q, cause %q", msg, cause)
	}
	if got := w.openAlerts(); !slices.Contains(got, "deploy_failed") {
		t.Errorf("open alerts: %v", got)
	}
	// The device still selects the new certificate: that is the truth shown.
	if _, auth, _, _ := w.dev.Selected(); auth == fortiosdouble.FactoryName {
		t.Errorf("the double restored the binding although the restore was refused")
	}
	// Once the device accepts changes again, the rollback is retried and ends.
	w.dev.SetFaults(fortiosdouble.Faults{})
	var jobID string
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["kind"] == "rollback" {
			jobID = j["id"].(string)
		}
	}
	if jobID == "" {
		t.Fatalf("no rollback job: %s", w.jobs())
	}
	w.admin().must(202, "POST", "/api/v1/jobs/"+jobID+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	if _, auth, _, _ := w.dev.Selected(); auth != fortiosdouble.FactoryName {
		t.Errorf("auth-cert is %s after the retried rollback", auth)
	}
}

// Import only puts the object on the device and selects it nowhere.
func TestImportOnlyRunEndsAtImported(t *testing.T) {
	w := newWorld(t)
	w.fourBindings()
	w.issue()
	w.drive()
	before := len(w.dev.Writes())
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/import", map[string]any{"certificateId": w.certID, "versionNumber": 1})
	w.drive()
	dep := w.deployment()
	w.expect(dep, "mode", "import")
	w.expect(dep, "state", "succeeded")
	w.expect(dep, "stage", "imported")
	for _, c := range w.dev.Writes()[before:] {
		if strings.HasPrefix(c, "PUT ") {
			t.Errorf("an import-only run changed a binding: %s", c)
		}
	}
}

// What changes state outside the product's own database is in the audit log:
// the order and its finalise before they are sent, the challenge records, each
// stage and state of a delivery, and the opening and closing of alerts.
func TestStateChangesAreAudited(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false)
	w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
	w.issue()
	w.drive()
	dep := w.deployment()
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	w.drive()

	seen := map[string]int{}
	for _, e := range objects(w.admin().must(200, "GET", "/api/v1/audit", nil)["entries"]) {
		seen[e["action"].(string)]++
	}
	for _, action := range []string{"acme.order.intended", "acme.finalize.intended", "dns.record.created", "dns.record.removed",
		"deployment.staged", "deployment.imported", "deployment.bound", "deployment.verified", "deployment.state", "alert.opened", "alert.closed"} {
		if seen[action] == 0 {
			t.Errorf("no audit row %q; have %v", action, seen)
		}
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

// A delivery is its deployment row, its job and the link between them in one
// transaction: when the last write fails, the first two are not left behind.
func TestDeliveryIsOneTransaction(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	count := func(table string) int {
		var n int
		if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	deployments, jobs := count("deployments"), count("jobs")
	if _, err := w.app.DB.SQL().Exec(`CREATE TRIGGER refuse_link BEFORE UPDATE OF job_id ON deployments BEGIN SELECT RAISE(ABORT, 'link refused'); END`); err != nil {
		t.Fatal(err)
	}
	status, _ := w.admin().do("POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1}, nil)
	if status != 500 {
		t.Fatalf("status %d, want the failure to show", status)
	}
	if got := count("deployments"); got != deployments {
		t.Errorf("a deployment without a job was left behind: %d rows, was %d", got, deployments)
	}
	if got := count("jobs"); got != jobs {
		t.Errorf("a job without its deployment was left behind: %d rows, was %d", got, jobs)
	}
}

// A crashed bind left a write on the device. Even when the credential is
// subsequently rejected, recovery attempts read-back and preserves the intent
// if the device will not answer that read.
func TestDeployRecoverySkipsRejectedCredentialAndPreservesVerify(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind_control" && at == engine.BeforeOutcome
	}
	w.issue()
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want a crash after the binding write, got %v", err)
	}
	w.app.Engine.Crash = nil
	if admin, _, _, _ := w.dev.Selected(); admin == fortiosdouble.FactoryName {
		t.Fatal("the write did not happen before the crash")
	}
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
		t.Fatal(err)
	}
	w.dev.SetFaults(fortiosdouble.Faults{Status: 401})
	reads, writes := w.dev.Calls("GET "), len(w.dev.Writes())
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	steps, err := w.app.Engine.Steps(w.ctx, dep["jobId"].(string))
	if err != nil {
		t.Fatal(err)
	}
	unknown := slices.ContainsFunc(steps, func(s engine.StepRecord) bool {
		return s.Name == "bind_control" && s.State == engine.StepUnknown && s.Outcome == engine.OutcomeUnknown
	})
	if !unknown || w.dev.Calls("GET ") != reads || len(w.dev.Writes()) != writes || len(w.jobsOfKind("rollback")) != 0 {
		t.Fatalf("want unknown bind without a device call or rollback, unknown=%v reads=%d writes=%d",
			unknown, w.dev.Calls("GET ")-reads, len(w.dev.Writes())-writes)
	}
	w.admin().must(202, "POST", "/api/v1/jobs/"+dep["jobId"].(string)+"/retry", nil)
	w.drive()
	dep = w.deployment()
	w.expect(dep, "state", "needs_attention")
	job, err := w.app.Engine.Job(w.ctx, dep["jobId"].(string))
	if err != nil {
		t.Fatal(err)
	}
	steps, err = w.app.Engine.Steps(w.ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	keptVerify := slices.ContainsFunc(steps, func(s engine.StepRecord) bool {
		return s.Name == "verify" && s.State == engine.StepDone
	})
	if job.State != engine.JobNeedsAttention || !keptVerify || w.dev.Calls("GET ") != reads || len(w.jobsOfKind("rollback")) != 0 {
		t.Fatalf("retry with rejected credential: job=%s kept verification=%v new reads=%d", job.State, keptVerify, w.dev.Calls("GET ")-reads)
	}
	if err, _ := dep["error"].(string); !strings.Contains(err, "credential was rejected") {
		t.Fatalf("the gate cause was lost: %q", err)
	}
}

// A restored or paused consumer may already have an interrupted delivery.
func TestPausedConsumerWithUnknownBindResumesWithoutContact(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind_control" && at == engine.AfterIntent
	}
	w.issue()
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want a crash after the bind intent, got %v", err)
	}
	w.app.Engine.Crash = nil
	c := w.admin()
	pausePath := "/api/v1/consumers/" + w.consumerID + "/paused"
	c.must(204, "PUT", pausePath, map[string]any{"paused": true})
	calls := w.dev.Calls("")
	// A concurrent rejection cannot make a paused delivery consume a retry or park.
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		w.clk.Advance(time.Minute)
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
	}
	dep := w.deployment()
	job, err := w.app.Engine.Job(w.ctx, dep["jobId"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if job.State != engine.JobQueued || w.dev.Calls("") != calls || slices.Contains(w.openAlerts(), "deploy_failed") {
		t.Fatalf("paused delivery: job=%s new calls=%d alerts=%v", job.State, w.dev.Calls("")-calls, w.openAlerts())
	}
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusOK, ""); err != nil {
		t.Fatal(err)
	}
	c.must(204, "PUT", pausePath, map[string]any{"paused": false})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.deployment(), "state", "succeeded")
}

func TestRetryDeliveryWaitsForParkedRollbackWithUnknownRestore(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.setPolicy(false)
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "rollback" && step == "restore" && at == engine.BeforeOutcome
	}
	c := w.admin()
	rollback := c.must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/rollback", nil)
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want unknown restore after crash, got %v", err)
	}
	w.app.Engine.Crash = nil
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	rollbackID := rollback["jobId"].(string)
	w.expect(w.job(rollbackID), "state", "needs_attention")
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusOK, ""); err != nil {
		t.Fatal(err)
	}
	calls := w.dev.Calls("")
	out := c.must(409, "POST", "/api/v1/jobs/"+dep["jobId"].(string)+"/retry", nil)
	ev := w.expectCause(out["cause"], "rollback_outcome_unknown", "warning")
	if ev["jobId"] != rollbackID || w.dev.Calls("") != calls {
		t.Fatalf("retry should identify rollback %s before contact, evidence=%v", rollbackID, ev)
	}
	c.must(202, "POST", "/api/v1/jobs/"+rollbackID+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	c.must(202, "POST", "/api/v1/jobs/"+dep["jobId"].(string)+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
}
