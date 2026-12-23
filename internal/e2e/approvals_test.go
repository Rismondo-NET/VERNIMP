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
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// The production gate: an action is a production action when any object it
// involves is production, and it then needs an approval that covers it.

// productionWorld is a world whose certificate is production: its CA and its
// device are lab doubles, so a "production" action can be seen reaching them.
func productionWorld(t *testing.T, o options) *world {
	t.Helper()
	w := newWorld(t)
	o.certEnvironment = "production"
	w.configure(o)
	return w
}

func (w *world) singleUse(c *client, action string, objects ...[2]string) map[string]any {
	w.t.Helper()
	var refs []map[string]any
	for _, o := range objects {
		refs = append(refs, map[string]any{"type": o[0], "id": o[1]})
	}
	return w.approve(c, map[string]any{"kind": "single_use", "action": action, "objects": refs, "reason": "test"})
}

func (w *world) standing(c *client, minutes int, actions ...string) map[string]any {
	w.t.Helper()
	return w.approve(c, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{w.bindingID},
		"actions": actions, "expiresInMinutes": minutes, "reason": "test"})
}

// outbound is what has reached the doubles so far.
func (w *world) outbound() (ca, device int) {
	if w.ca != nil {
		ca = w.ca.Requests("")
	}
	if w.dev != nil {
		device = w.dev.Calls("")
	}
	return ca, device
}

// refusedFor expects a 403 that says an approval is missing, and nothing sent.
func (w *world) refusedFor(c *client, method, path string, body any, contains string) {
	w.t.Helper()
	ca, dev := w.outbound()
	status, out := c.do(method, path, body, nil)
	msg, _ := out["error"].(string)
	if status != 403 || !strings.Contains(msg, "approval") || !strings.Contains(msg, contains) {
		w.t.Errorf("%s %s: %d %q, want a refusal for want of an approval that mentions %q", method, path, status, msg, contains)
	}
	if ca2, dev2 := w.outbound(); ca2 != ca || dev2 != dev {
		w.t.Errorf("%s %s: refused, yet %d CA requests and %d device calls followed", method, path, ca2-ca, dev2-dev)
	}
}

func (w *world) approvals(c *client) map[string]map[string]any {
	w.t.Helper()
	out := map[string]map[string]any{}
	for _, a := range objects(c.must(200, "GET", "/api/v1/approvals", nil)["approvals"]) {
		out[a["id"].(string)] = a
	}
	return out
}

func (w *world) auditActions() map[string]int {
	w.t.Helper()
	counts := map[string]int{}
	rows, err := w.app.DB.SQL().QueryContext(w.ctx, `SELECT action FROM audit_log`)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			w.t.Fatal(err)
		}
		counts[a]++
	}
	return counts
}

// Every production action is refused without an approval, says which approval is
// missing, and nothing reaches the CA, the DNS service or the device.
func TestEachProductionActionIsRefusedWithoutApprovalAndBeforeAnyOutboundCall(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	cert, consumer := w.certID, w.consumerID

	// First issue of a production certificate.
	w.refusedFor(c, "POST", "/api/v1/certificates/"+cert+"/issue", nil, "single-use")
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "issue", "certificateId": cert})
	w.expect(need, "production", true)
	w.expect(need, "required", "single_use")
	w.expect(need, "covered", false)

	// Get a version delivered, then take every approval away again.
	w.singleUse(c, "issue", [2]string{"certificate", cert})
	standing := w.standing(c, 60, "deliver")
	c.must(202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	c.must(200, "POST", "/api/v1/approvals/"+standing["id"].(string)+"/revoke", w.approvalRevokeBody(standing["id"].(string)))
	binding := w.bindingID

	w.refusedFor(c, "POST", "/api/v1/certificates/"+cert+"/force-renew", nil, "force_renew")
	w.refusedFor(c, "POST", "/api/v1/consumers/"+consumer+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1}, "deliver")
	w.refusedFor(c, "POST", "/api/v1/consumers/"+consumer+"/deploy", map[string]any{"bindingId": binding}, "deliver")
	w.refusedFor(c, "POST", "/api/v1/consumers/"+consumer+"/import", map[string]any{"certificateId": cert, "versionNumber": 1}, "import_only")
	w.refusedFor(c, "POST", "/api/v1/consumers/"+consumer+"/rollback", map[string]any{"bindingId": binding}, "rollback")
	w.refusedFor(c, "POST", "/api/v1/deployments/"+w.deployment()["id"].(string)+"/rollback", nil, "rollback")
	// A new pairing: another place on the same consumer.
	w.refusedFor(c, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": cert, "kind": fortios.KindAuthCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.ServicePort, "sni": "auth.lab.example.test"}}}, "pair")

	// The delivery preview says it too.
	prev := c.must(200, "POST", "/api/v1/consumers/"+consumer+"/preview", map[string]any{"bindingId": binding})
	ap, _ := prev["approval"].(map[string]any)
	if ap["production"] != true || ap["covered"] != false || !strings.Contains(ap["message"].(string), "no approval covers it") {
		t.Errorf("the delivery preview: %v", ap)
	}
	// Every refusal is in the audit log.
	if got := w.auditActions()["approval.refused"]; got == 0 {
		t.Error("no refusal was audited")
	}
}

// A single-use approval is spent in the transaction that records the intent. A
// crash right after leaves the work to be finished without a second approval,
// and the one approval never allows a second job.
func TestSingleUseApprovalIsSpentOnceAlsoAcrossARestart(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	cert := w.certID
	a := w.singleUse(c, "force_renew", [2]string{"certificate", cert})
	// The first issue needs its own approval.
	w.singleUse(c, "issue", [2]string{"certificate", cert})
	c.must(202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("versions: %d", w.versionCount())
	}

	crashed := false
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "issue" && step == "finalize" && at == engine.AfterIntent && !crashed {
			crashed = true
			return true
		}
		return false
	}
	c.must(202, "POST", "/api/v1/certificates/"+cert+"/force-renew", nil)
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("expected the simulated crash, got %v", err)
	}
	// The approval was spent with the intent, before the crash.
	got := w.approvals(w.admin())[a["id"].(string)]
	w.expect(got, "state", "used")
	job := got["usedBy"].(string)
	w.restart()
	w.app.Engine.Crash = nil
	w.drive()
	if w.versionCount() != 2 {
		t.Fatalf("versions after the restart: %d\n%s", w.versionCount(), w.jobs())
	}
	jobs := objects(w.get("/api/v1/jobs")["jobs"])
	var forced map[string]any
	for _, j := range jobs {
		if j["id"] == job {
			forced = j
		}
	}
	if forced == nil || forced["state"] != "succeeded" || forced["approvalId"] != a["id"] {
		t.Errorf("the job the approval was spent for: %v", forced)
	}
	// Used once, for one job: a second forced renewal needs another approval.
	c = w.admin()
	w.refusedFor(c, "POST", "/api/v1/certificates/"+cert+"/force-renew", nil, "force_renew")
	w.expect(w.approvals(c)[a["id"].(string)], "state", "used")
	if n := w.auditActions()["approval.used"]; n != 2 {
		t.Errorf("approval.used rows: %d, want 2 (the issue and the force renewal)", n)
	}
}

func TestProductionRollbackApprovalNamesTheExactDelivery(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.standing(c, 60, "deliver")
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	older, err := store.GetDeployment(w.ctx, w.app.DB.SQL(), dep["id"].(string))
	backupOK(t, err)

	// A newer delivery without a saved plan leaves the older rollback eligible.
	newer := older
	newer.ID, newer.JobID, newer.State = store.NewID("dep"), "", "needs_attention"
	newer.Created, newer.Updated = w.clk.Now(), w.clk.Now()
	backupOK(t, store.CreateDeployment(w.ctx, w.app.DB.SQL(), newer))
	path := "/api/v1/deployments/" + older.ID + "/rollback"
	binding := [2]string{"binding", w.bindingID}
	wrong := w.singleUse(c, "rollback", [2]string{"deployment", newer.ID}, binding)
	w.refusedFor(c, "POST", path, nil, older.ID)
	right := w.singleUse(c, "rollback", [2]string{"deployment", older.ID}, binding)

	// Even the correct grant cannot invalidate a newer saved plan.
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), older.ID)
	backupOK(t, err)
	p := places[0]
	p.DeploymentID, p.State = newer.ID, store.BindPlanned
	backupOK(t, store.CreateDeploymentBinding(w.ctx, w.app.DB.SQL(), p))
	ca, device := w.outbound()
	refusal := c.must(409, "POST", path, nil)
	if !strings.Contains(refusal["error"].(string), newer.ID) {
		t.Fatalf("rollback conflict does not name the newer delivery: %v", refusal)
	}
	if afterCA, afterDevice := w.outbound(); afterCA != ca || afterDevice != device {
		t.Fatal("the blocked rollback made an outbound call")
	}
	approvals := w.approvals(c)
	w.expect(approvals[wrong["id"].(string)], "state", "active")
	w.expect(approvals[right["id"].(string)], "state", "active")
}

// An approval for A does not allow B, and one for an action does not allow
// another action on the same object.
func TestApprovalForOneObjectOrActionAllowsNoOther(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	// A second production certificate.
	other := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "other", "names": []string{"other.lab.example.test"},
		"caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "production", "keyPolicy": "ecdsa-p256"}))
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.refusedFor(c, "POST", "/api/v1/certificates/"+other+"/issue", nil, other)
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	// An approval for import_only on the certificate is not a force renewal.
	w.drive()
	w.singleUse(c, "import_only", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
	w.refusedFor(c, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil, "force_renew")
}

// A standing approval that is revoked or has expired stops unattended renewal:
// nothing is ordered, and an alert says which approval is missing. A new one
// lets the renewal go on, and the alert closes.
func TestRevokedOrExpiredStandingApprovalStopsUnattendedRenewal(t *testing.T) {
	for _, how := range []string{"revoked", "expired"} {
		t.Run(how, func(t *testing.T) {
			w := productionWorld(t, options{})
			c := w.admin()
			w.singleUse(c, "issue", [2]string{"certificate", w.certID})
			life := 60 * 24 * 89 // the revoked one is still within its life when it matters
			if how == "expired" {
				life = 60 // and the expired one is not
			}
			s := w.standing(c, life, "renew", "deliver", "retry", "rollback_compensating")
			c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
			w.drive()
			w.expect(w.deployment(), "stage", "verified")
			v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
			if err != nil {
				t.Fatal(err)
			}
			if how == "revoked" {
				c.must(200, "POST", "/api/v1/approvals/"+s["id"].(string)+"/revoke", w.approvalRevokeBody(s["id"].(string)))
			}
			orders := w.ca.Requests(pebbletest.PathNewOrder)
			w.clk.Set(v.NotAfter.AddDate(0, 0, -10)) // inside the renewal window, past the hour of the approval
			w.drive()
			if got := w.ca.Requests(pebbletest.PathNewOrder); got != orders {
				t.Fatalf("%d orders were placed without an approval", got-orders)
			}
			if got := w.openAlerts(); !slices.Contains(got, "approval_missing") {
				t.Errorf("open alerts: %v", got)
			}
			alerts := objects(w.get("/api/v1/alerts")["alerts"])
			named := false
			for _, a := range alerts {
				if strings.HasPrefix(a["condition"].(string), "approval_missing") && strings.Contains(a["message"].(string), "standing approval") {
					named = true
				}
			}
			if !named {
				t.Errorf("no alert names the missing standing approval: %v", alerts)
			}
			// A new standing approval lets it go on.
			w.standing(w.admin(), 60*24*40, "renew", "deliver", "retry", "rollback_compensating")
			if err := w.driveUntil(func() bool { return w.versionCount() >= 2 }); err != nil {
				t.Fatal(err)
			}
			if got := w.openAlerts(); slices.Contains(got, "approval_missing") {
				t.Errorf("the alert stayed open: %v", got)
			}
		})
	}
}

// A job that was queued under a standing approval is parked, with a message
// that names what is missing, when the approval is gone before it runs.
func TestQueuedJobParksWhenItsStandingApprovalIsRevoked(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.approve(c, map[string]any{"kind": "standing", "certificateId": w.certID, "actions": []string{"renew", "retry"}, "expiresInMinutes": 60 * 24 * 89, "reason": "test"})
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	v, _ := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	w.clk.Set(v.NotAfter.AddDate(0, 0, -10))
	if err := w.app.Service.Schedule(w.ctx); err != nil { // schedules the renewal; the job is queued
		t.Fatal(err)
	}
	var queued map[string]any
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["state"] == "queued" {
			queued = j
		}
	}
	if queued == nil {
		t.Fatalf("no renewal job is queued\n%s\nalerts: %v", w.jobs(), w.get("/api/v1/alerts"))
	}
	standing := queued["approvalId"].(string)
	if standing == "" {
		t.Fatal("the renewal job has no approval")
	}
	c = w.admin() // the sessions of the days before have ended
	c.must(200, "POST", "/api/v1/approvals/"+standing+"/revoke", w.approvalRevokeBody(standing))
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	var job map[string]any
	for _, j := range objects(w.get("/api/v1/jobs")["jobs"]) {
		if j["id"] == queued["id"] {
			job = j
		}
	}
	if job["state"] != "needs_attention" || !strings.Contains(job["error"].(string), "needs approval") || !strings.Contains(job["error"].(string), standing) {
		t.Errorf("the job: %v", job)
	}
	if got := w.ca.Requests(pebbletest.PathNewOrder); got != orders {
		t.Errorf("the parked job placed an order")
	}
	// D13: the same fact as a cause. Waiting for an approval is not an error.
	cv, _ := job["cause"].(map[string]any)
	if cv["code"] != "approval_missing" || cv["severity"] != "warning" || !strings.Contains(cv["summary"].(string), "approval") {
		t.Errorf("the job's cause: %v", job["cause"])
	}
	if ev, _ := cv["evidence"].(map[string]any); ev["action"] == nil || ev["why"] == nil {
		t.Errorf("the evidence of the missing approval: %v", cv["evidence"])
	}
}

// Older versions let a consumer declare its own environment. The approval gate
// must still protect production consumers left in that state after an upgrade.
func (w *world) legacyProductionConsumer(c *client) string {
	w.t.Helper()
	prod := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "prod consumer", "adapter": fortios.Type,
		"connectionProfileId": w.connID}))
	w.markLegacyConsumerProduction(prod)
	return prod
}

func (w *world) markLegacyConsumerProduction(id string) {
	w.t.Helper()
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE consumers SET environment='production' WHERE id=?`, id); err != nil {
		w.t.Fatal(err)
	}
}

// One production object among lab ones makes the action a production action.
func TestLabObjectsMixedWithOneProductionObjectAreAProductionAction(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	w.issue()
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	// Nothing production yet: a plain lab redeploy needs no approval.
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	// A production consumer, with a lab certificate, CA and device.
	prod := w.legacyProductionConsumer(c)
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "deliver", "certificateId": w.certID, "consumerId": prod})
	w.expect(need, "production", true)
	objs, _ := need["productionObjects"].([]any)
	if len(objs) != 1 || !strings.Contains(objs[0].(string), prod) {
		t.Errorf("production objects: %v", need["productionObjects"])
	}
	// And the lab consumer is still not one.
	need = c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "deliver", "certificateId": w.certID, "consumerId": w.consumerID})
	w.expect(need, "production", false)
	w.expect(need, "required", "none")
}

// Pairing a certificate with a consumer whose adapter receives the private key
// needs a single-use approval in every environment.
func TestPairingForAKeyReceivingTargetNeedsASingleUseApprovalEvenInTheLab(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	body := map[string]any{"certificateId": w.certID, "kind": fortios.KindAdminServerCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.Port, "sni": "fw.lab.example.test"}}}
	w.refusedFor(c, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", body, "single-use")
	// A standing approval is not enough for it, whatever it says.
	status, _ := c.do("POST", "/api/v1/approvals", map[string]any{"password": adminPassword, "kind": "standing", "certificateId": w.certID, "scopeHash": w.standingScopeHash(c, w.certID), "actions": []string{"pair"}}, nil)
	if status != 400 {
		t.Errorf("a standing approval for pairing: %d", status)
	}
	a := w.approvePair(c, w.certID, w.consumerID, fortios.KindAdminServerCert, nil)
	c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", body)
	w.expect(w.approvals(c)[a["id"].(string)], "state", "used")
	// The approval is gone: another pairing needs another.
	w.refusedFor(c, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAuthCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.ServicePort, "sni": "auth.lab.example.test"}}}, "single-use")
}

// Where VERNIMP asks every time, approvals are given by an administrator in a
// session who types the password again; viewers and operators cannot, and nobody
// can without it.
func TestApprovalsNeedAnAdministratorWhoTypesThePasswordAgain(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.askAgain("always")
	body := func(password string) map[string]any {
		b := map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]any{{"type": "certificate", "id": w.certID}}}
		if password != "" {
			b["password"] = password
		}
		return b
	}
	for _, role := range []string{"viewer", "operator"} {
		c := w.user(role)
		if status, out := c.do("POST", "/api/v1/approvals", body(userPassword), nil); status != 403 || out["error"] != "your role does not allow this" {
			t.Errorf("%s: %d %v", role, status, out)
		}
		c.must(200, "GET", "/api/v1/approvals", nil)
	}
	c := w.admin()
	if status, _ := c.do("POST", "/api/v1/approvals", body(""), nil); status != 400 {
		t.Errorf("without the password: %d", status)
	}
	if status, out := c.do("POST", "/api/v1/approvals", body("CANARY-not-the-password"), nil); status != 403 {
		t.Errorf("with a wrong password: %d %v", status, out)
	}
	if n := len(w.approvals(c)); n != 0 {
		t.Errorf("%d approvals were created without the password", n)
	}
	a := c.must(201, "POST", "/api/v1/approvals", body(adminPassword))
	w.expect(a, "state", "active")
	// Revoking is an administrator's too.
	op := w.user("operator")
	if status, _ := op.do("POST", "/api/v1/approvals/"+a["id"].(string)+"/revoke", nil, nil); status != 403 {
		t.Errorf("an operator revoked an approval: %d", status)
	}
	c.must(200, "POST", "/api/v1/approvals/"+a["id"].(string)+"/revoke", w.approvalRevokeBody(a["id"].(string)))
	if status, _ := c.do("POST", "/api/v1/approvals/"+a["id"].(string)+"/revoke", w.approvalRevokeBody(a["id"].(string)), nil); status != 400 {
		t.Errorf("revoking twice: %d", status)
	}
	// A revoked approval allows nothing.
	w.refusedFor(c, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil, "issue")
	// The audit log has the whole story, and not the password.
	counts := w.auditActions()
	for _, action := range []string{"approval.created", "approval.revoked", "approval.refused", "session.reauthenticate"} {
		if counts[action] == 0 {
			t.Errorf("no %s row in the audit log", action)
		}
	}
}

// An approval that nobody used is noticed when it expires.
func TestExpiredApprovalIsAuditedAndAllowsNothing(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	a := c.must(201, "POST", "/api/v1/approvals", map[string]any{"password": adminPassword, "kind": "single_use", "action": "issue",
		"objects": []map[string]any{{"type": "certificate", "id": w.certID}}, "expiresInMinutes": 10})
	w.clk.Advance(11 * time.Minute)
	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	w.expect(w.approvals(c)[a["id"].(string)], "state", "expired")
	if w.auditActions()["approval.expired"] != 1 {
		t.Errorf("approval.expired rows: %d", w.auditActions()["approval.expired"])
	}
	w.refusedFor(c, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil, "issue")
	// Too long a life is refused.
	status, _ := c.do("POST", "/api/v1/approvals", map[string]any{"password": adminPassword, "kind": "single_use", "action": "issue",
		"objects": []map[string]any{{"type": "certificate", "id": w.certID}}, "expiresInMinutes": 60 * 25}, nil)
	if status != 400 {
		t.Errorf("a single-use approval for 25 hours: %d", status)
	}
}

// Replacing the pins of a connection profile decides whom the manager trusts
// as the device. It is audited, an administrator's, and for a profile that a
// production consumer uses it is a production action: a single-use approval
// naming the profile, spent with the change.
func TestReplacingPinsIsAuditedAndAProductionActionForAProductionConsumer(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/pins"
	got := c.must(200, "GET", path, nil)
	before := stringsOf(got["pins"])
	if len(before) == 0 {
		t.Fatalf("the profile has no pin: %v", got)
	}
	w.expect(objectOf(got["approval"]), "required", "none")
	newPin := strings.Repeat("ab", 32)

	// Bad input and the wrong role.
	if status, _ := c.do("PUT", path, map[string]any{"pins": []string{"not-a-pin"}}, nil); status != 400 {
		t.Errorf("a bad pin: %d", status)
	}
	if status, _ := c.do("PUT", path, map[string]any{"pins": []string{}}, nil); status != 400 {
		t.Errorf("no pin and no trusted chain: %d", status)
	}
	if status, _ := w.user("operator").do("PUT", path, map[string]any{"pins": []string{newPin}}, nil); status != 403 {
		t.Errorf("an operator replaced pins: %d", status)
	}

	// In the lab it needs no approval; the audit row has both sets.
	out := c.must(200, "PUT", path, map[string]any{"pins": []string{strings.ToUpper(newPin), newPin}})
	if after := stringsOf(out["pins"]); len(after) != 1 || after[0] != newPin {
		t.Errorf("pins after: %v", after)
	}
	var detail string
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT detail FROM audit_log WHERE action='connection_profile.pins_replaced' ORDER BY seq DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatalf("no audit row: %v", err)
	}
	if !strings.Contains(detail, newPin) || !strings.Contains(detail, before[0]) {
		t.Errorf("the audit row does not say what changed: %s", detail)
	}

	// A production consumer on the profile makes it a production action.
	prod := w.legacyProductionConsumer(c)
	got = c.must(200, "GET", path, nil)
	need := objectOf(got["approval"])
	w.expect(need, "production", true)
	w.expect(need, "required", "single_use")
	if status, out := c.do("PUT", path, map[string]any{"pins": before}, nil); status != 403 || !strings.Contains(out["error"].(string), "approval") {
		t.Errorf("without an approval: %d %v", status, out)
	}
	if now := stringsOf(c.must(200, "GET", path, nil)["pins"]); len(now) != 1 || now[0] != newPin {
		t.Errorf("the refused change changed the pins: %v", now)
	}
	a := w.singleUse(c, "pin_change", [2]string{"connection_profile", w.connID})
	c.must(200, "PUT", path, map[string]any{"pins": before})
	if now := stringsOf(c.must(200, "GET", path, nil)["pins"]); len(now) != len(before) || now[0] != before[0] {
		t.Errorf("pins after the approved change: %v", now)
	}
	w.expect(w.approvals(c)[a["id"].(string)], "state", "used")
	if status, _ := c.do("PUT", path, map[string]any{"pins": []string{newPin}}, nil); status != 403 {
		t.Errorf("the approval was used twice: %d", status)
	}
	_ = prod
}

func stringsOf(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, e := range list {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

func objectOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// Health says, to anyone, whether the first administrator is still to be made.
func TestHealthSaysWhetherBootstrapIsRequired(t *testing.T) {
	w := newWorld(t)
	c := w.newClient()
	w.expect(c.must(200, "GET", "/api/v1/health", nil), "bootstrapRequired", true)
	w.admin()
	w.expect(c.must(200, "GET", "/api/v1/health", nil), "bootstrapRequired", false)
}
