package e2e_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func reissuePath(ca string) string { return "/api/v1/ca-profiles/" + ca + "/reissue" }

// reissueBody names every certificate of a review that can be reissued.
func reissueBody(review map[string]any, target, key string) map[string]any {
	chosen := []map[string]any{}
	for _, i := range objects(review["items"]) {
		if i["blocker"] == "" {
			chosen = append(chosen, map[string]any{"certificateId": i["certificateId"], "review": i["review"]})
		}
	}
	return map[string]any{"targetCaProfileId": target, "keyPolicy": key, "certificates": chosen}
}

func (w *world) reissue(ca string) (map[string]any, map[string]int) {
	w.t.Helper()
	r, _ := w.get(reissuePath(ca))["reissue"].(map[string]any)
	states := map[string]int{}
	for _, i := range objects(r["items"]) {
		states[i["state"].(string)]++
	}
	return r, states
}

// A production certificate moves to another CA and key type. The approval of
// the start is enough for its order and its delivery, a restart in between
// orders nothing twice, and the replaced version is revoked at its own CA.
func TestCAReissueMovesAProductionCertificate(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	cert := "/api/v1/certificates/" + w.certID
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", cert+"/issue", nil)
	w.drive()
	old, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	next := id(w, c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("next ca", nil)))

	choice := map[string]any{"targetCaProfileId": next, "keyPolicy": "rsa-3072"}
	w.user("operator").must(403, "POST", reissuePath(w.caID)+"/review", choice)
	review := c.must(200, "POST", reissuePath(w.caID)+"/review", choice)
	item := objects(review["items"])[0]
	w.expect(item, "blocker", "")
	w.expect(item, "production", true)
	if n := len(objects(item["targets"])); n != 1 {
		t.Fatalf("the review names %d targets, want one", n)
	}
	body := reissueBody(review, next, "rsa-3072")
	w.askAgain("always")
	c.must(400, "POST", reissuePath(w.caID), body)
	c.must(403, "POST", reissuePath(w.caID), with(body, "ownPassword", "wrong"))
	if r, _ := w.reissue(w.caID); r != nil {
		t.Fatal("a refused start left a reissue")
	}
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	started := c.must(200, "POST", reissuePath(w.caID), with(body, "ownPassword", adminPassword))["reissue"].(map[string]any)
	c = w.admin()
	c.must(409, "POST", reissuePath(w.caID), with(body, "ownPassword", adminPassword))
	c.must(409, "DELETE", "/api/v1/ca-profiles/"+next, map[string]any{"confirmName": "next ca"})

	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	w.restart()
	w.drive()
	if n := w.ca.Requests(pebbletest.PathNewOrder) - orders; n != 1 {
		t.Fatalf("%d orders for one certificate", n)
	}
	r, states := w.reissue(w.caID)
	w.expect(r, "id", started["id"])
	w.expect(r, "state", "finished")
	if states["done"] != 1 {
		t.Fatalf("not done: %v\n%s", r, w.jobs())
	}
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.deployment(), "versionNumber", 2.0)
	detail := w.get(cert)
	w.expect(detail, "caProfileId", next)
	w.expect(detail, "keyPolicy", "rsa-3072")
	for _, v := range objects(detail["versions"]) {
		want := any(nil)
		if v["id"] == old.ID {
			want = w.caID
		}
		w.expect(v, "caProfileId", want)
	}

	c = w.admin()
	revoke := map[string]any{"caProfileId": next, "fingerprint": old.Fingerprint, "typedName": detail["name"], "reasonCode": 4}
	w.approve(c, map[string]any{"kind": "single_use", "action": "acme_revoke_version", "objects": []map[string]any{
		{"type": "certificate", "id": w.certID}, {"type": "ca_profile", "id": w.caID}, {"type": "version", "id": old.ID}, {"type": "revocation_reason", "id": "4"}}})
	path := cert + "/versions/" + old.ID + "/revoke-acme"
	c.must(400, "POST", path, revoke)
	w.expect(c.must(200, "POST", path, with(revoke, "caProfileId", w.caID)), "state", "revoked")
}

// While the CA limits the rate, no more than the open orders wait, and
// nothing is sent. Afterwards every certificate is ordered once.
func TestCAReissueWaitsForTheRateLimit(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	for n := range 4 {
		w.mustCert(fmt.Sprintf("reissued %d", n), []string{fmt.Sprintf("r%d.lab.example.test", n)}, w.dnsID)
	}
	c := w.admin()
	for _, cert := range objects(w.get("/api/v1/certificates")["certificates"]) {
		c.must(202, "POST", "/api/v1/certificates/"+cert["id"].(string)+"/issue", nil)
	}
	w.drive()
	w.clk.Advance(time.Hour)
	c = w.admin()
	before := w.ca.Requests(pebbletest.PathNewOrder)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRateLimited, RetryAfter: "300"})
	review := c.must(200, "POST", reissuePath(w.caID)+"/review", map[string]any{})
	c.must(200, "POST", reissuePath(w.caID), reissueBody(review, "", ""))
	if err := w.driveUntil(func() bool { return w.ca.Requests(pebbletest.PathNewOrder) > before }); err != nil {
		t.Fatal(err)
	}
	limited := w.ca.Requests(pebbletest.PathNewOrder)
	w.clk.Advance(290 * time.Second)
	for range 3 {
		if _, err := w.step(); err != nil {
			t.Fatal(err)
		}
	}
	if _, states := w.reissue(w.caID); states["ordering"] != 3 || states["waiting"] != 2 || w.ca.Requests(pebbletest.PathNewOrder) != limited {
		t.Fatalf("during the pause: %v, %d further orders", states, w.ca.Requests(pebbletest.PathNewOrder)-limited)
	}
	w.drive()
	if r, states := w.reissue(w.caID); r["state"] != "finished" || states["done"] != 5 || w.versionCount() != 10 {
		t.Fatalf("after the pause: %v %v with %d versions\n%s", r["state"], states, w.versionCount(), w.jobs())
	}
}

var caReissueRoutes = []string{
	"GET /api/v1/ca-profiles/{id}/reissue",
	"POST /api/v1/ca-profiles/{id}/reissue",
	"POST /api/v1/ca-profiles/{id}/reissue/review",
	"POST /api/v1/ca-profiles/{id}/reissue/reauth",
	"POST /api/v1/ca-reissues/{id}/state",
}

func TestDirectoryAdministratorStartsCAReissue(t *testing.T) { exerciseCAReissue(t) }

func exerciseCAReissue(t *testing.T) *world {
	t.Helper()
	w := productionWorld(t, options{noBinding: true})
	admin := w.admin()
	w.singleUse(admin, "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	caID := w.caID
	review := c.must(200, "POST", reissuePath(caID)+"/review", map[string]any{"keyPolicy": "rsa-3072"})
	body := reissueBody(review, "", "rsa-3072")
	proof, _ := confirm(w, d, c, reissuePath(caID)+"/reauth", body, entradouble.Admin)
	c.must(403, "POST", reissuePath(caID), with(reissueBody(review, caID, "rsa-3072"), "reauthId", proof))
	proof, _ = confirm(w, d, c, reissuePath(caID)+"/reauth", body, entradouble.Admin)
	c.must(200, "POST", reissuePath(caID), with(body, "reauthId", proof))
	if w.count(`SELECT count(*) FROM approvals WHERE action='reissue_deliver' AND state='active'`) != 1 {
		t.Fatal("no approval for the production certificate")
	}
	started := c.must(200, "GET", reissuePath(caID), nil)["reissue"].(map[string]any)
	w.expect(started, "state", "running")
	c.must(200, "POST", "/api/v1/ca-reissues/"+started["id"].(string)+"/state", map[string]any{"state": "stopped"})
	w.expect(c.must(200, "GET", reissuePath(caID), nil)["reissue"].(map[string]any), "state", "stopped")
	return w
}

func TestTenantCAReissue(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	configureAlpha(t, s.world, s.a, alpha)
	now := s.clk.Now()
	cellOK(t, store.CreateVersion(s.ctx, s.cell("alpha"), store.Version{ID: "ver_first", CertificateID: s.certID, OrderID: "order", LeafPEM: "-", ChainPEM: "-",
		KeySecretID: "key", Fingerprint: "first", Serial: "01", NotBefore: now, NotAfter: now.Add(90 * 24 * time.Hour), Created: now}))
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	path := reissuePath(s.caID)
	s.want(beta, 404, "GET", path, nil)
	s.want(beta, 404, "POST", path+"/review", map[string]any{})
	body := reissueBody(alpha.must(t, 200, "POST", path+"/review", map[string]any{}), "", "")
	s.want(beta, 404, "POST", path, body)
	started := alpha.must(t, 200, "POST", path, body)["reissue"].(map[string]any)
	state := "/api/v1/ca-reissues/" + started["id"].(string) + "/state"
	s.want(beta, 404, "POST", state, map[string]any{"state": "stopped"})
	const open = `SELECT count(*) FROM ca_reissues WHERE state='running'`
	if s.count(s.cell("alpha"), open) != 1 || s.count(s.cell("beta"), open) != 0 || s.count(s.a.DB.SQL(), open) != 0 {
		t.Fatal("the reissue is not the tenant's alone")
	}
	s.want(alpha, 200, "POST", state, map[string]any{"state": "stopped"})
	if s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='ca_reissue.stopped'`) != 1 {
		t.Fatal("the stop is not in the tenant's journal")
	}
}

// The CA is renewed after the order was admitted and its approval was spent,
// and before it is signed.
func TestCAReissueIsNotSignedByARenewedCA(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Root renewed during a reissue", "environment": "lab", "caValidityDays": 400, "leafValidityDays": 30}))
	leaf, _ := issueFromCA(w, caID, "Leaf of a reissue")
	w.certID = leaf.CertificateID
	cert := "/api/v1/certificates/" + w.certID
	c.must(204, "PUT", cert+"/paused", map[string]any{"paused": false})
	sql := func(query string, args ...any) {
		t.Helper()
		_, err := w.app.DB.SQL().ExecContext(w.ctx, query, args...)
		backupOK(t, err)
	}
	sql(`UPDATE certificates SET environment='production' WHERE id=?`, w.certID)
	job := func() engine.Job {
		t.Helper()
		var jobID string
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT job_id FROM ca_reissue_items ORDER BY rowid DESC LIMIT 1`).Scan(&jobID))
		j, err := w.app.Engine.Job(w.ctx, jobID)
		backupOK(t, err)
		return j
	}
	order := func() engine.Job {
		t.Helper()
		body := reissueBody(c.must(200, "POST", reissuePath(caID)+"/review", map[string]any{"targetCaProfileId": caID, "keyPolicy": ""}), caID, "")
		c.must(200, "POST", reissuePath(caID), with(body, "ownPassword", adminPassword))
		backupOK(t, w.app.Service.Schedule(w.ctx))
		return job()
	}
	renew := func(generation int) {
		c.must(200, "POST", issuingCAsPath+"/"+caID+"/renewal", map[string]any{"expectedGeneration": generation})
	}
	refused := func(when string) {
		t.Helper()
		w.drive()
		r, states := w.reissue(caID)
		reason, _ := objects(r["items"])[0]["reason"].(string)
		if states["failed"] != 1 || w.versionCount() != 1 || !strings.Contains(reason, "The CA was renewed after") || !strings.Contains(reason, "needs a new review") {
			t.Fatalf("%s: %d versions, %v\n%s", when, w.versionCount(), r, w.jobs())
		}
	}

	j := order()
	var grant string
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT state FROM approvals WHERE id=? AND used_by=?`, j.ApprovalID, j.ID).Scan(&grant))
	if j.State != engine.JobQueued || grant != "used" {
		t.Fatalf("wanted an admitted order, got %s with the approval %s", j.State, grant)
	}
	renew(1)
	refused("order")
	c.must(202, "POST", "/api/v1/jobs/"+j.ID+"/retry", nil)
	refused("retry")
	// An order parked for the expiry of the old CA is resumed by the renewal.
	sql(`UPDATE jobs SET state='needs_attention',cause_code='issuing_ca_expiring',cause_evidence=json_object('generation',?) WHERE id=?`, caID+"-g1", j.ID)
	refused("resume")
	if job().State != engine.JobFailed {
		t.Fatalf("the parked order was not resumed: %s", w.jobs())
	}

	// A new review names the new generation. Its result is still collected
	// after the next renewal.
	j = order()
	w.drive()
	if job().State != engine.JobSucceeded || w.versionCount() != 2 {
		t.Fatalf("the order after a new review was not signed\n%s", w.jobs())
	}
	renew(2)
	sql(`UPDATE jobs SET state='failed' WHERE id=?`, j.ID)
	sql(`UPDATE steps SET state='unknown' WHERE job_id=?`, j.ID)
	c.must(202, "POST", "/api/v1/jobs/"+j.ID+"/retry", nil)
	w.drive()
	if job().State != engine.JobSucceeded || w.versionCount() != 2 {
		t.Fatalf("the signed certificate was not collected\n%s", w.jobs())
	}

	// An order outside a reissue follows a renewal of the CA.
	sql(`UPDATE certificates SET environment='lab' WHERE id=?`, w.certID)
	forced := c.must(202, "POST", cert+"/force-renew", nil)["jobId"].(string)
	renew(3)
	w.drive()
	if v, err := store.GetVersionByOrder(w.ctx, w.app.DB.SQL(), forced); err != nil || w.versionCount() != 3 {
		t.Fatalf("the forced renewal did not follow: %+v, %v\n%s", v, err, w.jobs())
	}
}
