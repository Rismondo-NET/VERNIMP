package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const acmeRevokeRoute = "POST /api/v1/certificates/{id}/versions/{versionId}/revoke-acme"

func acmeRevokeRequest(w *world) (string, map[string]any) {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	c, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	return "/api/v1/certificates/" + c.ID + "/versions/" + v.ID + "/revoke-acme", map[string]any{"caProfileId": c.CAProfileID, "fingerprint": v.Fingerprint, "typedName": c.Name, "reasonCode": 4}
}

func TestACMERevocationRefusesUnownedOrderAndQuarantine(t *testing.T) {
	w := newWorld(t)
	c := w.configureCA(options{})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	before := w.ca.Requests("")
	_, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE acme_orders SET account_url=account_url||'/changed' WHERE certificate_id=?", w.certID)
	backupOK(t, err)
	c.must(409, "POST", path, body)
	if objects(w.get("/api/v1/certificates/" + w.certID)["versions"])[0]["ownedAcme"] == true {
		t.Fatal("offered a changed account")
	}
	_, err = w.app.DB.SQL().ExecContext(w.ctx, "UPDATE acme_orders SET account_url=(SELECT account_url FROM ca_profiles WHERE id=?) WHERE certificate_id=?", w.caID, w.certID)
	backupOK(t, err)
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"))
	c.must(409, "POST", path, body)
	if w.ca.Requests("") != before || w.count("SELECT COUNT(*) FROM acme_revocations") != 0 {
		t.Fatal("refusal must precede intent and network")
	}
}

func TestACMERevocationCAResponses(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		fault      pebbletest.Fault
	}{
		{"refused", "rejected", pebbletest.Fault{Path: "/revoke-cert", Mode: pebbletest.RespondRejected}},
		{"already revoked", "revoked", pebbletest.Fault{Path: "/revoke-cert", Mode: pebbletest.RespondWith, Status: 400, Body: `{"type":"urn:ietf:params:acme:error:alreadyRevoked","status":400}`}},
		{"gateway", "unknown", pebbletest.Fault{Path: "/revoke-cert", Mode: pebbletest.RespondUnavailable}},
		{"directory down", "not_sent", pebbletest.Fault{Path: pebbletest.PathDirectory, Mode: pebbletest.RespondUnavailable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			c := w.configureCA(options{})
			w.issue()
			w.drive()
			path, body := acmeRevokeRequest(w)
			tc.fault.Times = 1
			w.ca.Inject(tc.fault)
			if got := c.must(200, "POST", path, body); got["state"] != tc.want {
				t.Fatalf("expected %s, got %v", tc.want, got)
			}
			c.must(409, "POST", path, body)
			n := 1
			if tc.want == "not_sent" {
				n = 0
			}
			if w.ca.Requests("/revoke-cert") != n {
				t.Fatal("unexpected revocation count")
			}
		})
	}
}

func TestACMERevocationJournalCommitBoundaries(t *testing.T) {
	w := newWorld(t)
	c := w.configureCA(options{})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	before := w.ca.Requests("")
	w.exec(`CREATE TRIGGER reject_intent BEFORE INSERT ON audit_log WHEN NEW.action='acme.revocation_requested'
 BEGIN SELECT RAISE(ABORT,'audit failure'); END`)
	c.must(500, "POST", path, body)
	if w.ca.Requests("") != before || w.count("SELECT COUNT(*) FROM acme_revocations") != 0 {
		t.Fatal("request escaped a failed intent transaction")
	}
	w.exec("DROP TRIGGER reject_intent")
	w.exec(`CREATE TRIGGER reject_outcome BEFORE INSERT ON audit_log WHEN NEW.action='acme.revocation_outcome'
 BEGIN SELECT RAISE(ABORT,'audit failure'); END`)
	c.must(409, "POST", path, body)
	c.must(409, "POST", path, body)
	if w.ca.Requests("/revoke-cert") != 1 || w.count("SELECT COUNT(*) FROM acme_revocations WHERE state='unknown' AND finished_ms IS NULL") != 1 {
		t.Fatal("a lost outcome must leave the original hold and prohibit another write")
	}
}

func TestACMERevocationOlderLeafBlocksRollbackOnly(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	w.clk.Advance(time.Hour)
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	job := c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})["jobId"].(string)
	before := len(w.dev.Writes())
	if got := c.must(200, "POST", path, body); got["state"] != "revoked" {
		t.Fatalf("expected CA confirmation: %v", got)
	}
	assertRevocationStoppedDeviceWrites(w, job, before)
	detail := w.get("/api/v1/certificates/" + w.certID)
	versions := objects(detail["versions"])
	if detail["state"] == "revoked" || versions[0]["acmeRevocation"] != nil || versions[1]["acmeRevocation"] == nil {
		t.Fatal("revocation extended beyond the selected version")
	}
}

func TestACMERevocationStopsLeasedArtifact(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.DropLease = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.ImportPFX })
	lease := w.worker.Last
	path, body := acmeRevokeRequest(w.world)
	if got := w.admin().must(200, "POST", path, body); got["state"] != "revoked" {
		t.Fatalf("expected CA confirmation: %v", got)
	}
	status, _, err := w.worker.Fetch(w.ctx, lease)
	wantWorkerStatus(t, 409, status, err)
	if w.worker.Writes[workerchan.ImportPFX] != 0 {
		t.Fatal("worker imported a withdrawn version")
	}
}

func TestACMERevocationOwnedVersion(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	path, body := acmeRevokeRequest(w)
	detailPath := "/api/v1/certificates/" + w.certID
	before := w.get(detailPath)
	if objects(before["versions"])[0]["ownedAcme"] != true {
		t.Fatal("missing ownership proof")
	}
	c.must(400, "POST", path, with(body, "typedName", "another certificate"))
	c.must(400, "POST", path, with(body, "reasonCode", 8))
	c.must(409, "POST", path, with(body, "fingerprint", "wrong"))
	c.must(400, "POST", path, with(body, "caProfileId", "another"))
	w.user("operator").must(403, "POST", path, body)
	if w.ca.Requests("/revoke-cert") != 0 {
		t.Fatal("invalid request reached the CA")
	}
	job := c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})["jobId"].(string)
	writes := len(w.dev.Writes())
	if got := c.must(200, "POST", path, body); got["state"] != "revoked" {
		t.Fatalf("expected CA confirmation: %v", got)
	}
	c.must(409, "POST", path, body)
	c.must(400, "POST", strings.TrimSuffix(path, "revoke-acme")+"bundle", map[string]any{"format": "key", "typedName": body["typedName"], "password": adminPassword})
	after := w.get(detailPath + "?include=destinations")
	if after["state"] != "revoked" || after["renewalStartsAt"] != before["renewalStartsAt"] || after["paused"] != before["paused"] {
		t.Fatal("unexpected state or changed renewal")
	}
	if len(objects(objects(objects(after["destinations"])[0]["bindings"])[0]["versions"])) != 0 {
		t.Fatal("still deliverable")
	}
	assertRevocationStoppedDeviceWrites(w, job, writes)
	if w.ca.Requests("/revoke-cert") != 1 || w.ca.Requests(pebbletest.PathNewOrder) != 1 || w.versionCount() != 1 {
		t.Fatal("repeated revocation or ordered replacement")
	}
	events := w.auditActions()
	if events["acme.revocation_requested"] != 1 || events["acme.revocation_outcome"] != 1 {
		t.Fatal("missing journal evidence")
	}
	w.clk.Advance(time.Hour)
	w.admin().must(202, "POST", detailPath+"/force-renew", nil)
	w.drive()
	if w.versionCount() != 2 || w.get(detailPath)["state"] == "revoked" {
		t.Fatal("revocation affected a separate replacement")
	}
}

func TestACMERevocationUnknownSurvivesRestart(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	w.ca.Inject(pebbletest.Fault{Path: "/revoke-cert", Mode: pebbletest.DropAfterServing, Times: 1})
	if got := w.admin().must(200, "POST", path, body); got["state"] != "unknown" {
		t.Fatalf("wanted unknown, got %v", got)
	}
	w.restart()
	w.admin().must(409, "POST", path, body)
	detail := w.get("/api/v1/certificates/" + w.certID)
	if detail["state"] == "revoked" || objects(detail["versions"])[0]["acmeRevocation"].(map[string]any)["state"] != "unknown" {
		t.Fatal("lost or overstated the unknown outcome")
	}
	w.admin().must(409, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	if w.ca.Requests("/revoke-cert") != 1 || w.ca.Requests(pebbletest.PathNewOrder) != 1 {
		t.Fatal("repeated CA write")
	}
}

func TestACMERevocationRequiresExactSingleUseApproval(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	path, body := acmeRevokeRequest(w)
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	const action = "acme_revoke_version"
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": action, "caProfileId": w.caID, "certificateId": w.certID, "versionId": v.ID, "reasonCode": 4})
	if need["required"] != "single_use" || len(objects(need["named"])) != 4 {
		t.Fatalf("wrong scope: %v", need)
	}
	c.must(403, "POST", path, body)
	grant := w.approve(c, map[string]any{"kind": "single_use", "action": action, "objects": need["named"]})
	c.must(403, "POST", path, with(body, "reasonCode", 1))
	if w.ca.Requests("/revoke-cert") != 0 {
		t.Fatal("wrote without matching approval")
	}
	if got := c.must(200, "POST", path, body); got["state"] != "revoked" {
		t.Fatalf("expected CA confirmation: %v", got)
	}
	if w.count("SELECT COUNT(*) FROM approvals WHERE id=? AND state='used'", grant["id"]) != 1 {
		t.Fatal("approval was not spent")
	}
}
