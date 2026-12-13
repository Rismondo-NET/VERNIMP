package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func boundIssuingLeaf(t *testing.T) (*world, string, store.Version) {
	t.Helper()
	w := newWorld(t)
	w.configure(options{noBinding: true})
	caID := id(w, w.admin().must(201, "POST", issuingCAsPath,
		map[string]any{"name": "Revocation guard CA", "environment": "lab"}))
	leaf, _ := issueFromCA(w, caID, "Leaf for delivery guard")
	w.certID = leaf.CertificateID
	w.bind([]endpoint{{w.dev.Port, "svc.lab.example.test"}})
	w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]any{"paused": false})
	return w, caID, leaf
}

func revokeDeliveryLeaf(w *world, caID string, leaf store.Version) {
	w.t.Helper()
	w.admin().must(202, "POST", issuingCAsPath+"/"+caID+"/revocations", w.revocationBody(leaf, 1))
}

func assertRevocationStoppedDeviceWrites(w *world, jobID string, before int) {
	w.t.Helper()
	w.drive()
	job, err := w.app.Engine.Job(w.ctx, jobID)
	backupOK(w.t, err)
	if job.State != engine.JobFailed || !strings.Contains(job.LastError, "revoked") {
		w.t.Errorf("wanted a terminal revocation refusal, got %s: %s", job.State, job.LastError)
	}
	if got := len(w.dev.Writes()); got != before {
		w.t.Errorf("a revoked version caused %d device writes", got-before)
	}
}

func TestIssuingRevocationHidesRedeployChoiceButKeepsHistory(t *testing.T) {
	w, caID, leaf := boundIssuingLeaf(t)
	choices := func() int {
		t.Helper()
		consumer := w.get("/api/v1/consumers/" + w.consumerID)
		binding := objects(consumer["bindings"])[0]
		return len(objects(binding["versions"]))
	}
	if choices() != 1 {
		t.Fatal("missing initial delivery choice")
	}
	revokeDeliveryLeaf(w, caID, leaf)
	if choices() != 0 {
		t.Fatal("offered a revoked version for delivery")
	}
	detail := w.get("/api/v1/certificates/" + w.certID + "?include=destinations")
	if len(objects(detail["versions"])) != 1 {
		t.Fatal("removed revoked version from history")
	}
	b := objects(objects(detail["destinations"])[0]["bindings"])[0]
	if len(objects(b["versions"])) != 0 {
		t.Fatal("offered revoked version on certificate page")
	}
}

func TestIssuingRevocationBlocksQueuedRedeploy(t *testing.T) {
	w, caID, leaf := boundIssuingLeaf(t)
	job := w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy",
		map[string]any{"bindingId": w.bindingID, "versionNumber": 1})["jobId"].(string)
	before := len(w.dev.Writes())
	revokeDeliveryLeaf(w, caID, leaf)
	assertRevocationStoppedDeviceWrites(w, job, before)
}

func TestIssuingRevocationBlocksRollbackToPreviousLeaf(t *testing.T) {
	w, caID, previous := boundIssuingLeaf(t)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.clk.Advance(time.Hour)
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	if w.versionCount() != 2 {
		t.Fatal("wanted a newer leaf delivered over the previous leaf")
	}
	job := w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback",
		map[string]any{"bindingId": w.bindingID})["jobId"].(string)
	before := len(w.dev.Writes())
	revokeDeliveryLeaf(w, caID, previous)
	assertRevocationStoppedDeviceWrites(w, job, before)
}

func TestIssuingRevocationSkipsScheduledDelivery(t *testing.T) {
	w, caID, leaf := boundIssuingLeaf(t)
	revokeDeliveryLeaf(w, caID, leaf)
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatalf("the scheduler must skip a revoked leaf before submitting a delivery: %v", err)
	}
	if w.hasDeployment() || len(w.dev.Writes()) != 0 {
		t.Fatal("the revoked leaf reached scheduled delivery")
	}
}

func TestIssuingRevocationRefusesDeliveryPreview(t *testing.T) {
	w, caID, leaf := boundIssuingLeaf(t)
	preview := "/api/v1/consumers/" + w.consumerID + "/preview"
	body := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	w.admin().must(200, "POST", preview, body)
	revokeDeliveryLeaf(w, caID, leaf)
	status, result := w.admin().do("POST", preview, body, nil)
	message, _ := result["error"].(string)
	if status < 400 || !strings.Contains(message, "this certificate version has been revoked") {
		t.Fatalf("wanted a revocation refusal, got HTTP %d: %v", status, result)
	}
}
