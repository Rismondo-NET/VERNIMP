package e2e_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

func TestOneReissueApprovalDeliversOnlyItsNewVersion(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	cert := "/api/v1/certificates/" + w.certID
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", cert+"/issue", nil)
	w.drive()
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "reissue_deliver", "certificateId": w.certID})
	grant := c.must(201, "POST", approvals, map[string]any{"kind": "single_use", "action": "reissue_deliver", "objects": preview["named"]})
	request := map[string]any{"delivery": "after_reissue", "approvalId": grant["id"]}
	issued := c.must(202, "POST", cert+"/force-renew", request)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.deployment(), "versionNumber", float64(2))
	w.expect(w.approvals(c)[id(w, grant)], "usedBy", issued["jobId"])
	c.must(403, "POST", cert+"/force-renew", request)
	consumer := "/api/v1/consumers/" + w.consumerID
	w.refusedFor(c, "POST", consumer+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 2}, "approval")
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET used_by=? WHERE id=?`, "another-issue-job", id(w, grant)); err != nil {
		t.Fatal(err)
	}
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	state, err := w.app.Service.Approvals.DeliveryAfterReissue(w.ctx, w.app.DB.SQL(), v)
	if err != nil || !state.Changed {
		t.Fatalf("a grant spent by another job must leave delivery waiting: %+v, %v", state, err)
	}
}

func TestRetryReissueDeliveryUsesSameApprovalAndVersion(t *testing.T) {
	testRetryReissueDelivery(t, "combined")
}

func TestRetryReissueDeliveryWithChangedScopeNeedsApproval(t *testing.T) {
	testRetryReissueDelivery(t, "single-use retry")
}

func TestRetryReissueDeliveryWithChangedScopeUnderStandingApproval(t *testing.T) {
	testRetryReissueDelivery(t, "standing retry")
}

func TestRetryReissueDeliveryLeavesHeldSiblingAlone(t *testing.T) {
	testRetryReissueDelivery(t, "held sibling")
}

func TestRetryReissueDeliveryRefusesApprovalSpentByAnotherJob(t *testing.T) {
	testRetryReissueDelivery(t, "another job's retry")
}

func TestReissueDeliveryRequiresEveryBindingNamedByApproval(t *testing.T) {
	testRetryReissueDelivery(t, "unnamed binding")
}

func testRetryReissueDelivery(t *testing.T, scenario string) {
	t.Helper()
	w := productionWorld(t, options{})
	c := w.admin()
	cert := "/api/v1/certificates/" + w.certID
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "reissue_deliver", "certificateId": w.certID})
	grant := w.approve(c, map[string]any{"kind": "single_use", "action": "reissue_deliver", "objects": preview["named"]})
	w.dev.SetFaults(fortiosdouble.Faults{Status: 400})
	c.must(202, "POST", cert+"/force-renew", map[string]any{"delivery": "after_reissue", "approvalId": grant["id"]})
	w.drive()
	d := w.deployment()
	w.expect(d, "state", "failed")
	w.expect(d, "versionNumber", float64(2))
	jobID := d["jobId"].(string)
	if scenario == "unnamed binding" {
		// Isolate the per-binding check. The pairing digest and issuing job
		// still match, but the persisted grant does not name this binding.
		_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET binding_ids='[]' WHERE id=?`, id(w, grant))
		backupOK(t, err)
		job, err := w.app.Engine.Job(w.ctx, jobID)
		backupOK(t, err)
		certificate, err := store.GetCertificate(w.ctx, w.app.DB.SQL(), w.certID)
		backupOK(t, err)
		consumer, err := store.GetConsumer(w.ctx, w.app.DB.SQL(), w.consumerID)
		backupOK(t, err)
		_, err = w.app.Service.Approvals.Check(w.ctx, w.app.DB.SQL(), job,
			approval.Scope{Certificate: w.certID, CAProfile: certificate.CAProfileID, Consumer: w.consumerID,
				Connection: consumer.ConnectionProfileID, Bindings: []string{w.bindingID}})
		var parked *engine.Parked
		if !errors.As(err, &parked) {
			t.Fatalf("delivery without a named binding must park, got %v", err)
		}
		return
	}
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.clk.Advance(48 * time.Hour)
	c = w.admin()
	path := "/api/v1/deployments/" + id(w, d) + "/retry"
	var extra string
	if scenario != "combined" {
		if scenario == "held sibling" {
			w.approvePair(c, w.certID, w.consumerID, fortios.KindAuthCert, nil)
			extra = id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{
				"kind": fortios.KindAuthCert, "certificateId": w.certID, "firstDelivery": "hold",
				"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.AuthPort, "sni": "auth.lab.example.test"}},
			}))
		} else {
			extra = w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
		}
		w.refusedFor(c, "POST", path, nil, "approval")
		if scenario == "standing retry" || scenario == "held sibling" {
			w.standingFor(c, 0, []string{w.bindingID, extra}, "renew", "deliver")
			w.refusedFor(c, "POST", path, nil, "approval")
			grant = w.standingFor(c, 0, []string{w.bindingID, extra}, "renew", "deliver", "retry")
		} else {
			grant = w.singleUse(c, "retry", [2]string{"job", jobID})
		}
	}
	c.must(202, "POST", path, nil)
	if scenario == "another job's retry" {
		_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET used_by=? WHERE id=?`, "another-deployment-job", id(w, grant))
		backupOK(t, err)
		w.drive()
		job := w.get("/api/v1/jobs/" + jobID)
		w.expect(job, "state", "needs_attention")
		return
	}
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.get(cert), "currentVersion", float64(2))
	w.expect(w.jobsOfKind("deploy")[0], "approvalId", grant["id"])
	if scenario == "held sibling" {
		for _, write := range w.dev.Writes() {
			if strings.Contains(write, "/cmdb/user/setting") {
				t.Fatal("retry wrote to the held listener")
			}
		}
		b, err := store.GetBinding(w.ctx, w.app.DB.SQL(), extra)
		backupOK(t, err)
		places := objects(w.deployment()["bindings"])
		if b.FirstDelivery != store.FirstDeliveryHold || len(places) != 1 || places[0]["bindingId"] != w.bindingID {
			t.Fatal("the new approval released a held destination")
		}
	}
	if scenario == "standing retry" {
		verified := map[string]bool{}
		for _, place := range objects(w.deployment()["bindings"]) {
			verified[place["bindingId"].(string)] = place["state"] == "verified"
		}
		if !verified[w.bindingID] || !verified[extra] {
			t.Fatalf("the retried reissue must verify both bindings, got %v", verified)
		}
	}
}

func TestReissueLeavesDeliveryForAnOperatorWhenBindingsChange(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	cert := "/api/v1/certificates/" + w.certID
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", cert+"/issue", nil)
	w.drive()
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "reissue_deliver", "certificateId": w.certID})
	grant := w.approve(c, map[string]any{"kind": "single_use", "action": "reissue_deliver", "objects": preview["named"]})
	c.must(202, "POST", cert+"/force-renew", map[string]any{"delivery": "after_reissue", "approvalId": grant["id"]})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.drive()
	w.expect(w.get(cert), "currentVersion", float64(2))
	w.expect(w.get(cert), "reissueDelivery", "scope_changed")
	if got := w.jobsOfKind("deploy"); len(got) != 0 {
		t.Fatalf("delivery started under a stale confirmation: %v", got)
	}
	scope := [][2]string{{"certificate", w.certID}, {"consumer", w.consumerID}}
	path := "/api/v1/consumers/" + w.consumerID + "/deploy"
	binding := map[string]any{"bindingId": w.bindingID}
	w.refusedFor(c, "POST", path, binding, "approval")
	manual := w.singleUse(c, "deliver", scope...)
	c.must(202, "POST", path, binding)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.deployment(), "versionNumber", float64(2))
	w.expect(w.jobsOfKind("deploy")[0], "approvalId", manual["id"])
}

func TestReissueUsesStandingDeliveryOrLeavesDeliveryForLater(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	cert := "/api/v1/certificates/" + w.certID
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	c.must(202, "POST", cert+"/issue", nil)
	w.drive()
	standing := w.standing(c, 0, "deliver")
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "reissue_deliver", "certificateId": w.certID})
	w.expect(preview["reissue"].(map[string]any), "mode", "standing")
	grant := w.approve(c, map[string]any{"kind": "single_use", "action": "reissue_deliver", "objects": preview["named"]})
	c.must(202, "POST", cert+"/force-renew", map[string]any{"delivery": "after_reissue", "approvalId": grant["id"]})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.jobsOfKind("deploy")[0], "approvalId", standing["id"])
	w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
	later := c.must(202, "POST", cert+"/force-renew", map[string]any{"delivery": "later"})
	if _, ok := w.get(cert + "?include=destinations")["reissueJobId"]; ok {
		t.Fatal("a pending order did not produce the current version")
	}
	w.drive()
	w.expect(w.get(cert), "currentVersion", float64(3))
	w.expect(w.get(cert), "reissueDelivery", "later")
	w.expect(w.get(cert+"?include=destinations"), "reissueJobId", later["jobId"])
	if _, ok := w.get(cert)["reissueJobId"]; ok {
		t.Fatal("job reference without a visible order")
	}
	w.expect(w.deployment(), "versionNumber", float64(2))
}
