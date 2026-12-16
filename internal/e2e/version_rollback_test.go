package e2e_test

import (
	"maps"
	"testing"
)

func TestVersionRollbackReview(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	before := w.fingerprint()
	c := w.admin()
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	c = w.admin()
	d := w.deploymentFor(w.consumerID)
	path := "/api/v1/deployments/" + d.ID
	detail := c.must(200, "GET", path, nil)
	w.expect(detail, "state", "succeeded")
	w.expect(detail["actions"].(map[string]any)["rollback"].(map[string]any), "allowed", true)
	b := w.bindingView(w.consumerID, w.bindingID)
	w.expect(b["rollback"].(map[string]any), "allowed", true)
	preview := c.must(200, "POST", "/api/v1/approvals/preview", map[string]string{"action": "rollback", "deploymentId": d.ID})
	w.expect(preview, "action", "rollback")
	if len(objects(preview["named"])) != 2 || len(objects(preview["places"])) != 1 {
		t.Fatal("expected the delivery and its changed binding in the rollback preview")
	}
	place := objects(preview["places"])[0]
	w.expect(place, "bindingId", w.bindingID)
	w.expect(place, "current", d.ObjectName)
	w.expect(place, "restores", objects(detail["bindings"])[0]["replaces"])
	body := map[string]any{
		"jobId": d.JobID, "versionId": d.VersionID, "updatedAt": detail["updatedAt"],
		"bindings": []any{b["reviewToken"]}, "restoreBindings": []string{w.bindingID},
	}
	operator := w.user("operator")
	view := operator.must(200, "GET", path, nil)
	w.expect(view["actions"].(map[string]any)["rollback"].(map[string]any), "allowed", false)
	operator.must(403, "POST", path+"/rollback", body)
	for key, bad := range map[string]any{
		"jobId": "other", "versionId": "other", "updatedAt": "2000-01-01T00:00:00Z",
		"bindings": []string{"changed"}, "restoreBindings": []string{w.bindingID, w.bindingID},
	} {
		stale := maps.Clone(body)
		stale[key] = bad
		c.must(409, "POST", path+"/rollback", stale)
	}
	c.must(400, "POST", path+"/rollback", map[string]any{"unexpected": true})
	w.expect(c.must(200, "GET", path, nil), "state", "succeeded")
	accepted := c.must(202, "POST", path+"/rollback", body)
	w.expect(accepted, "created", true)
	w.expect(accepted, "deploymentId", d.ID)
	repeat := c.must(202, "POST", path+"/rollback", body)
	w.expect(repeat, "jobId", accepted["jobId"])
	w.expect(repeat, "created", false)
	w.drive()
	restored := w.get(path)
	w.expect(restored, "state", "rolled_back")
	w.expect(restored, "rollbackJobId", accepted["jobId"])
	w.expect(restored["actions"].(map[string]any)["rollback"].(map[string]any), "allowed", false)
	b = w.bindingView(w.consumerID, w.bindingID)
	checks := objects(b["deployment"].(map[string]any)["rollbackEndpoints"])
	if len(checks) != 2 || len(objects(b["endpoints"])) != len(checks) {
		t.Fatal("expected a rollback observation for each service endpoint")
	}
	for _, e := range checks {
		w.expect(e, "bindingId", w.bindingID)
		w.expect(e, "servedFingerprint", before)
		w.expect(e, "configuredFingerprint", before)
		w.expect(e, "fingerprintMatch", true)
		w.expect(e, "nameMatch", true)
	}
	w.expect(w.get("/api/v1/audit/verify"), "ok", true)
}

func TestVersionRollbackReviewRejectsNewerNoOp(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	d := w.deploymentFor(w.consumerID)
	path := "/api/v1/deployments/" + d.ID
	b := w.bindingView(w.consumerID, w.bindingID)
	body := map[string]any{
		"jobId": d.JobID, "versionId": d.VersionID, "updatedAt": w.get(path)["updatedAt"],
		"bindings": []any{b["reviewToken"]}, "restoreBindings": []string{w.bindingID},
	}
	next := c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	noop := w.get("/api/v1/deployments/" + next["deploymentId"].(string))
	w.expect(noop["actions"].(map[string]any)["rollback"].(map[string]any), "allowed", false)
	w.admin().must(409, "POST", path+"/rollback", body)
	w.expect(w.get(path), "state", "succeeded")
}

func TestVersionRollbackReviewCannotGrantOrSpendAnApprovalOnDrift(t *testing.T) {
	// Only the synthetic certificate is labelled production. Both services
	// are local doubles, with no route to a production CA or device.
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.standing(c, 60, "deliver")
	w.issue()
	w.drive()
	c = w.admin()
	d := w.deploymentFor(w.consumerID)
	path := "/api/v1/deployments/" + d.ID
	b := w.bindingView(w.consumerID, w.bindingID)
	body := map[string]any{
		"jobId": d.JobID, "versionId": d.VersionID, "updatedAt": w.get(path)["updatedAt"],
		"bindings": []any{b["reviewToken"]}, "restoreBindings": []string{w.bindingID},
	}
	w.refusedFor(c, "POST", path+"/rollback", body, d.ID)
	grant := w.singleUse(c, "rollback", [2]string{"deployment", d.ID}, [2]string{"binding", w.bindingID})
	w.setEndpoints(w.bindingID, endpoint{w.dev.Port, "fw.lab.example.test"})
	ca, device := w.outbound()
	c.must(409, "POST", path+"/rollback", body)
	if afterCA, afterDevice := w.outbound(); afterCA != ca || afterDevice != device {
		t.Fatal("stale rollback reached an external service")
	}
	w.expect(w.approvals(c)[grant["id"].(string)], "state", "active")
	w.expect(w.get(path), "state", "succeeded")
}
