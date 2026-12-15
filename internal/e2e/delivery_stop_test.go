package e2e_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

func TestStopFailedDeliveryKeepsPairingAndPlan(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false)
	w.issue()
	dep := w.refuseCredential()
	path := "/api/v1/deployments/" + str(dep["id"])
	offer := func(c *client) map[string]any {
		t.Helper()
		actions := c.must(200, "GET", path, nil)["actions"].(map[string]any)
		w.expect(actions["retire"].(map[string]any), "allowed", false)
		return actions["stop"].(map[string]any)
	}
	admin, operator := w.admin(), w.user("operator")
	w.expect(offer(admin), "allowed", true)
	blocked := offer(operator)
	w.expect(blocked, "allowed", false)
	w.expect(blocked, "reason", "Open the job and ask an administrator to review the next steps.")
	operator.must(403, "POST", path+"/stop", nil)
	admin.must(409, "POST", path+"/retire", nil)
	w.app.Service.UpdateHold = func() (bool, error) { return true, nil }
	if r := offer(admin); r["allowed"] != false || !strings.Contains(str(r["reason"]), "platform update") {
		t.Fatalf("expected update hold: %v", r)
	}
	admin.must(409, "POST", path+"/stop", nil)
	w.app.Service.UpdateHold = nil
	writes := len(w.dev.Writes())
	ca, target := w.outbound()
	out := admin.must(200, "POST", path+"/stop", nil)
	w.expect(out, "alertClosed", true)
	w.expect(out, "jobId", dep["jobId"])
	if a, b := w.outbound(); a != ca || b != target {
		t.Fatal("stop contacted CA or device")
	}
	w.requireRetired(dep, writes)
	w.expect(offer(admin), "allowed", false)
	admin.must(409, "POST", path+"/stop", nil)
	admin.must(409, "POST", "/api/v1/jobs/"+str(dep["jobId"])+"/retry", nil)
	w.restart()
	w.drive()
	w.expect(w.deployment(), "retired", true)
	if got := w.bindingView(w.consumerID, w.bindingID); got["deployment"] != nil {
		t.Fatalf("retired plan still current: %v", got)
	}
	if len(w.dev.Writes()) != writes || w.versionCount() != 1 {
		t.Fatal("stop triggered another delivery or issuance")
	}
	w.setEndpoints(w.bindingID, endpoint{w.dev.Port, "changed.lab.example.test"})
	if !reflect.DeepEqual(w.get(path)["endpoints"], dep["endpoints"]) {
		t.Fatal("editing the binding rewrote a retired plan")
	}
	w.setEndpoints(w.bindingID, endpoint{w.dev.Port, "fw.lab.example.test"})
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	history := w.get(path)
	w.expect(history, "retired", true)
	w.expect(history, "error", dep["error"])
	if len(objects(history["bindings"])) != 1 || w.versionCount() != 1 {
		t.Fatal("lost original plan or reissued the certificate")
	}
}

func TestStopQueuedDeliveryLeavesPreviousLiveCheck(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	previous := w.deployment()
	w.expect(previous, "stage", "verified")
	c := w.admin()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})
	pending := w.deployment()
	w.expect(pending, "state", "pending")
	path := "/api/v1/deployments/" + str(pending["id"])
	writes := len(w.dev.Writes())
	c.must(200, "POST", path+"/stop", nil)
	w.drive()
	w.expect(w.get(path), "retired", true)
	w.expect(w.probeBinding(w.bindingID), "deploymentId", previous["id"])
	if len(w.dev.Writes()) != writes {
		t.Fatal("the queued job ran after being stopped")
	}
}

func TestStopQueuedDeliveryKeepsUnprovedRollbackError(t *testing.T) {
	w := newWorld(t)
	w.fourBindings()
	w.issue()
	w.drive()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.drive()
	consumer := "/api/v1/consumers/" + w.consumerID
	req := map[string]any{"bindingId": w.bindingIDOf(fortios.KindAdminServerCert)}
	w.admin().must(202, "POST", consumer+"/rollback", req)
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	before := w.deliveryFailedAlert()
	w.expect(before, "state", "open")
	w.expectCause(before["cause"], "rolled_back_by_administrator", "error")

	c := w.admin()
	c.must(202, "POST", consumer+"/deploy", req)
	pending := w.deployment()
	w.expect(pending, "state", "pending")
	out := c.must(200, "POST", "/api/v1/deployments/"+str(pending["id"])+"/stop", nil)
	w.expect(out, "alertClosed", false)
	after := w.deliveryFailedAlert()
	w.expect(after, "state", "open")
	w.expect(after, "message", before["message"])
	w.expectCause(after["cause"], "rolled_back_by_administrator", "error")
}

func TestStopFailedDeliveryRestoresRollbackWarningUntilSuccess(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.AuthPortal})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	before := w.deliveryFailedAlert()
	w.expectCause(before["cause"], "served_other_certificate", "warning")
	w.dev.SetFaults(fortiosdouble.Faults{})
	w.setPolicy(false)
	deploy := "/api/v1/consumers/" + w.consumerID + "/deploy"
	req := map[string]any{"bindingId": binding}
	stopRefused := func() map[string]any {
		t.Helper()
		w.admin().must(202, "POST", deploy, req)
		failed := w.refuseCredential()
		if a := w.deliveryFailedAlert(); a["state"] != "open" || a["message"] == before["message"] {
			t.Fatal("expected the new refusal to replace the earlier warning")
		}
		return w.admin().must(200, "POST", "/api/v1/deployments/"+str(failed["id"])+"/stop", nil)
	}
	w.expect(stopRefused(), "alertClosed", false)
	after := w.deliveryFailedAlert()
	w.expect(after, "state", "open")
	w.expect(after, "message", before["message"])
	w.expectCause(after["cause"], "served_other_certificate", "warning")

	// A completed delivery supersedes the warning even on the same clock tick.
	w.admin().must(202, "POST", deploy, req)
	w.drive()
	w.expect(w.deployment(), "stage", "verified")
	w.expect(w.deliveryFailedAlert(), "state", "closed")
	w.expect(stopRefused(), "alertClosed", true)
	w.expect(w.deliveryFailedAlert(), "state", "closed")
}

func TestStopFailedDeliveryLeavesProvedAdministratorRollbackResolved(t *testing.T) {
	w := newWorld(t)
	binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
	w.deployedTwice()
	consumer := "/api/v1/consumers/" + w.consumerID
	req := map[string]any{"bindingId": binding}
	w.admin().must(202, "POST", consumer+"/rollback", req)
	w.drive()
	w.expectCause(w.deployment()["failure"], "rolled_back_by_administrator", "info")
	w.setPolicy(false)
	w.admin().must(202, "POST", consumer+"/deploy", req)
	failed := w.refuseCredential()
	w.expect(w.deliveryFailedAlert(), "state", "open")
	// Removing the optional endpoint must not change the earlier proof.
	w.setEndpoints(binding)
	out := w.admin().must(200, "POST", "/api/v1/deployments/"+str(failed["id"])+"/stop", nil)
	w.expect(out, "alertClosed", true)
	w.expect(w.deliveryFailedAlert(), "state", "closed")
	w.expectCause(w.bindingView(w.consumerID, binding)["deployment"].(map[string]any)["failure"], "rolled_back_by_administrator", "info")
}

func TestStopFailedDeliveryUsesCurrentVerificationEndpoints(t *testing.T) {
	for _, action := range []string{"replace", "remove"} {
		t.Run(action, func(t *testing.T) {
			w := newWorld(t)
			binding := w.authOnly(endpoint{w.dev.AuthPort, "auth.lab.example.test"})
			w.setPolicy(false)
			w.issue()
			w.drive()
			// A same-version delivery has a live check, but no change to roll back.
			deploy := "/api/v1/consumers/" + w.consumerID + "/deploy"
			req := map[string]any{"bindingId": binding}
			w.admin().must(202, "POST", deploy, req)
			w.drive()
			noop := w.deployment()
			w.expect(noop, "stage", "verified")
			w.admin().must(202, "POST", deploy, req)
			failed := w.refuseCredential()
			const changed = "changed.lab.example.test"
			if action == "remove" {
				w.setEndpoints(binding)
			} else {
				w.setEndpoints(binding, endpoint{w.dev.AuthPort, changed})
			}
			path := "/api/v1/deployments/" + str(failed["id"])
			saved := w.get(path)["endpoints"]
			if action == "replace" {
				// The newly exposed copy is refreshed after the retirement audit.
				// Failing that last update must undo the entire stop.
				w.exec(`CREATE TRIGGER reject_refresh BEFORE UPDATE OF endpoints ON deployment_bindings
					BEGIN SELECT RAISE(ABORT,'test refresh failure'); END`)
				w.admin().must(500, "POST", path+"/stop", nil)
				w.exec(`DROP TRIGGER reject_refresh`)
				w.expect(w.job(str(failed["jobId"])), "state", "failed")
				w.expect(w.deliveryFailedAlert(), "state", "open")
				if w.auditActions()["deployment.retired"] != 0 {
					t.Fatal("the failed refresh left a retirement audit entry")
				}
			}
			w.admin().must(200, "POST", path+"/stop", nil)
			check := func() {
				t.Helper()
				view := w.bindingView(w.consumerID, binding)
				current := view["deployment"].(map[string]any)
				w.expect(current, "id", noop["id"])
				for _, item := range []map[string]any{view, current} {
					eps := objects(item["endpoints"])
					if action == "remove" {
						if len(eps) != 0 {
							t.Error("removed endpoint still current")
						}
					} else if len(eps) != 1 || eps[0]["sni"] != changed || eps[0]["checkedAt"] != nil {
						t.Errorf("expected the new endpoint without a check, got %v", eps)
					}
				}
				if got := w.get("/api/v1/certificates/" + w.certID)["verifiedBindings"]; got != float64(0) {
					t.Errorf("verified bindings before a new check = %v", got)
				}
				if !reflect.DeepEqual(w.get(path)["endpoints"], saved) {
					t.Error("stop changed the retired plan")
				}
			}
			check()
			w.restart()
			check()
			backupOK(t, w.app.Service.Schedule(w.ctx))
			if action == "remove" {
				check()
			} else {
				w.expect(w.get("/api/v1/certificates/"+w.certID), "verifiedBindings", float64(1))
				w.expect(w.endpointOn(w.bindingView(w.consumerID, binding), w.dev.AuthPort), "fingerprintMatch", true)
			}
		})
	}
}
