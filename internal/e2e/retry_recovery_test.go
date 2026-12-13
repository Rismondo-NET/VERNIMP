package e2e_test

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// The control bind's outcome is unknown and the delivery is
// parked (credential rejected during recovery). The operator restores the
// credential, rolls the delivery back by hand (as the new cause text advises),
// then retries the delivery. Every place must be bound again.
func TestRetryAfterManualRollbackOfUnknownControlBind(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind_control" && at == engine.BeforeOutcome
	}
	w.issue()
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want a crash after the control binding write, got %v", err)
	}
	w.app.Engine.Crash = nil
	if admin, auth, _, _ := w.dev.Selected(); admin == fortiosdouble.FactoryName || auth == fortiosdouble.FactoryName {
		t.Fatalf("the interrupted delivery has not selected both places: admin=%s auth=%s", admin, auth)
	}
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	jobID := dep["jobId"].(string)
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusOK, ""); err != nil {
		t.Fatal(err)
	}
	w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/rollback", nil)
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
	if admin, auth, _, _ := w.dev.Selected(); admin != fortiosdouble.FactoryName || auth != fortiosdouble.FactoryName {
		t.Fatalf("rollback did not restore both previous selections: admin=%s auth=%s", admin, auth)
	}
	w.admin().must(202, "POST", "/api/v1/jobs/"+jobID+"/retry", nil)
	w.drive()
	dep = w.deployment()
	authServed := w.probe(w.dev.AuthPort).ServedLeafFingerprint == w.fingerprint()
	adminServed := w.probe(w.dev.Port).ServedLeafFingerprint == w.fingerprint()
	if dep["state"] != "succeeded" || dep["stage"] != "verified" || !authServed || !adminServed {
		t.Fatalf("retry after manual rollback did not deliver every place\n%s", w.jobs())
	}
}

func TestRetryAfterAutomaticRollbackOfUnknownControlVerification(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{w.dev.Port, "fw.lab.example.test"}})
	w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "verify_control" && at == engine.AfterIntent
	}
	w.issue()
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("want an open verification intent, got %v", err)
	}
	w.app.Engine.Crash = nil
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusCredentialRejected, "credential refused"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	if jobs := w.jobsOfKind("rollback"); len(jobs) != 1 {
		t.Fatalf("want automatic compensation after an interrupted verification, got %v", jobs)
	}
	if err := store.SetConnectionStatus(w.ctx, w.app.DB.SQL(), w.connID, store.StatusOK, ""); err != nil {
		t.Fatal(err)
	}
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "rolled_back")
	w.admin().must(202, "POST", "/api/v1/jobs/"+dep["jobId"].(string)+"/retry", nil)
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	w.expect(w.deployment(), "stage", "verified")
	for _, port := range []int{w.dev.Port, w.dev.AuthPort} {
		if got := w.probe(port).ServedLeafFingerprint; got != w.fingerprint() {
			t.Errorf("port %d serves %s after retry", port, got)
		}
	}
}

// A queued rollback remains behind the consumer pause even if it already has
// enough evidence and approval to run.
func TestPausedConsumerDefersRollbackWithoutContact(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	dep := w.deployment()
	rollback := c.must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/rollback", nil)
	pausePath := "/api/v1/consumers/" + w.consumerID + "/paused"
	c.must(204, "PUT", pausePath, map[string]any{"paused": true})
	calls := w.dev.Calls("")
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.expect(w.job(rollback["jobId"].(string)), "state", "queued")
	if got := w.dev.Calls("") - calls; got != 0 {
		t.Fatalf("paused rollback made %d device calls", got)
	}
	c.must(204, "PUT", pausePath, map[string]any{"paused": false})
	w.drive()
	w.expect(w.deployment(), "state", "rolled_back")
}

func TestACMENameRefusalLeavesAccountUsable(t *testing.T) {
	t.Run("new order rejected", func(t *testing.T) {
		checkNameRefusal(t, pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected})
	})
	t.Run("order later invalid", func(t *testing.T) {
		checkNameRefusal(t, pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondWith, Status: 200,
			Body: `{"status":"invalid","error":{"type":"urn:ietf:params:acme:error:unsupportedIdentifier"}}`})
	})
}

func checkNameRefusal(t *testing.T, fault pebbletest.Fault) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.ca.Inject(fault)
	w.issue()
	w.drive()
	job := w.newestJob()
	if job.State != engine.JobFailed || w.versionCount() != 0 || len(w.records()) != 0 {
		t.Fatal("a refused name must stop before DNS changes or issuance")
	}
	w.jobCauseOf(job.ID, "ca_name_refused")
	accounts := w.ca.Requests(pebbletest.PathAccount)
	if profile := w.caProfile(w.caID); profile["status"] != store.StatusOK || profile["accountRegistered"] != true {
		t.Fatal("a name refusal must not disable the ACME account")
	}

	w.restart()
	w.ca.ClearFaults()
	w.retry(job.ID)
	if jobState(w, job.ID).State != engine.JobSucceeded || w.versionCount() != 1 || accounts == 0 || w.ca.Requests(pebbletest.PathAccount) != accounts ||
		w.ca.Requests(pebbletest.PathNewOrder) != 2 || w.ca.Requests(pebbletest.PathFinalize) != 1 {
		t.Fatal("retry after policy correction should reuse the account and finalize only once")
	}
}

func TestACMECSRRefusalRetriesTheSubmittedOrder(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathFinalize, Mode: pebbletest.RespondWith, Status: 400,
		Body: `{"type":"urn:ietf:params:acme:error:badCSR","status":400,"detail":"policy refused the request"}`})
	w.issue()
	w.drive()
	job := w.newestJob()
	if job.State != engine.JobFailed || w.versionCount() != 0 || w.caProfile(w.caID)["status"] != store.StatusOK {
		t.Fatal("CSR refusal must stop issuance and leave the account usable")
	}
	w.expect(w.job(job.ID), "issueRecovery", "collect")
	w.jobCauseOf(job.ID, "ca_csr_refused")
	records := w.records()
	if len(records) == 0 {
		t.Fatal("expected a DNS challenge before submission")
	}
	for _, record := range records {
		if record.State != "removed" {
			t.Fatal("the failed order left a DNS challenge behind")
		}
	}

	w.restart()
	w.ca.ClearFaults()
	w.retry(job.ID)
	if jobState(w, job.ID).State != engine.JobSucceeded || w.versionCount() != 1 || len(w.records()) != len(records) ||
		w.ca.Requests(pebbletest.PathNewOrder) != 1 || w.ca.Requests(pebbletest.PathFinalize) != 2 {
		t.Fatal("the original ready order should finish without repeating DNS or placing another order")
	}
}

func TestRetryFailedACMEOrderBeforeFinalizeCreatesNewOrder(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondRejected})
	w.issue()
	w.drive()
	job := w.jobsOfKind("issue")[0]
	w.expect(job, "state", "failed")
	if orders, finals := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize); orders != 1 || finals != 0 {
		t.Fatalf("first run made %d orders and sent %d finalizations", orders, finals)
	}

	w.ca.ClearFaults()
	w.admin().must(202, "POST", "/api/v1/jobs/"+job["id"].(string)+"/retry", nil)
	w.drive()
	w.expect(w.job(job["id"].(string)), "state", "succeeded")
	if orders, finals := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize); orders != 2 || finals != 1 {
		t.Fatalf("after retry: %d orders and %d finalizations, want 2 and 1", orders, finals)
	}
}

func TestACMEChallengeNameRefusal(t *testing.T) {
	refused := pebbletest.Fault{Path: "/authZ/", Mode: pebbletest.RespondWith, Status: 200,
		Body: `{"status":"invalid","identifier":{"type":"dns","value":"refused.example"},"challenges":[{"type":"dns-01","url":"https://ca.invalid/chal/x","token":"x","status":"invalid","error":{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"policy forbids this name"}}]}`}
	for _, tc := range []struct {
		name      string
		published bool
	}{{"first authorization read", false}, {"after publication before validate", true}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			if tc.published {
				injected := false
				w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
					if !injected && kind == "issue" && step == "validate" && at == engine.AfterIntent {
						injected = true
						w.ca.Inject(refused)
					}
					return false
				}
			} else {
				w.ca.Inject(refused)
			}
			w.issue()
			w.drive()
			w.app.Engine.Crash = nil
			job := w.newestJob()
			if job.State != engine.JobFailed || w.versionCount() != 0 || w.ca.Requests(pebbletest.PathFinalize) != 0 {
				t.Fatal("a refused challenge must stop the job without a version or finalization")
			}
			w.jobCauseOf(job.ID, "ca_name_refused")
			records := w.records()
			if tc.published != (len(records) > 0) {
				t.Fatalf("published %d DNS records, want published=%v", len(records), tc.published)
			}
			for _, record := range records {
				if record.State != "removed" {
					t.Fatal("the refused order left a DNS challenge behind")
				}
			}
			accounts := w.ca.Requests(pebbletest.PathAccount)
			if profile := w.caProfile(w.caID); profile["status"] != store.StatusOK || profile["accountRegistered"] != true {
				t.Fatal("a challenge refusal must not disable the ACME account")
			}
			w.restart()
			w.ca.ClearFaults()
			w.retry(job.ID)
			if jobState(w, job.ID).State != engine.JobSucceeded || w.versionCount() != 1 || w.ca.Requests(pebbletest.PathAccount) != accounts {
				t.Fatal("retry should issue with the existing account")
			}
		})
	}
}
