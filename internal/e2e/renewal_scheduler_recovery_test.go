package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestRenewalWaitsForUncollectedForcedOrderAfterRestart(t *testing.T) {
	w := newWorld(t)
	w.ca.DisableARI()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	at, _ := renewalAt(w)
	path := "/api/v1/certificates/" + w.certID + "/force-renew"
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondRejected})
	w.admin().must(202, "POST", path, nil)
	w.drive()
	jobs := w.jobsOfKind("issue")
	if len(jobs) != 2 || jobs[0]["state"] != engine.JobFailed || w.ca.Requests(pebbletest.PathFinalize) != 2 || w.versionCount() != 1 {
		t.Fatalf("expected the forced order to fail after finalization\n%s", w.jobs())
	}
	failed := jobs[0]["id"].(string)
	w.restart()
	w.clk.Set(at)
	for range 2 {
		scheduleRenewal(w)
	}
	if jobs := w.jobsOfKind("issue"); len(jobs) != 2 || jobs[0]["state"] != engine.JobFailed {
		t.Fatalf("scheduler replaced or retried the administrator's order\n%s", w.jobs())
	}
	w.admin().must(409, "POST", path, nil)
	w.admin().must(202, "POST", "/api/v1/jobs/"+failed+"/retry", nil)
	if err := w.driveUntil(func() bool { return w.versionCount() == 2 }); err != nil {
		t.Fatal(err)
	}
	if orders, finals := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize); orders != 2 || finals != 2 {
		t.Fatalf("recovery duplicated issuance: orders %d, finalizations %d", orders, finals)
	}
}

func TestIssueWaitsForUncollectedFirstOrder(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondRejected})
	w.issue()
	w.drive()
	jobs := w.jobsOfKind("issue")
	if len(jobs) != 1 || jobs[0]["state"] != engine.JobFailed || w.ca.Requests(pebbletest.PathFinalize) != 1 {
		t.Fatalf("expected a failed download\n%s", w.jobs())
	}
	w.admin().must(409, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.admin().must(202, "POST", "/api/v1/jobs/"+jobs[0]["id"].(string)+"/retry", nil)
	w.drive()
	if w.versionCount() != 1 || w.ca.Requests(pebbletest.PathNewOrder) != 1 || w.ca.Requests(pebbletest.PathFinalize) != 1 {
		t.Fatalf("the original order should be collected exactly once\n%s", w.jobs())
	}
}

func TestRetryCannotStartAnotherOrderDuringDownloadRecovery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected})
	w.issue()
	w.drive()
	first := w.jobsOfKind("issue")[0]
	w.expect(first, "state", engine.JobFailed)
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondRejected})
	w.issue()
	w.drive()
	second := w.jobsOfKind("issue")[0]
	w.expect(second, "state", engine.JobFailed)
	if first["id"] == second["id"] || w.ca.Requests(pebbletest.PathFinalize) != 1 {
		t.Fatal("expected a second order after the first was refused")
	}
	w.admin().must(409, "POST", "/api/v1/jobs/"+first["id"].(string)+"/retry", nil)
	w.expect(w.jobsOfKind("issue")[0], "issueRecovery", "collect")
	w.expect(w.get("/api/v1/jobs/"+second["id"].(string)), "issueRecovery", "collect")
	w.expect(w.get("/api/v1/certificates/" + w.certID + "?include=destinations")["latestIssueJob"].(map[string]any), "issueRecovery", "collect")
	w.admin().must(202, "POST", "/api/v1/jobs/"+second["id"].(string)+"/retry", nil)
	w.drive()
	w.admin().must(409, "POST", "/api/v1/jobs/"+first["id"].(string)+"/retry", nil)
	w.expect(w.get("/api/v1/jobs/"+first["id"].(string)), "issueRecovery", "closed")
	if w.versionCount() != 1 || w.ca.Requests(pebbletest.PathNewOrder) != 2 || w.ca.Requests(pebbletest.PathFinalize) != 1 {
		t.Fatalf("recovery repeated a CA request\n%s", w.jobs())
	}
}

func TestOlderIssueRetryClosesLaterFailedAttempt(t *testing.T) {
	for _, action := range []string{"issue", "force-renew"} {
		t.Run(action, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			versions := 1
			if action == "force-renew" {
				w.issue()
				w.drive()
				versions++
			}
			for range 2 {
				w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondRejected})
				w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/"+action, nil)
				w.drive()
			}
			jobs := w.jobsOfKind("issue")
			first, second := jobs[1]["id"].(string), jobs[0]["id"].(string)
			w.admin().must(202, "POST", "/api/v1/jobs/"+first+"/retry", nil)
			w.drive()
			if w.versionCount() != versions {
				t.Fatal("original retry did not collect a version")
			}
			w.expect(w.get("/api/v1/jobs/"+second), "issueRecovery", "closed")
			w.admin().must(409, "POST", "/api/v1/jobs/"+second+"/retry", nil)
		})
	}
}
