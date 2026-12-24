package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func (w *world) stoppedOrder(c *client) (job, path string) {
	w.t.Helper()
	job = c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)["jobId"].(string)
	w.drive()
	if s := w.jobState(job); s != "failed" && s != "needs_attention" {
		w.t.Fatalf("fixture: the order is %s\n%s", s, w.jobs())
	}
	return job, "/api/v1/jobs/" + job
}

func (w *world) jobState(id string) string {
	w.t.Helper()
	return w.ids(`SELECT state FROM jobs WHERE id=?`, id)[0]
}

func (w *world) archive(c *client, status int) map[string]any {
	w.t.Helper()
	name := c.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)["name"]
	return c.must(status, "PUT", "/api/v1/certificates/"+w.certID+"/archived", map[string]any{"archived": true, "confirmName": name})
}

// The order stopped before the CA took it. Closing it opens the way to remove the certificate.
func TestStoppedOrderIsClosed(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondUnavailable, Times: 500})
	job, path := w.stoppedOrder(admin)
	w.expect(admin.must(200, "GET", path, nil), "canClose", true)
	if got := w.archive(admin, 409)["error"].(string); !strings.Contains(got, "Close it") {
		t.Fatalf("the refusal names no way out: %s", got)
	}
	for _, role := range []string{"viewer", "operator", "scoped"} {
		w.user(role).must(403, "POST", path+"/close/review", nil)
		w.user(role).must(403, "POST", path+"/close", map[string]any{"outcome": "none"})
	}
	review := admin.must(200, "POST", path+"/close/review", nil)
	w.expect(review, "outcome", "none")
	w.expect(review, "certificateName", admin.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)["name"])
	w.expect(review, "closable", true)
	w.expect(review, "renewal", true)
	if w.jobState(job) == "cancelled" || w.auditActions()["job.cancelled"] != 0 {
		t.Fatal("the review closed the order")
	}
	admin.must(409, "POST", path+"/close", map[string]any{"outcome": "issued"})
	admin.must(400, "POST", path+"/close", map[string]any{"outcome": "none", "extra": 1})
	admin.must(200, "POST", path+"/close", map[string]any{"outcome": "none", "pauseRenewal": true})
	if w.jobState(job) != "cancelled" || w.count(`SELECT paused FROM certificates WHERE id=?`, w.certID) != 1 {
		t.Fatalf("not closed and paused:\n%s", w.jobs())
	}
	if a := w.openAlerts(); len(a) != 0 {
		t.Fatalf("alerts stay open: %v", a)
	}
	admin.must(409, "POST", path+"/close/review", nil)
	w.drive()
	if w.count(`SELECT COUNT(*) FROM jobs`) != 1 {
		t.Fatalf("a paused certificate was ordered again:\n%s", w.jobs())
	}
	w.archive(admin, 204)
	w.requireSound()
}

// A certificate the CA issued but VERNIMP did not collect is never hidden, and
// an outcome that changed since the review stops the closing.
func TestIssuedAndUnknownOrdersAreClosedAsWhatTheyAre(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondWith, Status: 404, Times: 50,
		Body: `{"type":"urn:ietf:params:acme:error:malformed","detail":"no"}`})
	job, path := w.stoppedOrder(admin)
	review := admin.must(200, "POST", path+"/close/review", nil)
	w.expect(review, "outcome", "issued")
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathOrder, Mode: pebbletest.RespondUnavailable, Times: 50})
	admin.must(409, "POST", path+"/close", map[string]any{"outcome": "issued"})
	review = admin.must(200, "POST", path+"/close/review", nil)
	w.expect(review, "outcome", "unknown")
	if review["detail"] == nil {
		t.Fatalf("no reason: %v", review)
	}
	admin.must(409, "POST", path+"/close", map[string]any{"outcome": "none"})
	if w.jobState(job) == "cancelled" {
		t.Fatal("closed under an outcome the CA did not confirm")
	}
	closed := admin.must(200, "POST", path+"/close", map[string]any{"outcome": "unknown", "pauseRenewal": true})
	after := admin.must(200, "GET", path, nil)
	if got := after["error"].(string); !strings.Contains(got, "did not confirm") || closed["closable"] != false {
		t.Fatalf("the job hides the unknown outcome: %s", got)
	}
	if after["cause"] != nil {
		t.Fatalf("a closed order still asks for a repair: %v", after["cause"])
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='acme.order.closed' AND detail LIKE '%unknown%'`); n != 1 {
		t.Fatalf("%d audit events name the outcome", n)
	}
	admin.must(409, "POST", path+"/retry", nil)
	// Another order is possible again, and it is a new one.
	w.ca.ClearFaults()
	admin.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	if w.versionCount() != 1 || w.jobState(job) != "cancelled" {
		t.Fatalf("the new order did not finish:\n%s", w.jobs())
	}
	w.requireSound()
}

// The DNS records of a closed order are removed at once, or named and removed
// later through the same action. In production both need an approval.
func TestClosedOrderRemovesItsDNSRecords(t *testing.T) {
	for _, environment := range []string{"lab", "production"} {
		t.Run(environment, func(t *testing.T) {
			w := dnsWorld(t)
			p := w.cfDNS("lab", "cf.example.test")
			w.serveZones("cf.example.test")
			w.mustCert("shop", []string{"shop.cf.example.test"}, p)
			w.exec(`UPDATE certificates SET environment=? WHERE id=?`, environment, w.certID)
			admin := w.admin()
			if environment == "production" {
				w.singleUse(admin, "issue", [2]string{"certificate", w.certID})
			}
			// The records are never served, and the provider refuses to delete them.
			w.cf.SetFaults(cloudflaredouble.Faults{DeleteStatus: 500})
			job, path := w.stoppedOrder(admin)
			if w.cf.Records() == 0 {
				t.Fatalf("fixture: no record is left\n%s", w.jobs())
			}
			if environment == "production" { // the approval of the order is no longer good for a retry
				w.exec(`UPDATE jobs SET approval_id='' WHERE id=?`, job)
			}
			review := admin.must(200, "POST", path+"/close/review", nil)
			left := objects(review["dnsRecords"])
			if len(left) != 1 || !strings.HasSuffix(left[0]["name"].(string), "shop.cf.example.test") || left[0]["dnsProfileId"] != p {
				t.Fatalf("records: %v", review)
			}
			outcome := map[string]any{"outcome": review["outcome"], "pauseRenewal": true}
			approve := func() {
				if environment == "production" {
					admin.must(403, "POST", path+"/close", outcome)
					w.singleUse(admin, "retry", [2]string{"job", job})
				}
			}
			approve()
			if w.jobState(job) == "cancelled" {
				t.Fatal("a refused closing ended the order")
			}
			if closed := admin.must(200, "POST", path+"/close", outcome); len(objects(closed["dnsRecords"])) != 1 {
				t.Fatalf("the record that stays is not named: %v", closed)
			}
			w.expect(admin.must(200, "GET", path, nil), "canClose", true)
			w.archive(admin, 409)
			w.cf.SetFaults(cloudflaredouble.Faults{})
			outcome["outcome"] = "ended"
			w.expect(admin.must(200, "POST", path+"/close/review", nil), "outcome", "ended")
			if closed := admin.must(200, "POST", path+"/close", outcome); len(objects(closed["dnsRecords"])) != 0 || w.cf.Records() != 0 {
				t.Fatalf("the record stays: %v", closed)
			}
			if w.count(`SELECT count(*) FROM audit_log WHERE action='acme.order.records_removal' AND actor<>'system'`) != 1 {
				t.Fatal("History does not say who had the records removed")
			}
			if admin.must(200, "GET", path, nil)["canClose"] != nil {
				t.Fatal("nothing is left to do")
			}
			w.archive(admin, 204)
			w.requireSound()
		})
	}
}

// An agent took the request to an internal CA and never answered. Closing it
// states that, sends nothing, and lets the certificate be ordered again.
func TestUnansweredManagedOrderIsClosedAsUnknown(t *testing.T) {
	a := newADCSAgents(t, "lab")
	path, job := a.issue("silent.svc.lab.test")
	a.lose(job)
	review := a.c.must(200, "POST", "/api/v1/jobs/"+job+"/close/review", nil)
	a.expect(review, "outcome", "unknown")
	a.c.must(409, "POST", "/api/v1/jobs/"+job+"/close", map[string]any{"outcome": "none"})
	a.wantRequest(job, "unknown")
	a.c.must(200, "POST", "/api/v1/jobs/"+job+"/close", map[string]any{"outcome": "unknown"})
	a.wantRequest(job, "failed")
	if a.jobState(job) != "cancelled" || a.submissions(job) != 1 {
		t.Fatalf("not closed, or sent again:\n%s", a.jobs())
	}
	next := a.c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(a.world)
	if next == job || a.jobState(job) != "cancelled" {
		t.Fatalf("no new order:\n%s", a.jobs())
	}
}
