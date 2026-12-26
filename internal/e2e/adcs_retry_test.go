package e2e_test

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// refusedOrder is an order that both agents refused before they called the CA.
func (a *adcsAgents) refusedOrder(name string) (path, job string) {
	a.t.Helper()
	path, job = a.issue(name)
	adcsTick(a.world)
	a.refuseByAll(job)
	return path, job
}

func (a *adcsAgents) refuseByAll(job string) {
	a.t.Helper()
	refused := workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_pair_not_allowed"}
	adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), refused)
	a.settle()
	adcsReport(a.world, a.next.peer, a.next.poll(a.world, workerchan.SubmitCSR), refused)
	a.settle(a.first, a.next)
	assertADCSTerminal(a.world, job, "adcs_pair_not_allowed")
}

func (a *adcsAgents) allow(name string) {
	a.t.Helper()
	adcsExec(a.world, `UPDATE adcs_profiles SET allowed_names=json_array(?), allowed_suffixes='[]' WHERE ca_profile_id=?`, name, a.profile)
}

// wantRetry checks that the page offers a retry exactly when the server takes one.
func (a *adcsAgents) wantRetry(path, job string, want bool) {
	a.t.Helper()
	page := a.c.must(200, "GET", path, nil)
	action := page["actions"].(map[string]any)["retryOrder"].(map[string]any)
	if action["allowed"] != true {
		a.t.Errorf("an administrator lost access to orders of this certificate: %v", action)
	}
	recovery, _ := a.c.must(200, "GET", "/api/v1/jobs/"+job, nil)["issueRecovery"].(string)
	if (recovery == "closed") == want {
		a.t.Errorf("issueRecovery %q, want a retry %v", recovery, want)
	}
	if want {
		return
	}
	status, out := a.c.do("POST", "/api/v1/jobs/"+job+"/retry", nil, nil)
	if status != 409 || !strings.Contains(strings.ToLower(fmt.Sprint(out)), "order the certificate again") {
		a.t.Errorf("retry of a finished order: %d %v", status, out)
	}
}

// Nothing was sent, so the same request goes out once the cause is gone, and
// the CA gets it exactly once.
func TestADCSRefusedOrderGoesAgain(t *testing.T) {
	a := newADCSAgents(t, "lab")
	path, job := a.refusedOrder("again.svc.lab.test")
	csr, before := adcsSavedCSR(a.world, job), a.submissions(job)
	a.wantRetry(path, job, true)

	// Still refused: it stops again and can go again.
	a.c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	a.c.must(409, "POST", "/api/v1/jobs/"+job+"/retry", nil) // it runs
	adcsTick(a.world)
	a.refuseByAll(job)
	a.wantRetry(path, job, true)

	a.c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	adcsTick(a.world)
	l := a.first.poll(a.world, workerchan.SubmitCSR)
	if e := l.Operation.Enrollment; e.Intent != job || e.Resubmit || !bytes.Equal(e.CSR, csr) {
		t.Fatalf("the retry did not send the same request: %+v", e)
	}
	a.next.poll(a.world, "")
	a.finish(a.first, l, 91)
	a.settle(a.first, a.next)
	if j, err := a.app.Engine.Job(a.ctx, job); err != nil || j.State != engine.JobSucceeded {
		t.Fatalf("job %+v, %v", j, err)
	}
	a.wantSubmissions(job, before+3, 1)
	if n := len(a.c.must(200, "GET", path, nil)["versions"].([]any)); n != 1 {
		t.Errorf("%d versions", n)
	}
}

// Count leased offers separately from submissions to the CA. A refusal
// consumes a lease but has no request ID. A read-back is not a submission.
func (a *adcsAgents) wantSubmissions(job string, offers, sent int) {
	a.t.Helper()
	if got := a.submissions(job); got != offers {
		a.t.Errorf("%d offers were leased, want %d", got, offers)
	}
	var got int
	if err := a.app.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations WHERE job_id=?
		AND json_extract(operation,'$.kind')='submit_csr' AND json_extract(result,'$.request_id')>0`, job).Scan(&got); err != nil || got != sent {
		a.t.Errorf("the CA got %d requests, want %d (%v)", got, sent, err)
	}
}

func (a *adcsAgents) finishRefusedRetry(job string, agent adcsAgent) {
	a.t.Helper()
	adcsTick(a.world)
	l := agent.poll(a.world, workerchan.SubmitCSR)
	if e := l.Operation.Enrollment; e.Intent != job || e.Resubmit {
		a.t.Fatalf("unexpected submission: %+v", e)
	}
	a.finish(agent, l, 91)
	a.settle(a.first, a.next)
	a.wantRequest(job, "issued")
	a.wantSubmissions(job, 3, 1) // two refusals, then one submission
}

func (a *adcsAgents) approvedOrder(name string) (path, job string) {
	a.t.Helper()
	path = createADCSCertificate(a.world, a.profile, name)
	a.singleUse(a.c, approval.ActionIssue, [2]string{"certificate", strings.TrimPrefix(path, "/api/v1/certificates/")},
		[2]string{"worker_host", a.first.id}, [2]string{"worker_host", a.next.id})
	job = a.c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(a.world)
	return path, job
}

func TestADCSRefusedRetryAfterApprovalEnds(t *testing.T) {
	a := newADCSAgents(t, "production")
	_, job := a.approvedOrder("expired.svc.lab.test")
	a.refuseByAll(job)
	a.clk.Advance(approval.RetryWindow + time.Hour)
	a.c = a.admin()
	a.c.must(403, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	a.settle(a.first, a.next)
	a.wantRequest(job, "refused")
	a.wantSubmissions(job, 2, 0)
}

func TestADCSRefusedRetryWithFewerApprovedAgents(t *testing.T) {
	a := newADCSAgents(t, "production")
	path, _ := a.approvedOrder("fewer.svc.lab.test")
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 73)
	grant := map[string]any{"kind": "standing", "certificateId": strings.TrimPrefix(path, "/api/v1/certificates/"),
		"bindingIds": []string{}, "actions": []string{"renew"}, "reason": "test"}
	a.approve(a.c, grant)
	job := a.renew(path)
	a.next.poll(a.world, "")
	a.refuseByAll(job)

	// Replace the approval while only the second agent is assigned. Both
	// are available again at retry time, and the first is preferred.
	assign := func(ids ...string) {
		t.Helper()
		a.settings["hostIds"] = ids
		a.c.must(204, "PUT", "/api/v1/ca-profiles/"+a.profile+"/adcs", a.settings)
	}
	assign(a.next.id)
	delete(grant, "scopeHash")
	narrower := a.approve(a.c, grant)
	if ids := narrower["enrollmentAgentIds"].([]any); len(ids) != 1 || ids[0] != a.next.id {
		t.Fatalf("unexpected agents %v", ids)
	}
	assign(a.first.id, a.next.id)
	a.c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	a.finishRefusedRetry(job, a.next)
	if j, err := a.app.Engine.Job(a.ctx, job); err != nil || j.ApprovalID != narrower["id"] {
		t.Fatalf("the retry did not use the narrower approval: %s (%v)", j.ApprovalID, err)
	}
}

func TestADCSRefusedRetryConcurrent(t *testing.T) {
	a := newADCSAgents(t, "lab")
	_, job := a.refusedOrder("concurrent.svc.lab.test")
	var wg sync.WaitGroup
	var status [2]int
	start := make(chan struct{})
	for i, c := range []*client{a.c, a.admin()} {
		wg.Go(func() {
			<-start
			status[i], _ = c.do("POST", "/api/v1/jobs/"+job+"/retry", nil, nil)
		})
	}
	close(start)
	wg.Wait()
	if status != [2]int{202, 409} && status != [2]int{409, 202} {
		t.Fatalf("concurrent retries returned %v, want one acceptance and one conflict", status)
	}
	a.finishRefusedRetry(job, a.first)
}

func TestADCSRefusedRetryAcrossRestart(t *testing.T) {
	a := newADCSAgents(t, "lab")
	_, job := a.refusedOrder("restart.svc.lab.test")
	a.restart()
	a.wantRequest(job, "refused")
	a.admin().must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	a.restart()
	a.finishRefusedRetry(job, a.first)
}

// A refusal while reading a lost receipt cannot turn the original offer
// back into a request that was never sent.
func TestADCSRefusedOrderLostReceipt(t *testing.T) {
	a := newADCSAgents(t, "lab")
	_, job := a.refusedOrder("lost.svc.lab.test")
	a.c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	a.lose(job)
	before := a.submissions(job)
	for range 2 {
		a.c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
		adcsTick(a.world)
		lease := a.first.poll(a.world, workerchan.RetrieveRequest)
		adcsReport(a.world, a.first.peer, lease, workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_permission_off"})
		a.settle(a.first, a.next)
		a.wantRequest(job, "unknown")
		if got := a.submissions(job); got != before {
			t.Fatalf("read-back increased submissions from %d to %d", before, got)
		}
	}
}

// Two orders for one certificate must never both go out.
func TestADCSRefusedOrderStaysClosedAfterANewOne(t *testing.T) {
	a := newADCSAgents(t, "lab")
	path, old := a.refusedOrder("newer.svc.lab.test")
	next := a.c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	if next == old {
		t.Fatal("no new order")
	}
	closed := func() {
		t.Helper()
		if got, _ := a.c.must(200, "GET", "/api/v1/jobs/"+old, nil)["issueRecovery"].(string); got != "closed" {
			t.Errorf("issueRecovery %q", got)
		}
		a.c.must(409, "POST", "/api/v1/jobs/"+old+"/retry", nil)
	}
	closed()
	adcsTick(a.world)
	l := a.first.poll(a.world, workerchan.SubmitCSR)
	if l.Operation.Enrollment.Intent != next {
		t.Fatalf("leased %s", l.Operation.Enrollment.Intent)
	}
	a.finish(a.first, l, 92)
	closed()
	a.settle(a.first, a.next)
}

// An older order can send its request after a newer one was refused. Then the
// refused one stays closed, whatever became of the other request, which can
// still be read back.
func TestADCSRefusedOrderStaysClosedAfterALaterRequest(t *testing.T) {
	for _, state := range []string{"pending", "unknown"} {
		t.Run(state, func(t *testing.T) {
			a := newADCSAgents(t, "lab")
			path, refused := a.refusedOrder("reversed.svc.lab.test")
			a.clk.Advance(time.Minute)
			other := a.c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			if state == "pending" {
				adcsTick(a.world)
				adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "pending", RequestID: 93})
				a.clk.Advance(5 * time.Second)
				adcsTick(a.world)
				a.clk.Advance(24 * time.Hour)
				adcsTick(a.world)
				a.c = a.admin()
				a.wantRequest(other, "pending")
			} else {
				a.lose(other)
			}
			if j, err := a.app.Engine.Job(a.ctx, other); err != nil || j.State != engine.JobNeedsAttention {
				t.Fatalf("job %+v, %v", j, err)
			}
			// The order that sent its request is now the older one of the two.
			adcsExec(a.world, `UPDATE jobs SET rowid=(SELECT min(rowid)-1 FROM jobs) WHERE id=?`, other)
			cert := a.c.must(200, "GET", path+"?include=destinations", nil)
			if current, status := cert["latestIssueJob"].(map[string]any), cert["adcsRequest"].(map[string]any); current["id"] != other || status["jobId"] != other {
				t.Errorf("certificate must offer read-back of %s: order %v, request %v", other, current, status)
			}
			before := a.submissions(refused)
			stays := func() {
				t.Helper()
				a.wantRetry(path, refused, false)
				adcsTick(a.world)
				a.wantRequest(refused, "refused")
				if got := a.submissions(refused); got != before {
					t.Errorf("the refused order was offered again: %d submissions, want %d", got, before)
				}
			}
			stays()
			a.c.must(202, "POST", "/api/v1/jobs/"+other+"/retry", nil)
			adcsTick(a.world)
			if state == "unknown" {
				a.first.poll(a.world, workerchan.RetrieveRequest)
				if n := a.submissions(other); n != 1 {
					t.Errorf("reading back submitted again: %d", n)
				}
				return
			}
			l := a.first.poll(a.world, workerchan.RetrieveRequest)
			l.Operation.Enrollment.CSR = adcsSavedCSR(a.world, other) // the CA has it
			a.finish(a.first, l, 93)
			if j, err := a.app.Engine.Job(a.ctx, other); err != nil || j.State != engine.JobSucceeded {
				t.Fatalf("the read-back ended as %+v, %v", j, err)
			}
			stays()
		})
	}
}

// An order that ended before it had a request must not send one once a newer
// order exists.
func TestADCSOrderWithoutARequestEndsWithTheNext(t *testing.T) {
	a := newADCSAgents(t, "lab")
	path, old := a.issue("names.svc.lab.test")
	a.allow("other.svc.lab.test")
	adcsTick(a.world)
	if j, err := a.app.Engine.Job(a.ctx, old); err != nil || j.State != engine.JobFailed || a.count(`SELECT count(*) FROM adcs_requests`) != 0 {
		t.Fatalf("job %+v, %v", j, err)
	}
	a.allow("names.svc.lab.test")
	refused := a.c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(a.world)
	a.refuseByAll(refused)

	if got, _ := a.c.must(200, "GET", "/api/v1/jobs/"+old, nil)["issueRecovery"].(string); got != "closed" {
		t.Errorf("issueRecovery of the older order %q", got)
	}
	if status, out := a.c.do("POST", "/api/v1/jobs/"+old+"/retry", nil, nil); status != 409 {
		t.Fatalf("retry of the older order: %d %v", status, out)
	}
	a.wantRetry(path, refused, true)
}

// A name that the profile no longer allows leaves the order refused, so that
// the profile can be corrected.
func TestADCSRetryChecksNamesFirst(t *testing.T) {
	a := newADCSAgents(t, "lab")
	_, refused := a.refusedOrder("names.svc.lab.test")
	a.allow("other.svc.lab.test")
	status, out := a.c.do("POST", "/api/v1/jobs/"+refused+"/retry", nil, nil)
	if status != 409 || !strings.Contains(fmt.Sprint(out), "does not allow DNS name names.svc.lab.test") {
		t.Errorf("retry with a name that is not allowed: %d %v", status, out)
	}
	a.wantRequest(refused, "refused")
	a.allow("names.svc.lab.test")
	a.c.must(202, "POST", "/api/v1/jobs/"+refused+"/retry", nil)
	a.wantRequest(refused, "submitting")
}

// The new CA need not be in use yet. Its template can still be edited
// while an order to move a certificate there is stopped at the agent.
func TestADCSRefusedChangeKeepsItsTemplate(t *testing.T) {
	a := newADCSAgents(t, "lab")
	const name = "move.svc.lab.test"
	path, _ := a.issue(name)
	adcsTick(a.world)
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 71)
	a.settings["name"] = "Second CA"
	target := id(a.world, a.c.must(201, "POST", adcsPath, a.settings))
	draft := map[string]any{"caProfileId": target, "names": []string{name}, "keyPolicy": "ecdsa-p256"}
	plan := a.c.must(200, "POST", path+"/change/review", draft)
	job := a.c.must(202, "POST", path+"/change", map[string]any{"change": draft, "review": plan["review"]})["jobId"].(string)
	adcsTick(a.world)
	a.refuseByAll(job)
	before := a.submissions(job)
	edit := "/api/v1/ca-profiles/" + target + "/adcs"
	original := a.settings["template"]
	a.settings["template"] = "OtherServer"
	a.c.must(204, "PUT", edit, a.settings)
	retry := "/api/v1/jobs/" + job
	if hint := a.c.must(200, "GET", retry, nil)["issueRecovery"]; hint != "closed" {
		t.Errorf("retry after a change of template = %v", hint)
	}
	status, out := a.c.do("POST", retry+"/retry", nil, nil)
	if status != 409 || !strings.Contains(fmt.Sprint(out), "template") {
		t.Fatalf("changed template: %d %v", status, out)
	}
	a.settle(a.first, a.next)
	a.wantRequest(job, "refused")
	if got := a.submissions(job); got != before {
		t.Fatalf("the changed template got another submission: %d, want %d", got, before)
	}
	// A correction that restores the exact original pair allows the retry.
	a.settings["template"] = original
	a.c.must(204, "PUT", edit, a.settings)
	a.c.must(202, "POST", retry+"/retry", nil)
	adcsTick(a.world)
	l := a.first.poll(a.world, workerchan.SubmitCSR)
	if l.Operation.Enrollment.Template != original || a.submissions(job) != before+1 {
		t.Fatalf("unexpected template or submission count after restoring the template")
	}
}

func TestADCSFinishedOrdersOfferNoRetry(t *testing.T) {
	t.Run("denied", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		path, job := a.issue("denied.svc.lab.test")
		adcsTick(a.world)
		adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "denied", RequestID: 74, Disposition: "The template denied this request."})
		a.settle(a.first, a.next)
		a.wantRetry(path, job, false)
	})
	// The original server may have sent the request after the backup was made.
	t.Run("restored", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		path, job := a.refusedOrder("restored.svc.lab.test")
		if err := a.app.Service.Audit.Append(a.ctx, audit.Event{Actor: "test", Action: "backup.restored", ObjectType: "instance", ObjectID: "test"}); err != nil {
			t.Fatal(err)
		}
		a.clk.Advance(time.Second)
		a.wantRetry(path, job, false)
	})
}
