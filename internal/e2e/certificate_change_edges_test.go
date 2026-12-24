package e2e_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// An order that stopped before the CA was asked to issue does not hold up the
// scheduled renewal, whether it was to change the certificate or not.
func TestStoppedOrderDoesNotStopTheRenewal(t *testing.T) {
	for _, change := range []bool{true, false} {
		t.Run(map[bool]string{true: "change", false: "forced renewal"}[change], func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			names := w.latestNames()
			w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondUnavailable, Times: 500})
			path := "/api/v1/certificates/" + w.certID
			var job string
			if change {
				job = w.change(w.admin(), 202, []string{"portal.lab.example.test"})["jobId"].(string)
			} else {
				job = w.admin().must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
			}
			w.drive()
			w.ca.ClearFaults()
			state := func() string {
				j, err := w.app.Engine.Job(w.ctx, job)
				backupOK(t, err)
				return j.State
			}
			if state() != engine.JobNeedsAttention {
				t.Fatalf("the order should have stopped\n%s", w.jobs())
			}
			w.clk.Advance(62 * 24 * time.Hour)
			w.drive()
			page := w.get(path)
			if w.versionCount() != 2 || !slices.Equal(w.latestNames(), names) || page["pendingChange"] != nil || slices.Contains(w.openAlerts(), "issuance_failed") {
				t.Fatalf("%d versions, names %v, pending %v, alerts %v\n%s", w.versionCount(), w.latestNames(), page["pendingChange"], w.openAlerts(), w.jobs())
			}
			if state() != engine.JobCancelled {
				t.Fatalf("the stopped order is still %s", state())
			}
			w.requireSound()
		})
	}
}

// A renewal that waited for its approval goes out when that is given, also
// beside a stopped change. Until then the change can still be corrected.
func TestApprovedRenewalReplacesAStoppedChange(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	names := w.latestNames()
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Mode: pebbletest.RespondUnavailable, Times: 500})
	w.change(w.admin(), 202, []string{"portal.lab.example.test"})
	w.drive()
	w.ca.ClearFaults()
	w.clk.Advance(62 * 24 * time.Hour)
	w.drive()
	path := "/api/v1/certificates/" + w.certID
	if w.versionCount() != 1 || w.get(path)["pendingChange"] == nil {
		t.Fatalf("before the approval\n%s", w.jobs())
	}
	w.approve(w.admin(), map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{}, "actions": []string{"renew"}, "expiresInMinutes": 0, "reason": "test"})
	w.drive()
	if w.versionCount() != 2 || !slices.Equal(w.latestNames(), names) || w.get(path)["pendingChange"] != nil ||
		w.count(`SELECT count(*) FROM jobs WHERE state='failed'`) != 0 {
		t.Fatalf("after the approval: %d versions\n%s", w.versionCount(), w.jobs())
	}
}

// The CA may have issued for a stopped change: it stays until a person collects
// it, and the page does not promise a renewal meanwhile.
func TestFinalisedChangeIsLeftToAPerson(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	w.ca.Inject(pebbletest.Fault{Path: pebbletest.PathCertificate, Mode: pebbletest.RespondUnavailable, Times: 500})
	job := w.change(w.admin(), 202, []string{"portal.lab.example.test"})["jobId"].(string)
	w.drive()
	w.ca.ClearFaults()
	path := "/api/v1/certificates/" + w.certID
	w.expect(w.get(path)["next"].(map[string]any), "kind", "repair")
	orders := w.ca.Requests(pebbletest.PathNewOrder)
	w.clk.Advance(62 * 24 * time.Hour)
	w.drive()
	if w.versionCount() != 1 || w.ca.Requests(pebbletest.PathNewOrder) != orders {
		t.Fatalf("ordered beside a submitted order\n%s", w.jobs())
	}
	w.admin().must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	w.drive()
	if !slices.Contains(w.latestNames(), "portal.lab.example.test") {
		t.Fatalf("not collected: %v\n%s", w.latestNames(), w.jobs())
	}
}

// The chain of the CA that a change goes to ends before the order runs.
func TestChangeToACAWhoseChainEndsDoesNotStopTheRenewal(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	bad := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{"name": "Short", "environment": "lab", "caValidityDays": 44, "leafValidityDays": 30}))
	g, _, _ := issuingGeneration(w, bad+"-g1")
	w.clk.Set(g.NotAfter.Add(-20 * 24 * time.Hour))
	good := id(w, w.admin().must(201, "POST", issuingCAsPath, map[string]any{"name": "Good", "environment": "lab", "leafValidityDays": 30}))
	w.clk.Set(g.NotAfter.Add(-time.Hour))
	c := w.admin()
	path := "/api/v1/certificates"
	cert := id(w, c.must(201, "POST", path, map[string]any{"name": "Leaf", "caProfileId": good, "names": []string{"svc.lab.example.test"}, "keyPolicy": "ecdsa-p256"}))
	path += "/" + cert
	c.must(202, "POST", path+"/issue", nil)
	w.drive()
	draft := map[string]any{"caProfileId": bad, "names": []string{"new.lab.example.test"}, "keyPolicy": "ecdsa-p256"}
	plan := c.must(200, "POST", path+"/change/review", draft)
	job := c.must(202, "POST", path+"/change", map[string]any{"change": draft, "review": plan["review"]})["jobId"].(string)
	w.clk.Set(g.NotAfter.Add(time.Hour))
	pass := func(n int) {
		for range n {
			backupOK(t, w.app.Service.Schedule(w.ctx))
			for range 5 {
				_, err := w.app.Engine.Tick(w.ctx)
				backupOK(t, err)
			}
			w.clk.Advance(time.Minute)
		}
	}
	pass(3)
	stopped, err := w.app.Engine.Job(w.ctx, job)
	backupOK(t, err)
	pass(5)
	if now, err := w.app.Engine.Job(w.ctx, job); err != nil || stopped.State != engine.JobNeedsAttention || now.Attempt != stopped.Attempt {
		t.Fatalf("the stopped change is retried in every pass: %+v %v", now, err)
	}
	// A new change to that CA is refused with the reason.
	if status, out := w.admin().do("POST", path+"/change/review", draft, nil); status != 400 || !strings.Contains(store.JSONString(out), "has expired") {
		t.Fatalf("review: %d %v", status, out)
	}
	w.clk.Advance(28 * 24 * time.Hour)
	pass(3)
	if n := w.count(`SELECT count(*) FROM versions WHERE certificate_id=?`, cert); n != 2 || !reflect.DeepEqual(w.get(path)["names"], []any{"svc.lab.example.test"}) {
		t.Fatalf("%d versions two days before the end\n%s", n, w.jobs())
	}
}

// What a person confirmed is ordered from the CA as it was then.
func TestCAOfAQueuedChangeCannotBeEdited(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	w.issue()
	w.drive()
	c := w.admin()
	other := id(w, c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("second ca", nil)))
	draft := with(changeOf(w, []string{"vpn.lab.example.test"}), "caProfileId", other)
	path := "/api/v1/certificates/" + w.certID + "/change"
	plan := c.must(200, "POST", path+"/review", draft)
	job := c.must(202, "POST", path, map[string]any{"change": draft, "review": plan["review"], "ownPassword": adminPassword})["jobId"].(string)
	body := w.acmeEditBody(other)
	body["directoryUrl"] = w.ca.DirectoryURL + "-other"
	c.must(409, "PUT", "/api/v1/ca-profiles/"+other, body)
	// A person can still retry an order that failed, under the same confirmation.
	w.exec(`UPDATE jobs SET state='failed' WHERE id=?`, job)
	c.must(409, "PUT", "/api/v1/ca-profiles/"+other, body)
	w.exec(`UPDATE jobs SET state='queued' WHERE id=?`, job)
	w.drive()
	if !slices.Equal(w.latestNames(), []string{"vpn.lab.example.test"}) {
		t.Fatalf("not issued as confirmed: %v\n%s", w.latestNames(), w.jobs())
	}
}

// A change that goes to AD CS: its settings are held while it is queued, and
// when no agent takes it, the certificate renews as before.
func TestChangeToADCSThatNoAgentTakes(t *testing.T) {
	w, _, _, _, settings, d := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	good := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Good", "environment": "lab", "leafValidityDays": 30}))
	cert := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Leaf", "caProfileId": good, "names": []string{"old.svc.lab.test"}, "keyPolicy": "ecdsa-p256"}))
	path := "/api/v1/certificates/" + cert
	c.must(202, "POST", path+"/issue", nil)
	scheduleAndTickADCS(w)
	draft := map[string]any{"caProfileId": profile, "names": []string{"new.svc.lab.test"}, "keyPolicy": "ecdsa-p256"}
	plan := c.must(200, "POST", path+"/change/review", draft)
	job := c.must(202, "POST", path+"/change", map[string]any{"change": draft, "review": plan["review"]})["jobId"].(string)
	edited := with(settings, "allowedNames", []string{"other.svc.lab.test"})
	c.must(409, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", edited)
	c.must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "inspect"})
	adcsTick(w)
	j, err := w.app.Engine.Job(w.ctx, job)
	backupOK(t, err)
	if j.State != engine.JobNeedsAttention || w.count(`SELECT count(*) FROM adcs_requests WHERE job_id=? AND state='submitting'`, job) != 1 {
		t.Fatalf("the change should wait for an agent: %+v", j)
	}
	w.expect(w.get(path)["next"].(map[string]any), "kind", "renew")
	w.clk.Advance(27 * 24 * time.Hour)
	for range 3 {
		scheduleAndTickADCS(w)
	}
	if n := w.count(`SELECT count(*) FROM versions WHERE certificate_id=?`, cert); n != 2 || w.count(`SELECT count(*) FROM adcs_requests WHERE state='submitting'`) != 0 {
		t.Fatalf("%d versions\n%s", n, w.jobs())
	}
	w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", edited)
}

// The same for a forced renewal: the scheduled one takes its place, once. The
// request was never offered, or the offer ran out.
func TestForcedRenewalAtADCSThatNoAgentTakes(t *testing.T) {
	for _, offered := range []bool{false, true} {
		t.Run(map[bool]string{false: "not offered", true: "offer ran out"}[offered], func(t *testing.T) {
			w, _, intermediate, peer, settings, d := newADCSWorld(t)
			c := w.admin()
			path := createADCSCertificate(w, id(w, c.must(201, "POST", adcsPath, settings)), "old.svc.lab.test")
			c.must(202, "POST", path+"/issue", nil)
			adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
			job := c.must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
			if offered {
				adcsTick(w)
				w.clk.Advance(48 * time.Hour)
				adcsTick(w)
				if lease, err := w.app.Service.Workers.PollBinary(w.ctx, peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true}); err != nil || lease.ID != "" {
					t.Fatalf("a stopped request was handed out: %+v %v", lease, err)
				}
			} else {
				mode := "/api/v1/hosts/" + d.ID + "/mode"
				c.must(200, "POST", mode, map[string]string{"mode": "inspect"})
				adcsTick(w)
				c.must(200, "POST", mode, map[string]string{"mode": "deliver"})
			}
			if j, err := w.app.Engine.Job(w.ctx, job); err != nil || j.State != engine.JobNeedsAttention {
				t.Fatalf("the forced renewal should have stopped: %+v %v", j, err)
			}
			advanceToADCSRenewal(w, w.admin(), path)
			adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 74, nil)
			scheduleAndTickADCS(w)
			stopped, err := w.app.Engine.Job(w.ctx, job)
			backupOK(t, err)
			if w.count(`SELECT count(*) FROM adcs_requests WHERE job_id=? AND state='failed'`, job) != 1 || stopped.State != engine.JobCancelled ||
				w.count(`SELECT count(*) FROM jobs WHERE kind='issue'`) != 3 || w.count(`SELECT count(*) FROM versions`) != 2 {
				t.Fatalf("%s", w.jobs())
			}
		})
	}
}

// An agent took the request of a stopped order. Nothing is ordered beside it,
// and the page does not promise a renewal.
func TestRequestThatAnAgentTookHoldsTheRenewal(t *testing.T) {
	w, _, intermediate, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "old.svc.lab.test")
	c.must(202, "POST", path+"/issue", nil)
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
	draft := map[string]any{"caProfileId": profile, "names": []string{"new.svc.lab.test"}, "keyPolicy": "ecdsa-p256"}
	plan := c.must(200, "POST", path+"/change/review", draft)
	job := c.must(202, "POST", path+"/change", map[string]any{"change": draft, "review": plan["review"]})["jobId"].(string)
	adcsLease(w, peer, workerchan.SubmitCSR)
	w.clk.Advance(48 * time.Hour)
	adcsTick(w)
	if w.count(`SELECT count(*) FROM jobs j JOIN adcs_requests r ON r.job_id=j.id WHERE j.id=? AND j.state='needs_attention' AND r.state='submitting'`, job) != 1 {
		t.Fatalf("the change should have stopped without an answer\n%s", w.jobs())
	}
	c = w.admin()
	w.expect(c.must(200, "GET", path, nil)["next"].(map[string]any), "kind", "repair")
	advanceToADCSRenewal(w, w.admin(), path)
	if w.count(`SELECT count(*) FROM jobs WHERE kind='issue'`) != 2 {
		t.Fatalf("ordered beside it\n%s", w.jobs())
	}
}

// The renewal waits for its approval when the agent takes the request.
func TestRequestTakenWhileTheRenewalWaitsForItsApproval(t *testing.T) {
	a := newADCSAgents(t, "production")
	a.settings["hostIds"] = []string{a.first.id}
	a.c.must(204, "PUT", "/api/v1/ca-profiles/"+a.profile+"/adcs", a.settings)
	path := createADCSCertificate(a.world, a.profile, "old.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	object := [2]string{"certificate", certificate}
	a.singleUse(a.c, approval.ActionIssue, object)
	a.c.must(202, "POST", path+"/issue", nil)
	adcsTick(a.world)
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 73)
	a.singleUse(a.c, approval.ActionForceRenew, object)
	forced := a.c.must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
	adcsTick(a.world)
	a.exec(`UPDATE jobs SET state='needs_attention' WHERE id=?`, forced)
	renewal := a.renew(path)
	// A person repeats the forced one meanwhile, and it stops again.
	a.exec(`UPDATE jobs SET state='queued' WHERE id=?`, forced)
	a.first.poll(a.world, workerchan.SubmitCSR)
	a.exec(`UPDATE jobs SET state='needs_attention' WHERE id=?`, forced)
	a.approve(a.c, map[string]any{"kind": "standing", "certificateId": certificate, "bindingIds": []string{}, "actions": []string{"renew"}, "reason": "test"})
	for range 3 {
		a.clk.Advance(time.Minute)
		scheduleAndTickADCS(a.world)
	}
	j, err := a.app.Engine.Job(a.ctx, renewal)
	backupOK(t, err)
	if j.State != engine.JobNeedsAttention || a.count(`SELECT count(*) FROM adcs_requests WHERE job_id=?`, renewal) != 0 {
		t.Fatalf("ordered beside a request that an agent took: %+v\n%s", j, a.jobs())
	}
	if status, out := a.c.do("POST", "/api/v1/jobs/"+renewal+"/retry", nil, nil); status != 409 || !strings.Contains(store.JSONString(out), "took or answered") {
		t.Fatalf("retry: %d %v", status, out)
	}
}

// AD CS issues something unusable for a change. That says nothing about the
// certificate with its old names.
func TestUnusableChangeAtADCSDoesNotStopTheRenewal(t *testing.T) {
	w, _, intermediate, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "old.svc.lab.test")
	c.must(202, "POST", path+"/issue", nil)
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
	draft := map[string]any{"caProfileId": profile, "names": []string{"new.svc.lab.test"}, "keyPolicy": "ecdsa-p256"}
	plan := c.must(200, "POST", path+"/change/review", draft)
	c.must(202, "POST", path+"/change", map[string]any{"change": draft, "review": plan["review"]})
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 74, enableADCSClientAuth)
	advanceToADCSRenewal(w, w.admin(), path)
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 75, nil)
	page := w.get(path)
	w.expect(page, "currentVersion", 2.0)
	if !reflect.DeepEqual(page["names"], []any{"old.svc.lab.test"}) {
		t.Fatalf("renewed as %v", page["names"])
	}
}

// The end of the renewal approval is the one a person saw and confirmed.
func TestChangeKeepsOnlyTheEndDateThatWasConfirmed(t *testing.T) {
	w := productionWorld(t, options{})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	grant := id(w, w.standing(w.admin(), 60*24*30, "renew", "deliver"))
	w.issue()
	w.drive()
	path := "/api/v1/certificates/" + w.certID
	names := []string{"fw.lab.example.test", "vpn.lab.example.test"}
	draft := changeOf(w, names)
	review := func() map[string]any { return w.admin().must(200, "POST", path+"/change/review", draft) }
	plan := review()
	shown := plan["approval"].(map[string]any)
	end := w.approvals(w.admin())[grant]["expiresAt"]
	if end == nil || shown["expiresAt"] != end || !reflect.DeepEqual(shown["actions"], []any{"deliver", "renew"}) || !reflect.DeepEqual(shown["bindingIds"], []any{w.bindingID}) {
		t.Fatalf("shown: %v, the approval ends %v", shown, end)
	}
	// Another administrator changes the end after the confirmation.
	other := w.user("admin")
	w.admin().must(202, "POST", path+"/change", map[string]any{"change": draft, "review": plan["review"], "ownPassword": adminPassword})
	other.must(200, "POST", approvals+"/"+grant+"/confirm", map[string]any{"removeEndDate": true, "password": userPassword})
	w.drive()
	if !slices.Equal(w.latestNames(), names) {
		t.Fatalf("issued as %v\n%s", w.latestNames(), w.jobs())
	}
	w.expect(w.deployment(), "stage", "verified")
	if n := w.count(`SELECT count(*) FROM approvals WHERE kind='standing' AND id<>?`, grant); n != 0 {
		t.Fatalf("%d approvals nobody confirmed", n)
	}
	// The page asks a person before the renewal.
	if page := w.get(path); page["approvalNeededBy"] == nil {
		t.Fatalf("nobody is asked: next %v", page["next"])
	}

	// Between the review and the confirmation, the review is out of date.
	grant = id(w, w.standing(w.admin(), 60*24*30, "renew", "deliver"))
	draft = changeOf(w, []string{"fw.lab.example.test"})
	plan = review()
	w.user("admin").must(200, "POST", approvals+"/"+grant+"/confirm", map[string]any{"removeEndDate": true, "password": userPassword})
	w.admin().must(409, "POST", path+"/change", map[string]any{"change": draft, "review": plan["review"], "ownPassword": adminPassword})
	if again := review(); again["approval"].(map[string]any)["expiresAt"] != nil {
		t.Fatalf("still shows an end: %v", again["approval"])
	}
}

// Right after a change the review says that the approval is still on its way.
func TestSecondChangeSaysThatTheApprovalIsStillDue(t *testing.T) {
	w := productionWorld(t, options{})
	w.singleUse(w.admin(), "issue", [2]string{"certificate", w.certID})
	w.standing(w.admin(), 0, "renew", "deliver")
	w.issue()
	w.drive()
	w.change(w.admin(), 202, []string{"fw.lab.example.test", "vpn.lab.example.test"})
	for n := 0; n < 50 && w.versionCount() == 1; n++ {
		_, err := w.app.Engine.Tick(w.ctx)
		backupOK(t, err)
		w.clk.Advance(5 * time.Second)
	}
	path, draft := "/api/v1/certificates/"+w.certID+"/change/review", changeOf(w, []string{"fw.lab.example.test"})
	plan := w.admin().must(200, "POST", path, draft)
	w.expect(plan, "renews", false)
	w.expect(plan, "approvalDue", true)
	w.drive()
	plan = w.admin().must(200, "POST", path, draft)
	w.expect(plan, "renews", true)
	if plan["approvalDue"] != nil || plan["approval"] == nil {
		t.Fatalf("after the pass: %v", plan)
	}
}
