package e2e_test

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func parkedRenewalApproval(t *testing.T) (*world, *client, string, map[string]any) {
	t.Helper()
	w := productionWorld(t, options{noBinding: true})
	w.ca.DisableARI()
	issueForApprovalParking(w)
	at, _ := renewalAt(w)
	w.clk.Set(at)
	scheduleRenewal(w)
	c := w.admin()
	job := w.jobsOfKind("issue")[0]
	w.expect(job, "state", "needs_attention")
	jobID := id(w, job)
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "renew", "certificateId": w.certID, "jobId": jobID})
	w.expect(preview, "covered", false)
	return w, c, jobID, map[string]any{"kind": "single_use", "action": "renew", "objects": preview["named"],
		"renewalJobId": jobID}
}

func TestSignInConfirmationConcurrentRenewalApprovals(t *testing.T) {
	w, c, jobID, input := parkedRenewalApproval(t)
	var wg sync.WaitGroup
	var status [2]int
	for i, reviewer := range []*client{c, w.admin()} {
		wg.Go(func() { status[i], _ = reviewer.do("POST", approvals, input, nil) })
	}
	wg.Wait()
	if status != [2]int{201, 409} && status != [2]int{409, 201} {
		t.Fatalf("concurrent grants returned %v, want one creation and one conflict", status)
	}
	question := map[string]any{"action": "renew", "certificateId": w.certID, "jobId": jobID}
	covered := c.must(200, "POST", approvals+"/preview", question)
	w.expect(covered, "covered", true)
	grant := covered["coveredBy"].(string)
	w.expect(c.must(200, "POST", approvals+"/preview", with(question, "jobId", "another-order")), "covered", false)
	if w.count(`SELECT count(*) FROM approvals WHERE action='renew'`) != 1 ||
		w.count(`SELECT count(*) FROM audit_log WHERE action='approval.created' AND object_id=?
			AND json_extract(detail,'$.authenticated_at_sign_in')=1`, grant) != 1 {
		t.Fatal("expected exactly one grant and evidence of the session confirmation")
	}
	scheduleRenewal(w)
	jobs := w.jobsOfKind("issue")
	if len(jobs) != 2 || jobs[0]["id"] != jobID || jobs[0]["approvalId"] != grant || jobs[0]["state"] != "queued" {
		t.Fatal("the scheduler did not admit the original parked renewal under the one-time grant")
	}
	w.expect(w.approvals(c)[grant], "usedBy", jobID)
	c.must(409, "POST", approvals, input)
}

func TestSignInConfirmationRejectsChangedRenewal(t *testing.T) {
	w, c, _, input := parkedRenewalApproval(t)
	c.must(400, "POST", approvals, with(input, "renewalJobId", ""))
	c.must(400, "POST", approvals, with(input, "renewalJobId", nil))
	c.must(400, "POST", approvals, with(input, "action", "force_renew"))
	c.must(409, "POST", approvals, with(input, "renewalJobId", "not-current"))
	path := "/api/v1/certificates/" + w.certID
	c.must(204, "PUT", path+"/paused", map[string]bool{"paused": true})
	c.must(409, "POST", approvals, input)
	c.must(204, "PUT", path+"/paused", map[string]bool{"paused": false})
	standing := w.standingFor(c, 60, nil, "renew")
	c.must(409, "POST", approvals, input)
	c.must(200, "POST", approvals+"/"+id(w, standing)+"/revoke", w.approvalRevokeBody(id(w, standing)))
	w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
	c.must(202, "POST", path+"/force-renew", nil)
	c.must(409, "POST", approvals, input)
	if w.count(`SELECT count(*) FROM approvals WHERE action='renew'`) != 0 {
		t.Fatal("a stale renewal preview left a grant")
	}
}

func TestSignInConfirmationRejectsRenewalBehindUncollectedOrder(t *testing.T) {
	w, c, original, input := parkedRenewalApproval(t)
	// Older releases could park another attempt after a failed download.
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,cause_code,next_run_ms,created_ms,updated_ms)
		SELECT 'later',kind,idempotency_key||'-later',subject_type,subject_id,state,params,cause_code,next_run_ms,created_ms,updated_ms
		FROM jobs WHERE id=?`, original)
	w.exec(`UPDATE jobs SET state='failed',cause_code='' WHERE id=?`, original)
	w.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
		SELECT 'uncollected',id,?,ca_profile_id,'failed','key',1,1,1 FROM certificates WHERE id=?`, original, w.certID)
	detail := c.must(200, "GET", "/api/v1/certificates/"+w.certID+"?include=destinations", nil)
	w.expect(detail["latestIssueJob"].(map[string]any), "id", original)
	c.must(409, "POST", approvals, with(input, "renewalJobId", "later"))
	if w.count(`SELECT count(*) FROM approvals WHERE action='renew'`) != 0 {
		t.Fatal("a newer parked job received a grant ahead of an uncollected order")
	}
}

func TestSignInConfirmationOnProductionRequest(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true, certEnvironment: "production"})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	request := id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
	path := "/api/v1/requests/" + request + "/approve"
	w.askAgain("always")
	admin.must(400, "POST", path, map[string]any{})
	admin.must(403, "POST", path, map[string]any{"ownPassword": "not the password"})
	w.askAgain("1h")
	admin.must(200, "POST", path, map[string]any{})
	admin.must(409, "POST", path, map[string]any{})
}

func TestSignInConfirmationInstallPreparedRelease(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, updates.Inbox), 0o700); err != nil {
		t.Fatal(err)
	}
	candidate := updates.Candidate{Version: "2.0.0", ReleaseID: 2, AssetID: 3, Size: 4, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64)}
	s := w.app.Service.Updates
	s.Dir, s.Repository, s.Version, s.Source = dir, "example/repo", "1.0.0", updateCatalog{candidate}
	c.must(200, "POST", "/api/v1/updates/check", nil)
	selection := map[string]any{"version": candidate.Version, "releaseId": candidate.ReleaseID}
	c.must(202, "POST", "/api/v1/updates/prepare", selection)
	respondUpdate(t, dir, updates.Status{State: updates.Prepared, Installed: s.Version, Candidate: &candidate, ChangedAt: w.clk.Now()})
	const path = "/api/v1/updates/install"
	w.askAgain("always")
	c.must(400, "POST", path, selection)
	w.askAgain("1h")
	c.must(202, "POST", path, selection)
	if w.count("SELECT COUNT(*) FROM audit_log WHERE action='update.install_requested' AND json_extract(detail,'$.authenticated_at_sign_in')=1") != 1 {
		t.Fatal("install did not record the confirmation")
	}
}
