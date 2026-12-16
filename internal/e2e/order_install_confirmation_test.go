package e2e_test

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func orderInstallLogin(w *world, directory bool) *client {
	w.t.Helper()
	c := w.newClient()
	input := map[string]any{"username": "admin", "password": adminPassword}
	if directory {
		input = map[string]any{"source": "ldap", "username": ldapdouble.Login, "password": ldapdouble.Password}
	}
	const path = "/api/v1/session"
	out := c.must(200, "POST", path, with(input, "orderInstallConfirm", true))
	c.csrf, _ = out["csrfToken"].(string)
	wantChoices(w.t, c, out, !directory, false, false)
	return c
}

func TestOrderInstallConfirmationOnlyForSelectedSessionAndAction(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	other := w.admin()
	c := orderInstallLogin(w, false)
	body := map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}}
	confirm := with(body, "confirmWithSession", true)
	other.must(403, "POST", approvals, confirm)
	c.must(400, "POST", approvals, body)
	c.must(400, "POST", approvals, with(confirm, "password", adminPassword))
	c.must(400, "POST", approvals, with(confirm, "reauthId", "conflicting"))
	csrf := c.csrf
	c.csrf = ""
	c.must(403, "POST", approvals, confirm)
	c.csrf = csrf
	w.clk.Advance(12 * time.Minute)
	a := c.must(201, "POST", approvals, confirm)
	if w.count("SELECT COUNT(*) FROM audit_log WHERE action='approval.created' AND object_id=? AND json_extract(detail,'$.authentication')='session_login' AND json_extract(detail,'$.authentication_reused')=1", id(w, a)) != 1 {
		t.Fatal("missing confirmation audit evidence")
	}
	if c.must(200, "GET", "/api/v1/session", nil)["recentConfirmation"] != nil {
		t.Fatal("session choice created a general confirmation")
	}
	c.must(403, "POST", approvals, map[string]any{"kind": "standing", "scopeHash": w.standingScopeHash(c, w.certID), "certificateId": w.certID, "actions": []string{"renew"}, "expiresInMinutes": 60, "reason": "test", "confirmWithSession": true})
	w.issue()
	w.drive()
	c.must(201, "POST", approvals, with(confirm, "action", "force_renew"))
	c.must(204, "DELETE", "/api/v1/session", nil)
	c.signIn("admin", adminPassword)
	c.must(403, "POST", approvals, with(confirm, "action", "force_renew"))
}

func TestOrderInstallConfirmationLDAPRequiresFreshBind(t *testing.T) {
	w := productionWorld(t, options{noBinding: true})
	d, _ := setUpLDAP(w, w.admin())
	c := orderInstallLogin(w, true)
	binds := d.Binds.Load()
	body := map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]string{{"type": "certificate", "id": w.certID}}, "confirmWithSession": true}
	c.must(403, "POST", approvals, body)
	delete(body, "confirmWithSession")
	c.must(201, "POST", approvals, with(body, "password", ldapdouble.Password))
	if d.Binds.Load() <= binds {
		t.Fatal("missing second LDAP bind")
	}
	w.clk.Advance(time.Hour)
	c.must(401, "POST", approvals, body)
}

func parkedRenewalApproval(t *testing.T) (*world, *client, string, map[string]any) {
	t.Helper()
	w := productionWorld(t, options{noBinding: true})
	w.ca.DisableARI()
	issueForApprovalParking(w)
	at, _ := renewalAt(w)
	w.clk.Set(at)
	scheduleRenewal(w)
	c := orderInstallLogin(w, false)
	job := w.jobsOfKind("issue")[0]
	w.expect(job, "state", "needs_attention")
	jobID := id(w, job)
	preview := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "renew", "certificateId": w.certID, "jobId": jobID})
	w.expect(preview, "covered", false)
	return w, c, jobID, map[string]any{"kind": "single_use", "action": "renew", "objects": preview["named"],
		"confirmWithSession": true, "renewalJobId": jobID}
}

func TestOrderInstallConfirmationConcurrentRenewalApprovals(t *testing.T) {
	w, c, jobID, input := parkedRenewalApproval(t)
	var wg sync.WaitGroup
	var status [2]int
	for i, reviewer := range []*client{c, orderInstallLogin(w, false)} {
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
			AND json_extract(detail,'$.authentication')='session_login'`, grant) != 1 {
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

func TestOrderInstallConfirmationRejectsChangedRenewal(t *testing.T) {
	w, c, _, input := parkedRenewalApproval(t)
	c.must(400, "POST", approvals, with(input, "renewalJobId", ""))
	c.must(400, "POST", approvals, with(input, "renewalJobId", nil))
	c.must(400, "POST", approvals, with(input, "action", "force_renew"))
	c.must(409, "POST", approvals, with(input, "renewalJobId", "not-current"))
	path := "/api/v1/certificates/" + w.certID
	c.must(204, "PUT", path+"/paused", map[string]bool{"paused": true})
	c.must(409, "POST", approvals, input)
	c.must(204, "PUT", path+"/paused", map[string]bool{"paused": false})
	w.standingFor(c, 60, nil, "renew")
	c.must(409, "POST", approvals, input)
	w.standingFor(c, 60, nil, "deliver")
	w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
	c.must(202, "POST", path+"/force-renew", nil)
	c.must(409, "POST", approvals, input)
	if w.count(`SELECT count(*) FROM approvals WHERE action='renew'`) != 0 {
		t.Fatal("a stale renewal preview left a grant")
	}
}

func TestOrderInstallConfirmationRejectsRenewalBehindUncollectedOrder(t *testing.T) {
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

func TestOrderInstallConfirmationOnProductionRequest(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true, certEnvironment: "production"})
	admin := w.admin()
	w.user("scoped")
	requester := w.user("requester")
	team := portalTeam(w, admin)
	admin.must(204, "PUT", "/api/v1/certificates/"+w.certID+"/owner-team", map[string]any{"teamId": team})
	request := id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
	path := "/api/v1/requests/" + request + "/approve"
	input := map[string]any{"confirmWithSession": true}
	admin.must(403, "POST", path, input)
	setUpLDAP(w, admin)
	orderInstallLogin(w, true).must(403, "POST", path, input)
	reviewer := orderInstallLogin(w, false)
	reviewer.must(400, "POST", path, with(input, "ownPassword", adminPassword))
	reviewer.must(200, "POST", path, input)
	reviewer.must(409, "POST", path, input)
}

func TestOrderInstallConfirmationInstallPreparedRelease(t *testing.T) {
	w := newWorld(t)
	other := w.admin()
	c := orderInstallLogin(w, false)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, updates.Inbox), 0o700); err != nil {
		t.Fatal(err)
	}
	candidate := updates.Candidate{Version: "2.0.0", ReleaseID: 2, AssetID: 3, Size: 4, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64)}
	s := w.app.Service.Updates
	s.Dir, s.Repository, s.Version, s.Source = dir, "example/repo", "1.0.0", updateCatalog{candidate}
	c.must(200, "POST", "/api/v1/updates/check", nil)
	selection := map[string]any{"version": candidate.Version, "releaseId": candidate.ReleaseID}
	input := with(selection, "confirmWithSession", true)
	c.must(400, "POST", "/api/v1/updates/prepare", input)
	c.must(202, "POST", "/api/v1/updates/prepare", selection)
	respondUpdate(t, dir, updates.Status{State: updates.Prepared, Installed: s.Version, Candidate: &candidate, ChangedAt: w.clk.Now()})
	const path = "/api/v1/updates/install"
	other.must(403, "POST", path, input)
	setUpLDAP(w, other)
	orderInstallLogin(w, true).must(403, "POST", path, input)
	c.must(400, "POST", path, selection)
	c.must(400, "POST", path, with(input, "password", adminPassword))
	c.must(202, "POST", path, input)
	if w.count("SELECT COUNT(*) FROM audit_log WHERE action='update.install_requested' AND json_extract(detail,'$.authentication')='session_login'") != 1 {
		t.Fatal("install did not record the chosen confirmation")
	}
}
