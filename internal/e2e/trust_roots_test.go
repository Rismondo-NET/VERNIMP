package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

type rootTrust struct {
	*workerDelivery
	admin    *client
	path, fp string
	host     [2]string
}

func rootTrustSetup(t *testing.T, production bool) *rootTrust {
	t.Helper()
	w := workerSetup(t, production)
	r := &rootTrust{workerDelivery: w, admin: w.admin(), host: [2]string{"worker_host", w.worker.ID}}
	caID := id(w.world, r.admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example Root", "environment": "lab"}))
	r.path = "/api/v1/ca-profiles/" + caID + "/trust"
	w.worker.TrustRoots = workerchan.TrustRootsOn
	r.poll()
	root := objects(r.admin.must(200, "GET", r.path, nil)["roots"])
	if len(root) != 1 || root[0]["current"] != true || root[0]["available"] != true {
		t.Fatalf("expected the root of the CA: %v", root)
	}
	r.fp = root[0]["fingerprint"].(string)
	return r
}

// poll lets the agent say what it allows, without work waiting for it.
func (r *rootTrust) poll() {
	r.t.Helper()
	_, status, err := r.worker.Poll(r.ctx)
	wantWorkerStatus(r.t, 204, status, err)
}

func (r *rootTrust) computer() map[string]any {
	r.t.Helper()
	all := objects(r.admin.must(200, "GET", r.path, nil)["computers"])
	if len(all) != 1 {
		r.t.Fatalf("expected one computer: %v", all)
	}
	return all[0]
}

func (r *rootTrust) state() map[string]any {
	r.t.Helper()
	roots := objects(r.computer()["roots"])
	if len(roots) != 1 {
		return map[string]any{"state": "none"}
	}
	return roots[0]
}

func (r *rootTrust) until(state string) {
	r.t.Helper()
	r.run(func() bool { return r.state()["state"] == state })
}

func (r *rootTrust) input(action string) map[string]any {
	return map[string]any{"action": action, "fingerprint": r.fp, "computers": []string{r.worker.ID}}
}

func (r *rootTrust) trust() {
	r.t.Helper()
	r.approveRoot(approval.ActionTrustRoot, r.caOf())
	r.admin.must(202, "POST", r.path, r.input("trust"))
}

// approveRoot names the root, the computer and these CAs.
func (r *rootTrust) approveRoot(action string, cas ...string) {
	r.t.Helper()
	named := [][2]string{{approval.TrustRootType, r.fp}, r.host}
	for _, id := range cas {
		named = append(named, [2]string{"ca_profile", id})
	}
	r.singleUse(r.admin, action, named...)
}

// share puts the CA of the delivered certificate under the same root.
func (r *rootTrust) share(id string) {
	r.t.Helper()
	_, err := r.app.DB.SQL().Exec(`UPDATE ca_profiles SET issuer_roots_pem=(SELECT issuer_roots_pem FROM ca_profiles WHERE id=?) WHERE id=?`, r.caOf(), id)
	backupOK(r.t, err)
}

func exerciseTrustRoots(t *testing.T) *world {
	r := rootTrustSetup(t, false)
	r.trust()
	return r.world
}

func TestTrustRootOnComputer(t *testing.T) {
	r := rootTrustSetup(t, false)
	r.expect(r.computer(), "block", nil)
	// Every environment needs an approval that names the root and the computer.
	r.refusedFor(r.admin, "POST", r.path, r.input("trust"), "trust_root")
	r.user("operator").must(403, "POST", r.path, r.input("trust"))
	r.user("viewer").must(200, "GET", r.path, nil)
	preview := r.admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": approval.ActionTrustRoot,
		"caProfileId": r.caOf(), "trustRoot": r.fp, "workerHostIds": []string{r.worker.ID}})
	r.expect(preview, "required", "single_use")
	if named := objects(preview["named"]); len(named) != 3 || named[0]["id"] != r.caOf() || named[1]["id"] != r.fp || named[2]["id"] != r.worker.ID {
		t.Fatalf("the approval does not name the CA, the root and the computer: %v", preview)
	}
	// Only a root of this CA.
	other := r.input("trust")
	other["fingerprint"] = "ab" + r.fp[2:]
	r.admin.must(400, "POST", r.path, other)

	r.trust()
	r.expect(r.state(), "state", "waiting")
	r.admin.must(403, "POST", r.path, r.input("trust")) // the approval is spent
	r.until("trusted")
	r.expect(r.state(), "before", nil)
	if !r.worker.HostRoots[r.fp] {
		t.Fatal("the agent did not add the root")
	}
	r.admin.must(202, "POST", r.path, r.input("remove"))
	r.until("not_trusted")
	if len(r.worker.HostRoots) != 0 {
		t.Fatalf("the root is still there: %v", r.worker.HostRoots)
	}
	r.admin.must(409, "POST", r.path, r.input("remove"))
	var asked, told int
	backupOK(t, r.app.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action IN ('worker.root_trust_requested','worker.root_removal_requested')`).Scan(&asked))
	backupOK(t, r.app.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='worker.root_reported'`).Scan(&told))
	if asked != 2 || told != 2 {
		t.Fatalf("audit: %d requests, %d reports", asked, told)
	}
}

func (r *rootTrust) caOf() string {
	return r.path[len("/api/v1/ca-profiles/") : len(r.path)-len("/trust")]
}

func TestTrustRootKeepsWhatWasThere(t *testing.T) {
	r := rootTrustSetup(t, false)
	r.worker.HostRoots = map[string]bool{r.fp: false}
	r.trust()
	r.until("trusted")
	r.expect(r.state(), "before", true)
	r.admin.must(409, "POST", r.path, r.input("remove"))
	if _, there := r.worker.HostRoots[r.fp]; !there {
		t.Fatal("removed a root that VERNIMP did not add")
	}
}

// A lost report leaves the outcome unknown: the agent is asked, not told again.
func TestTrustRootUnknownIsReadBack(t *testing.T) {
	r := rootTrustSetup(t, false)
	r.worker.Faults.DropReport = workerchan.TrustRoot
	r.trust()
	r.until("trusted")
	var kinds []string
	for _, o := range r.worker.Offers {
		kinds = append(kinds, o.Kind)
	}
	if n := len(kinds); n != 2 || kinds[0] != workerchan.TrustRoot || kinds[1] != workerchan.ReadRoot {
		t.Fatalf("expected one write and one read: %v", kinds)
	}
}

func TestTrustRootNeedsTheComputersPermission(t *testing.T) {
	r := rootTrustSetup(t, false)
	for _, c := range []struct{ report, block string }{
		{"", cause.TrustAgentUpdate}, {workerchan.TrustRootsBlocked, cause.TrustBlocked},
	} {
		r.worker.TrustRoots = c.report
		r.poll()
		r.expect(r.computer(), "block", c.block)
		r.approveRoot(approval.ActionTrustRoot, r.caOf())
		r.admin.must(409, "POST", r.path, r.input("trust"))
	}
	r.worker.TrustRoots = workerchan.TrustRootsOn
	r.poll()
	r.admin.must(202, "POST", r.path, r.input("trust"))
	// Inspection mode ends a change that no agent has taken yet.
	r.admin.must(200, "POST", "/api/v1/hosts/"+r.worker.ID+"/mode", map[string]string{"mode": "inspect"})
	r.until("failed")
	r.expect(r.state(), "cause", cause.HostInspectOnly)
	if len(r.worker.HostRoots) != 0 {
		t.Fatal("an agent that only inspects added a root")
	}
	// No agent took it: the removal withdraws it without asking the computer.
	r.admin.must(202, "POST", r.path, r.input("remove"))
	r.expect(r.state(), "state", "none")
	var alerts int
	backupOK(t, r.app.DB.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, workerchan.TrustRootsCondition).Scan(&alerts))
	if alerts != 0 {
		t.Fatal("the alert of a withdrawn root stayed open")
	}
}

func TestTrustRootRefusalIsShown(t *testing.T) {
	r := rootTrustSetup(t, false)
	r.worker.Faults.Refuse, r.worker.Faults.RefuseReason = workerchan.TrustRoot, cause.TrustRootDistrusted
	r.trust()
	r.until("failed")
	r.expect(r.state(), "cause", cause.TrustRootDistrusted)
	alert := map[string]any{}
	for _, a := range objects(r.admin.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
		if a["condition"] == workerchan.TrustRootsCondition {
			alert = a
		}
	}
	r.expect(alert["cause"].(map[string]any)["evidence"].(map[string]any), "caProfileId", r.caOf())
	// Somebody corrected it on the computer. The job says where it goes on.
	r.worker.Faults.Refuse = ""
	job := r.admin.must(200, "GET", "/api/v1/jobs/"+r.state()["jobId"].(string), nil)
	again, _ := job["rootTrust"].(map[string]any)
	if again["caProfileId"] != r.caOf() || again["fingerprint"] != r.fp || again["computer"] != r.worker.ID {
		t.Fatalf("the job does not lead to the CA: %v", job)
	}
	r.refusedFor(r.admin, "POST", r.path, r.input("trust"), "trust_root")
	r.trust()
	r.until("trusted")
}

// A stopped change starts again only at the CA, with a new approval. Nothing
// takes up its job, neither within the hours of the first approval nor later.
func TestTrustRootJobIsNotRetried(t *testing.T) {
	r := rootTrustSetup(t, false)
	operator := r.user("operator")
	setMCP(r.admin, true)
	setMCPModes(r.admin, map[string]any{"labApprovalRequired": false})
	token, _ := createMCPToken(t, r.admin, map[string]any{})
	r.worker.Faults.Refuse, r.worker.Faults.RefuseReason = workerchan.TrustRoot, cause.TrustRootDistrusted
	r.trust()
	job := "/api/v1/jobs/" + r.state()["jobId"].(string)
	r.admin.must(409, "POST", job+"/run-now", nil)
	r.until("failed")
	r.worker.Faults.Refuse = ""
	for range 2 {
		for _, c := range []*client{r.admin, operator} {
			c.must(409, "POST", job+"/retry", nil)
			c.must(409, "POST", job+"/run-now", nil)
		}
		if out, failed := mcpTool(t, r.admin, token, "retry_job", map[string]any{"id": r.state()["jobId"]}); !failed {
			t.Fatalf("an MCP client retried the change: %v", out)
		}
		r.admin.must(409, "POST", "/api/v1/approvals/preview", map[string]any{"action": approval.ActionRetry, "jobId": r.state()["jobId"]})
		r.expect(r.state(), "state", "failed")
		r.clk.Advance(25 * time.Hour)
		r.admin, operator = r.world.admin(), r.world.newClient()
		operator.signIn("operator-user", userPassword)
	}
	if len(r.worker.HostRoots) != 0 {
		t.Fatal("a refused change was repeated")
	}
}

// The CA that a root is recorded for and the strictest of all CAs with this
// root decide, not the one that a request names.
func TestTrustRootBelongsToItsCA(t *testing.T) {
	r := rootTrustSetup(t, false)
	r.issue()
	r.run(func() bool { return r.dep().State == "succeeded" })
	r.trust()
	r.until("trusted")
	db := r.app.DB.SQL()
	unrelated := id(r.world, r.admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example Other", "environment": "lab"}))
	elsewhere := "/api/v1/ca-profiles/" + unrelated + "/trust"
	preview := map[string]any{"action": approval.ActionUntrustRoot, "caProfileId": unrelated, "trustRoot": r.fp, "workerHostIds": []string{r.worker.ID}}
	r.admin.must(409, "POST", elsewhere, r.input("remove"))
	r.admin.must(409, "POST", "/api/v1/approvals/preview", preview)

	// A second CA under the same root shows it and names the first one.
	r.share(r.caID)
	shared := "/api/v1/ca-profiles/" + r.caID + "/trust"
	r.admin.must(409, "POST", shared, r.input("remove"))
	root := objects(r.admin.must(200, "GET", r.path, nil)["roots"])[0]
	if others := objects(root["cas"]); len(others) != 1 || others[0]["id"] != r.caID || others[0]["name"] != "worker test CA" {
		t.Fatalf("the CA with the same root is missing: %v", root)
	}
	if n, _ := r.computer()["delivered"].(map[string]any); n[r.caID] != float64(1) {
		t.Fatalf("the delivered certificate is missing: %v", n)
	}
	r.expect(r.state(), "ca", nil)

	// One of the two is production, so the removal needs an approval, also when
	// it became production only after the request.
	set := func(id, environment string) {
		_, err := db.Exec(`UPDATE ca_profiles SET environment=? WHERE id=?`, environment, id)
		backupOK(t, err)
	}
	set(r.caID, "production")
	r.refusedFor(r.admin, "POST", r.path, r.input("remove"), r.caID)
	set(r.caID, "lab")
	r.admin.must(202, "POST", r.path, r.input("remove"))
	set(r.caID, "production")
	r.until("failed")
	r.expect(r.state(), "cause", cause.ApprovalMissing)
	if !r.worker.HostRoots[r.fp] {
		t.Fatal("the root was removed without an approval")
	}

	// Without its CA another one with the root can remove it, still as production.
	set(r.caID, "lab")
	for _, change := range []string{`PRAGMA foreign_keys=OFF`, `UPDATE host_roots SET ca_profile_id='cap_deleted'`, `PRAGMA foreign_keys=ON`} {
		_, err := db.Exec(change)
		backupOK(t, err)
	}
	r.admin.must(409, "POST", elsewhere, r.input("remove"))
	r.admin.must(409, "POST", r.path, r.input("trust"))
	r.refusedFor(r.admin, "POST", r.path, r.input("remove"), "cap_deleted")
	r.approveRoot(approval.ActionUntrustRoot, "cap_deleted", r.caOf(), r.caID)
	r.admin.must(202, "POST", r.path, r.input("remove"))
	r.until("not_trusted")
}

// Everybody who confirms a root sees all CAs under it. Another CA that joins or
// leaves before an agent takes the change needs a new decision.
func TestTrustRootNamesEveryCA(t *testing.T) {
	r := rootTrustSetup(t, false)
	refused := func(action string, cas ...string) {
		t.Helper()
		in := []map[string]any{{"type": approval.TrustRootType, "id": r.fp}, {"type": r.host[0], "id": r.host[1]}}
		for _, id := range cas {
			in = append(in, map[string]any{"type": "ca_profile", "id": id})
		}
		r.admin.must(400, "POST", "/api/v1/approvals", map[string]any{"kind": "single_use", "action": action, "objects": in, "password": adminPassword})
	}
	refused(approval.ActionTrustRoot)
	refused(approval.ActionTrustRoot, "cap_unknown")
	changed := func() {
		t.Helper()
		r.until("failed")
		r.expect(r.state(), "cause", cause.TrustCAsChanged)
	}
	preview := func(action string) []map[string]any {
		t.Helper()
		return objects(r.admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": action,
			"caProfileId": r.caOf(), "trustRoot": r.fp, "workerHostIds": []string{r.worker.ID}})["named"])
	}
	r.trust()
	r.share(r.caID) // after the approval, before the agent asks
	changed()
	if len(r.worker.HostRoots) != 0 {
		t.Fatal("the root was added for a CA that nobody confirmed")
	}
	if named := preview(approval.ActionTrustRoot); len(named) != 4 {
		t.Fatalf("the approval does not name both CAs: %v", named)
	}
	r.approveRoot(approval.ActionTrustRoot, r.caOf())
	r.refusedFor(r.admin, "POST", r.path, r.input("trust"), r.caID)
	r.approveRoot(approval.ActionTrustRoot, r.caOf(), r.caID)
	r.admin.must(202, "POST", r.path, r.input("trust"))
	r.until("trusted")

	// The same for a removal that needs no approval.
	if named := preview(approval.ActionUntrustRoot); len(named) != 4 {
		t.Fatalf("the confirmation does not name both CAs: %v", named)
	}
	r.admin.must(202, "POST", r.path, r.input("remove"))
	_, err := r.app.DB.SQL().Exec(`UPDATE ca_profiles SET issuer_roots_pem='' WHERE id=?`, r.caID)
	backupOK(t, err)
	changed()
	if !r.worker.HostRoots[r.fp] {
		t.Fatal("the root was removed although its CAs changed")
	}
	r.admin.must(202, "POST", r.path, r.input("remove"))
	r.until("not_trusted")
}

// A Linux computer stands in the list with the reason, whatever its agent says.
// A Linux computer goes the same way as one with Windows. Its agent says when it
// cannot, and which file brings in a root that VERNIMP did not add.
func TestTrustRootOnLinux(t *testing.T) {
	r := rootTrustSetup(t, false)
	other := pendingWorker(t, r.world, workerServer(t, r.world), "other.lab.test", "lab")
	other.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/certificates"}, Units: []string{}}
	activateWorker(t, r.world, other)
	r.admin.must(200, "POST", "/api/v1/hosts/"+other.ID+"/mode", map[string]string{"mode": "deliver"})
	r.worker, r.host[1] = other, other.ID
	computer := func() map[string]any {
		t.Helper()
		for _, c := range objects(r.admin.must(200, "GET", r.path, nil)["computers"]) {
			if c["id"] == other.ID {
				r.expect(c, "platform", "linux")
				return c
			}
		}
		t.Fatal("the Linux computer is not in the list")
		return nil
	}
	state := func() map[string]any {
		t.Helper()
		if roots := objects(computer()["roots"]); len(roots) == 1 {
			return roots[0]
		}
		return map[string]any{"state": "none"}
	}
	until := func(want string) {
		t.Helper()
		r.run(func() bool { return state()["state"] == want })
	}
	for _, c := range []struct{ report, block string }{
		{"", cause.TrustAgentUpdate}, {workerchan.TrustRootsOff, cause.TrustPermissionOff},
		{workerchan.TrustRootsUnsupported, cause.TrustUnsupported}, {workerchan.TrustRootsUnclear, cause.TrustRecordUnclear},
	} {
		other.TrustRoots = c.report
		r.poll()
		r.expect(computer(), "block", c.block)
		r.approveRoot(approval.ActionTrustRoot, r.caOf())
		r.admin.must(409, "POST", r.path, r.input("trust"))
	}
	other.TrustRoots = workerchan.TrustRootsOn
	r.poll()
	r.expect(computer(), "block", nil)
	r.admin.must(202, "POST", r.path, r.input("trust")) // the last approval was not spent
	until("trusted")
	r.expect(state(), "source", nil)

	// The removal leaves it, because a file of somebody else has it too.
	other.HostRoots[r.fp], other.RootSource = false, "/usr/local/share/ca-certificates/example.crt"
	r.admin.must(202, "POST", r.path, r.input("remove"))
	until("trusted")
	r.expect(state(), "before", true)
	r.expect(state(), "source", other.RootSource)
	var said int
	backupOK(t, r.app.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='worker.root_reported' AND detail LIKE '%"source":"'||?||'"%'`, other.RootSource).Scan(&said))
	if said != 1 {
		t.Fatalf("the audit names the file %d times", said)
	}
	r.admin.must(409, "POST", r.path, r.input("remove"))
}

// First High of the third review, on the server: the report of a removal is lost,
// and the read after it finds the root trusted again, by nobody known. That is
// not removed, and the removal is asked again until it is.
func TestTrustRootOnLinuxIsRemovedOnlyWithAProof(t *testing.T) {
	r := rootTrustSetup(t, false)
	other := pendingWorker(t, r.world, workerServer(t, r.world), "other.lab.test", "lab")
	other.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/certificates"}, Units: []string{}}
	other.TrustRoots = workerchan.TrustRootsOn
	activateWorker(t, r.world, other)
	r.admin.must(200, "POST", "/api/v1/hosts/"+other.ID+"/mode", map[string]string{"mode": "deliver"})
	r.worker, r.host[1] = other, other.ID
	r.poll()
	r.approveRoot(approval.ActionTrustRoot, r.caOf())
	r.admin.must(202, "POST", r.path, r.input("trust"))
	row := func() (trusted, added bool, job string) {
		t.Helper()
		backupOK(t, r.app.DB.SQL().QueryRow(`SELECT COALESCE(r.trusted,0),COALESCE(r.added,0),j.state FROM host_roots r JOIN jobs j ON j.id=r.job_id WHERE r.host_id=?`, other.ID).Scan(&trusted, &added, &job))
		return
	}
	// The report is lost, then the file. That the list still holds the root is not enough.
	other.Offers, other.Faults.DropReport = nil, workerchan.TrustRoot
	r.run(func() bool {
		if added, there := other.HostRoots[r.fp]; there && added {
			other.HostRoots[r.fp] = false
		}
		trusted, added, job := row()
		if job == "succeeded" {
			t.Fatal("done, although the file is gone")
		}
		return trusted && !added && other.Offers[len(other.Offers)-1].Kind == workerchan.ReadRoot
	})
	delete(other.HostRoots, r.fp)
	other.Faults.DropReport = ""
	r.run(func() bool { _, added, job := row(); return added && job == "succeeded" })

	other.Offers, other.Faults.DropReport = nil, workerchan.TrustRoot
	r.admin.must(202, "POST", r.path, r.input("remove"))
	open := func() {
		t.Helper()
		if _, _, job := row(); job == "succeeded" {
			t.Fatal("done, although nothing says why the root is still trusted")
		}
	}
	r.run(func() bool {
		if len(other.HostRoots) == 0 {
			other.HostRoots[r.fp] = false // the older list
		}
		open()
		trusted, added, _ := row()
		return trusted && !added && other.Offers[len(other.Offers)-1].Kind == workerchan.ReadRoot
	})
	// Asked again, an agent that calls that done is refused.
	other.Faults.DropReport = ""
	refused := false
	for range 100 {
		_, err := r.step()
		backupOK(t, err)
		if err := other.Once(r.ctx); err != nil {
			refused = strings.Contains(err.Error(), "report status 400")
			break
		}
		open()
		r.clk.Advance(2 * time.Second)
	}
	if !refused {
		t.Fatal("the report was taken")
	}
	delete(other.HostRoots, r.fp)
	r.run(func() bool { trusted, _, job := row(); return !trusted && job == "succeeded" })
}

// What the agent finds out only while it works is shown with its own reason.
func TestTrustRootLinuxRefusals(t *testing.T) {
	for _, code := range []string{cause.TrustPermissionOff, cause.TrustUnsupported, cause.TrustRecordUnclear} {
		r := rootTrustSetup(t, false)
		r.worker.Faults.Refuse, r.worker.Faults.RefuseReason = workerchan.TrustRoot, code
		r.trust()
		r.until("failed")
		r.expect(r.state(), "cause", code)
	}
}

func TestTrustRootStopsWaiting(t *testing.T) {
	r := rootTrustSetup(t, false)
	r.trust()
	r.worker.Faults.NeverPoll = true
	_, err := r.app.Engine.Tick(r.ctx)
	backupOK(t, err)
	r.app.Engine.Wait()
	r.expect(r.state(), "state", "waiting")
	// The agent keeps its identity for longer than the wait.
	_, err = r.app.DB.SQL().ExecContext(r.ctx, `UPDATE worker_hosts SET expires_ms=?`, store.Ms(r.clk.Now().Add(30*24*time.Hour)))
	backupOK(t, err)
	r.clk.Advance(7*24*time.Hour + time.Minute)
	// The computer is back before the server looked at the job. It is too late.
	r.worker.Faults.NeverPoll = false
	r.poll()
	if len(r.worker.HostRoots) != 0 {
		t.Fatal("an expired change was handed out")
	}
	_, err = r.app.Engine.Tick(r.ctx)
	backupOK(t, err)
	r.app.Engine.Wait()
	r.admin = r.world.admin() // the session ended meanwhile
	r.expect(r.state(), "state", "failed")
	r.expect(r.state(), "cause", cause.TrustNoAnswer)
}

func TestTrustRootInProduction(t *testing.T) {
	r := rootTrustSetup(t, true)
	r.trust()
	r.until("trusted")
	r.refusedFor(r.admin, "POST", r.path, r.input("remove"), "worker_host")
	r.approveRoot(approval.ActionUntrustRoot, r.caOf())
	r.admin.must(202, "POST", r.path, r.input("remove"))
	r.until("not_trusted")
	// A removed computer keeps the root; VERNIMP forgets it.
	var rows int
	backupOK(t, r.app.DB.SQL().QueryRow(`SELECT count(*) FROM host_roots`).Scan(&rows))
	if rows != 1 {
		t.Fatalf("expected one row, got %d", rows)
	}
}
