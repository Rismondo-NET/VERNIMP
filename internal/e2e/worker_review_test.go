package e2e_test

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestWorkerRestoreSuspendsEvenAHostRevokedAfterTheBackup(t *testing.T) {
	w := workerSetup(t, true)
	w.standing(w.admin(), 90, approval.ActionDeliver)
	w.worker.Faults.DropLease = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.ImportPFX })
	lease := w.worker.Last
	pending := pendingWorker(t, w.world, w.listener, "pending.example.test", "production")
	_, archive := w.copyBackup()
	path := "/api/v1/hosts/" + w.worker.ID
	w.admin().must(204, "POST", path+"/revoke", typedName(w.worker.Name))
	status, _, err := w.worker.Fetch(w.ctx, lease)
	wantWorkerStatus(t, 401, status, err)
	w.close()
	w.cfg.Database = filepath.Join(t.TempDir(), "restored.sqlite")
	_, err = (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).Restore(w.ctx, backup.RestoreOptions{Database: w.cfg.Database, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk})
	backupOK(t, err)
	w.open()
	listener := workerServer(t, w.world)
	w.worker.URL, pending.URL = listener.URL, listener.URL
	c := w.admin()
	checkSuspended := func() {
		t.Helper()
		_, status, err := w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 409, status, err)
		status, _, err = w.worker.Fetch(w.ctx, lease)
		wantWorkerStatus(t, 401, status, err)
		status, err = w.worker.Report(w.ctx, lease, struct{}{}, "failed")
		wantWorkerStatus(t, 401, status, err)
		status, err = w.worker.Renew(w.ctx)
		wantWorkerStatus(t, 409, status, err)
	}
	checkSuspended()
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	checkSuspended()
	status, err = pending.Claim(w.ctx)
	wantWorkerStatus(t, 401, status, err)
	hosts := objects(c.must(200, "GET", "/api/v1/hosts", nil)["hosts"])
	var suspended bool
	for _, h := range hosts {
		if h["id"] == w.worker.ID {
			suspended = h["state"] == "suspended" && h["state_reason"] == cause.HostSuspended && h["connection_profile_id"] == w.connection
		}
	}
	if !suspended {
		t.Fatal("restore did not list the suspended host and reason")
	}
	fingerprint := map[string]string{"fingerprint": w.worker.Fingerprint()}
	c.must(403, "POST", path+"/reinstate", fingerprint)
	w.singleUse(c, approval.ActionConfirmWorker, [2]string{"worker_host", w.worker.ID})
	c.must(409, "POST", path+"/reinstate", map[string]string{"fingerprint": strings.Repeat("0", 64)})
	if got := c.must(200, "POST", path+"/reinstate", fingerprint); got["state"] != "active" || got["connection_profile_id"] != w.connection {
		t.Fatal("reinstatement changed the profile or did not activate the host")
	}
	if !strings.Contains(strings.Join(w.openAlerts(), " "), backup.ConditionNotContacted) {
		t.Fatal("reinstatement alone cleared the contact marker")
	}
	_, status, err = w.worker.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	var marker int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'`, w.connection, backup.ConditionNotContacted).Scan(&marker))
	if marker != 0 {
		t.Fatal("the first authenticated poll did not clear the contact marker")
	}
	status, _, err = w.worker.Fetch(w.ctx, lease)
	wantWorkerStatus(t, 409, status, err)
	assertWorkerLeaseErased(t, w, lease.ID, "unknown")
}

func TestWorkerApprovalRevokedBeforePollRecordsContact(t *testing.T) {
	w := workerSetup(t, true)
	c := w.admin()
	grant := w.standing(c, 90, approval.ActionDeliver)
	w.issue()
	var offer string
	for i := 0; offer == "" && i < 100; i++ {
		_, err := w.step()
		backupOK(t, err)
		backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COALESCE((SELECT id FROM worker_operations WHERE state='offered' AND json_extract(operation,'$.kind')='import_pfx'), '')`).Scan(&offer))
		if offer == "" {
			backupOK(t, w.worker.Once(w.ctx))
			w.clk.Advance(2 * time.Second)
		}
	}
	if offer == "" {
		t.Fatal("no import offer")
	}
	c.must(200, "POST", "/api/v1/approvals/"+grant["id"].(string)+"/revoke", w.approvalRevokeBody(grant["id"].(string)))
	w.clk.Advance(2 * time.Second)
	_, status, err := w.worker.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	var seen int64
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT last_seen_ms FROM worker_hosts WHERE id=?`, w.worker.ID).Scan(&seen))
	if seen != w.clk.Now().UnixMilli() {
		t.Fatal("refused offer rolled back the worker's contact")
	}
	assertWorkerLeaseErased(t, w, offer, "unknown")
	w.run(func() bool { return w.dep().State == "needs_attention" })
	if got := w.dep().FailureCode; got != cause.ApprovalMissing {
		t.Fatalf("wrong delivery cause: %s", got)
	}
}

func assertWorkerLeaseErased(t *testing.T, w *workerDelivery, id, state string) {
	t.Helper()
	var got string
	var clean bool
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT state,artifact_digest IS NULL AND password_secret_id IS NULL AND
		NOT EXISTS (SELECT 1 FROM secrets WHERE purpose='worker-pfx-password' AND object_id=worker_operations.id) FROM worker_operations WHERE id=?`, id).Scan(&got, &clean))
	if got != state || !clean {
		t.Fatalf("lease state=%s, credentials erased=%t; want %s and erased", got, clean, state)
	}
}

func TestWorkerExpiredIdentityParksDeliveryAndUpdatesSilentAlert(t *testing.T) {
	for reports, says := range map[string]string{
		"":                        "Run the current setup on the computer. It updates the agent and keeps its key.", // an older agent
		workerchan.AgentRootReady: "The agent gets a new one by itself when it reaches this server within 30 days; after that an administrator has to compare and resume it.",
	} {
		w := workerSetup(t, false)
		w.worker.RootReport = reports
		_, status, err := w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
		w.worker.Faults.NeverPoll = true
		w.issue()
		w.run(func() bool { return w.dep().ID != "" })
		w.clk.Advance(workerchan.SilentAfter)
		backupOK(t, w.app.Service.Workers.Sweep(w.ctx))
		w.clk.Advance(internalca.WorkerValidity)
		backupOK(t, w.app.Service.Workers.Sweep(w.ctx))
		w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
		if got := w.dep().FailureCode; got != cause.HostIdentityExpired {
			t.Fatalf("wrong delivery cause: %s", got)
		}
		var message string
		backupOK(t, w.app.DB.SQL().QueryRow(`SELECT message FROM alerts WHERE object_id=? AND condition=? AND state='open'`, w.worker.ID, workerchan.SilentCondition).Scan(&message))
		if !strings.Contains(message, says) {
			t.Fatalf("silent alert of an agent that reports %q did not say how the host comes back: %s", reports, message)
		}
		w.worker.Faults.NeverPoll = false
		_, status, err = w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 401, status, err)
	}
}

func TestWorkerIdentityExpiryAlertClosesOnRenewal(t *testing.T) {
	w := workerSetup(t, false)
	w.clk.Advance(w.worker.Peer.Leaf.NotAfter.Sub(w.clk.Now()) - workerchan.IdentityNotice + time.Minute)
	backupOK(t, w.app.Service.Workers.Sweep(w.ctx))
	c := w.admin()
	alert := func(state string) map[string]any {
		for _, a := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
			if a["condition"] == cause.HostIdentityExpiring && a["state"] == state {
				return a
			}
		}
		return nil
	}
	a := alert("open")
	if a == nil || a["title"] != "Agent identity expires soon" || a["objectId"] != w.worker.ID ||
		!strings.Contains(fmt.Sprint(a["cause"]), w.worker.Peer.Leaf.NotAfter.UTC().Format("2006-01-02")) {
		t.Fatalf("the console does not say which identity ends and when: %v", a)
	}
	status, err := w.worker.Renew(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	if a := alert("open"); a != nil {
		t.Fatalf("still open after the renewal: %v", a)
	}
}

func TestWorkerRevocationEndsOpenLeaseAndClosesAlerts(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.DropLease = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.ImportPFX })
	lease := w.worker.Last
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "worker_host", w.worker.ID, workerchan.SilentCondition, "test silence"))
	admin := w.admin()
	path := "/api/v1/hosts/" + w.worker.ID + "/revoke"
	admin.must(400, "POST", path, nil)
	admin.must(400, "POST", path, typedName("Another host"))
	admin.must(204, "POST", path, typedName(w.worker.Name))
	status, _, err := w.worker.Fetch(w.ctx, lease)
	wantWorkerStatus(t, 401, status, err)
	status, err = w.worker.Report(w.ctx, lease, struct{}{}, "failed")
	wantWorkerStatus(t, 401, status, err)
	assertWorkerLeaseErased(t, w, lease.ID, "unknown")
	if alerts := strings.Join(w.openAlerts(), " "); strings.Contains(alerts, workerchan.SilentCondition) || strings.Contains(alerts, workerchan.LeaseCondition) {
		t.Fatal("revoked worker still has open worker alerts")
	}
	w.worker.Faults.NeverPoll = true
	w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
	if got := w.dep().FailureCode; got != cause.HostRevoked {
		t.Fatalf("wrong delivery cause: %s", got)
	}
}

func TestWorkerBootstrapAndSignInLimitsAreIndependent(t *testing.T) {
	for _, workerFirst := range []bool{true, false} {
		name := "console flood first"
		if workerFirst {
			name = "worker flood first"
		}
		t.Run(name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
			w.app.API.Limits = httpapi.Limits{SignInBurst: 3}
			s := workerServer(t, w)
			d, err := workerdouble.New(s.URL, "limit.lab.test", w.app.CA.Certificate(), w.clk.Now)
			backupOK(t, err)
			bootstrap := func(want int) {
				t.Helper()
				got, _, err := d.Request(w.ctx, workerPrefix+"claim", map[string]string{"receipt": ""}, nil)
				wantWorkerStatus(t, want, got, err)
			}
			c := w.newClient()
			signIn := func(want int) {
				t.Helper()
				got, _ := c.do("POST", "/api/v1/session", map[string]string{"username": "nobody", "password": adminPassword}, nil)
				wantWorkerStatus(t, want, got, nil)
			}
			workerFlood := func() {
				for range 6 {
					bootstrap(401)
				}
				bootstrap(429)
			}
			consoleFlood := func() {
				for range 3 {
					signIn(401)
				}
				signIn(429)
			}
			if workerFirst {
				workerFlood()
				consoleFlood()
			} else {
				consoleFlood()
				workerFlood()
			}
		})
	}
}

func TestWorkerCertificateRejectedByConsoleHandler(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	d := pendingWorker(t, w, workerServer(t, w), "console.lab.test", "lab")
	activateWorker(t, w, d)
	r := httptest.NewRequest(http.MethodGet, "https://127.0.0.1/api/v1/health", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: append(r.TLS.PeerCertificates, d.Peer.Leaf)}
	out := httptest.NewRecorder()
	w.app.API.Handler().ServeHTTP(out, r)
	wantWorkerStatus(t, 401, out.Code, nil)
}

func TestWorkerFailedWritesReadBackThenPark(t *testing.T) {
	for _, tc := range []struct {
		kind, code string
		offers     int
	}{
		{workerchan.ImportPFX, cause.WorkerImportRefused, 2},
		{workerchan.Bind, cause.WorkerBindRefused, 1},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			w := workerSetup(t, false)
			w.worker.Faults.Refuse = tc.kind
			w.issue()
			w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
			d := w.dep()
			if d.FailureCode != tc.code || d.RollbackJobID != "" {
				t.Fatalf("failure cause=%s rollback=%s", d.FailureCode, d.RollbackJobID)
			}
			count, last := 0, -1
			for i, kind := range w.worker.Trace {
				if kind == tc.kind {
					count, last = count+1, i
				}
			}
			if count != tc.offers || last+1 >= len(w.worker.Trace) || w.worker.Trace[last+1] != workerchan.Inventory || w.worker.Writes[tc.kind] != 0 {
				t.Fatalf("wrong refusal and read-back sequence: %v", w.worker.Trace)
			}
		})
	}
}

func TestWorkerLostArtifactReadsBackAndGetsNewCredentials(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.LoseArtifact = true
	w.issue()
	var imports []workerdouble.Lease
	w.run(func() bool {
		l := w.worker.Last
		if l.Operation.Kind == workerchan.ImportPFX && (len(imports) == 0 || imports[len(imports)-1].ID != l.ID) {
			imports = append(imports, l)
		}
		return w.dep().Stage == "verified"
	})
	if len(imports) != 2 || imports[0].Operation.Token == imports[1].Operation.Token || imports[0].Operation.Password == imports[1].Operation.Password || w.worker.Writes[workerchan.ImportPFX] != 1 {
		t.Fatal("lost artifact did not recover with one fresh lease, token and password")
	}
	assertWorkerLeaseErased(t, w, imports[0].ID, "reported")
}

func TestWorkerRollbackUsesServerExpiryBeforeReportedExpiry(t *testing.T) {
	for _, known := range []bool{true, false} {
		name := "reported only"
		if known {
			name = "server record"
		}
		t.Run(name, func(t *testing.T) {
			w := workerSetup(t, false)
			w.issue()
			w.run(func() bool { return w.dep().State == "succeeded" })
			first := w.dep()
			c := w.admin()
			c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
			w.run(func() bool { return w.dep().ID != first.ID && w.dep().State == "succeeded" })
			current := w.dep()
			// Model an inventory expiry that disagrees with our version record.
			_, err := w.app.DB.SQL().Exec(`UPDATE deployment_bindings SET replaces_not_after_ms=? WHERE deployment_id=?`, w.clk.Now().Add(-time.Hour).UnixMilli(), current.ID)
			backupOK(t, err)
			if !known {
				_, err = w.app.DB.SQL().Exec(`UPDATE versions SET fingerprint=? WHERE id=?`, strings.Repeat("f", 64), first.VersionID)
				backupOK(t, err)
			}
			out := c.must(202, "POST", "/api/v1/consumers/"+w.consumer+"/rollback", map[string]any{"bindingId": w.binding})
			jobID := out["jobId"].(string)
			var job engine.Job
			w.run(func() bool {
				job, err = w.app.Engine.Job(w.ctx, jobID)
				backupOK(t, err)
				return job.State == engine.JobSucceeded || job.State == engine.JobFailed || job.State == engine.JobNeedsAttention
			})
			if known && (job.State != engine.JobSucceeded || w.dep().State != "rolled_back") {
				t.Fatalf("authoritative expiry was ignored: %s / %s", job.State, job.LastError)
			}
			if !known && (job.CauseCode != cause.WorkerReportedExpiry || w.worker.Writes[workerchan.Bind] != 2) {
				t.Fatalf("wrong reported-only expiry outcome: %s / %s", job.State, job.CauseCode)
			}
		})
	}
}

func TestWorkerRDGatewayOldLeafStaysBoundWithoutRollback(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.StaleTLS = true
	w.issue()
	w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
	d := w.dep()
	if d.Stage != "bound" || d.FailureCode != cause.GatewayRestartNeeded || d.RollbackJobID != "" {
		t.Fatalf("wrong stale gateway outcome: stage=%s cause=%s rollback=%s", d.Stage, d.FailureCode, d.RollbackJobID)
	}
}
