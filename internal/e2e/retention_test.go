package e2e_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

const retentionPath = "/api/v1/retention"

func init() {
	registerEndpointChecks(beforeSignOut, "retention", func(w *world, c *client) {
		c.must(200, "GET", retentionPath, nil)
		c.must(200, "PUT", retentionPath, map[string]int{"graceDays": 10})
	})
}

func TestRetentionPolicy(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	got := c.must(200, "GET", retentionPath, nil)
	w.expect(got, "graceDays", float64(14))
	if len(objects(got["items"])) != 0 {
		t.Fatal("empty installation unexpectedly reports deliveries")
	}
	for _, days := range []int{-1, 0, 366} {
		c.must(400, "PUT", retentionPath, map[string]int{"graceDays": days})
	}
	for _, role := range []string{"operator", "viewer"} {
		u := w.user(role)
		u.must(403, "GET", retentionPath, nil)
		u.must(403, "PUT", retentionPath, map[string]int{"graceDays": 1})
	}
	for range 2 {
		w.expect(c.must(200, "PUT", retentionPath, map[string]int{"graceDays": 21}), "graceDays", float64(21))
	}
	w.restart()
	w.expect(w.admin().must(200, "GET", retentionPath, nil), "graceDays", float64(21))
	var count int
	if err := w.app.DB.SQL().QueryRow("SELECT count(*) FROM audit_log WHERE action='retention.policy.changed'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit changes %d, err=%v", count, err)
	}
}

func TestRetentionAfterRenewal(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	read := func(at time.Time) []retention.Item {
		t.Helper()
		out, err := retention.Read(w.ctx, w.app.DB.SQL(), at, w.app.Service.Adapters)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range out.Items {
			if i.Eligible {
				t.Fatalf("unproven deletion: %+v", i)
			}
		}
		return out.Items
	}
	initial := read(w.clk.Now())
	if len(initial) != 1 || initial[0].State != "current" || initial[0].Ownership != "created" {
		t.Fatalf("initial: %+v", initial)
	}
	if stale := read(w.clk.Now().Add(25 * time.Hour)); stale[0].State != "unknown" {
		t.Fatalf("stale: %+v", stale)
	}
	for range 2 {
		w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.drive()
	}
	after := read(w.clk.Now())
	if len(after) != 3 || after[0].State != "current" || after[1].State != "rollback" || after[2].State != "grace" || after[2].ReviewAfter == nil {
		t.Fatalf("after two renewals: %+v", after)
	}
	// A repeated import/read-back must not generate a new creation claim.
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]string{"bindingId": w.bindingID})
	w.drive()
	again := read(w.clk.Now())
	if len(again) != 3 || again[0].State != "current" || again[1].State != "rollback" || again[2].State != "grace" || !again[2].ReviewAfter.Equal(*after[2].ReviewAfter) {
		t.Fatalf("redeployed: %+v", again)
	}
	if n := w.dev.Calls(fortiosdouble.CallDelete); n != 0 {
		t.Fatalf("%d deletes", n)
	}
	report := w.admin().must(200, "GET", retentionPath, nil)
	if items := objects(report["items"]); len(items) != 3 || items[0]["state"] != "current" || items[1]["state"] != "rollback" || items[2]["state"] != "grace" {
		t.Fatalf("API returned %+v", items)
	}
	// An archive protects the same import on a shared device only.
	w.exec("INSERT INTO archived_consumer_holds VALUES (?,?)", "other", initial[0].Fingerprint)
	if i := read(w.clk.Now())[2]; i.State != "grace" {
		t.Fatalf("unrelated connection: %+v", i)
	}
	w.exec("INSERT INTO archived_consumer_holds VALUES (?,?)", w.connID, initial[0].Fingerprint)
	if i := read(w.clk.Now())[2]; i.State != "unknown" || i.ReviewAfter != nil || !strings.Contains(i.Reason, "removed consumer") {
		t.Fatalf("unprotected copy: %+v", i)
	}
	w.exec("DELETE FROM archived_consumer_holds WHERE connection_id=?", w.connID)
	// Older installations have no receipts. Neither the object name nor a
	// successful read-back is enough to reconstruct historical ownership.
	if _, err := w.app.DB.SQL().Exec("UPDATE deployments SET import_origin='unknown' WHERE version_id=?", initial[0].VersionID); err != nil {
		t.Fatal(err)
	}
	if legacy := read(w.clk.Now()); legacy[2].Ownership != "unknown" || legacy[2].State != "unknown" || legacy[2].ReviewAfter != nil {
		t.Fatalf("unattributed object reached review: %+v", legacy[2])
	}
}

func TestRetentionAgentAttestation(t *testing.T) {
	w := workerSetup(t, false)
	w.issue()
	w.run(func() bool { return w.dep().State == "succeeded" })
	items := objects(w.admin().must(200, "GET", retentionPath, nil)["items"])
	if len(items) != 1 || items[0]["ownership"] != "agent_managed" || items[0]["eligible"] != false {
		t.Fatalf("worker receipt: %+v", items)
	}
}

func TestRetentionStoredHostObservationProtectsDisplacedVersion(t *testing.T) {
	w := workerSetup(t, false)
	w.issue()
	w.run(func() bool { return w.dep().State == "succeeded" })
	first := w.dep().VersionID
	for range 2 {
		id := w.dep().ID
		w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.run(func() bool { d := w.dep(); return d.ID != id && d.State == "succeeded" })
	}
	j := w.admin().must(202, "POST", "/api/v1/hosts/"+w.worker.ID+"/inspect", nil)["jobId"].(string)
	w.run(func() bool {
		job, err := w.app.Engine.Job(w.ctx, j)
		backupOK(t, err)
		return job.State == engine.JobSucceeded
	})
	db := w.app.DB.SQL()
	candidate := func() retention.Item {
		t.Helper()
		report, err := retention.Candidates(w.ctx, db, w.clk.Now().Add(15*24*time.Hour), w.app.Service.Adapters)
		backupOK(t, err)
		if len(report.Items) != 3 {
			t.Fatalf("expected three versions, got %+v", report.Items)
		}
		for _, item := range report.Items {
			if item.VersionID == first {
				return item
			}
		}
		t.Fatal("first version missing from report")
		return retention.Item{}
	}
	before := candidate()
	if before.State != "review" {
		t.Fatalf("expected a review candidate, got %+v", before)
	}
	// Simulate the inspection also finding the old leaf on a different
	// service. The delivery history and current/rollback slots do not change.
	result, err := db.ExecContext(w.ctx, `UPDATE worker_observations SET result=json_set(result,'$.discovery.uses',json_array(json_object('fingerprint',?))) WHERE job_id=? AND kind='inventory'`, before.Fingerprint, j)
	backupOK(t, err)
	if n, err := result.RowsAffected(); n != 1 || err != nil {
		t.Fatalf("inventory rows %d, %v", n, err)
	}
	after := candidate()
	if after.State != "unknown" || after.Eligible || after.ReviewAfter != nil || !strings.Contains(after.Reason, "matching service") {
		t.Fatalf("candidate not held: %+v", after)
	}
	rows := objects(w.admin().must(200, "GET", retentionPath, nil)["items"])
	for _, row := range rows {
		if row["versionId"] == first && row["state"] == "unknown" && row["eligible"] == false {
			return
		}
	}
	t.Fatal("host hold missing from console")
}

func TestRetentionLostImportReceipt(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.dev.SetFaults(fortiosdouble.Faults{DropAfterApply: true})
	w.issue()
	w.drive()
	items := objects(w.admin().must(200, "GET", retentionPath, nil)["items"])
	if len(items) != 1 || items[0]["state"] != "current" || items[0]["ownership"] != "unknown" || items[0]["eligible"] != false || w.dev.Calls(fortiosdouble.CallImport) != 1 {
		t.Fatalf("reconciled read-back cannot establish creation: %+v", items)
	}
}

func TestRetentionRequiresDeploymentProbesAfterSelection(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	q := w.app.DB.SQL()
	dep := w.deploymentFor(w.consumerID)
	places, err := store.ListDeploymentBindings(w.ctx, q, dep.ID)
	backupOK(t, err)
	p := places[0]
	check := func(want string) {
		t.Helper()
		w.expect(objects(w.get(retentionPath)["items"])[0], "state", want)
		candidates, err := retention.Candidates(w.ctx, q, w.clk.Now(), w.app.Service.Adapters)
		backupOK(t, err)
		if got := candidates.Items[0].State; got != want {
			t.Errorf("cleanup scan returned %s, want %s", got, want)
		}
	}
	check("current")
	w.clk.Advance(time.Minute)
	backupOK(t, store.SetDeploymentBindingConfigured(w.ctx, q, dep.ID, p.Key, p.ConfiguredFP, w.clk.Now()))
	check("unknown")
	w.expect(w.probeBinding(p.BindingID), "verified", true)
	check("current")
	// Even a successful rollback probe of the same leaf supersedes the
	// deployment probe. It does not confirm the intended delivery.
	ep := p.Endpoints[0]
	backupOK(t, store.CreateObservation(w.ctx, q, store.Observation{
		ID: store.NewID("obs"), DeploymentID: dep.ID, BindingID: p.BindingID, Host: ep.Host, Port: ep.Port, SNI: ep.SNI,
		Checked: w.clk.Now(), Purpose: "rollback", FingerprintMatch: true, ChainResult: "trusted",
		Expected: p.ConfiguredFP, ServedLeafFP: p.ConfiguredFP, NameMatch: true,
	}))
	check("unknown")
	w.expect(w.probeBinding(p.BindingID), "verified", true)
	check("current")
}

func TestRetentionProbeCannotVerifyAnotherChangedBinding(t *testing.T) {
	for _, mode := range []string{"changed endpoint", "latest mismatch", "stale"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			auth := w.bindKind(fortios.KindAuthCert, nil, nil)
			w.issue()
			w.drive()
			w.expect(w.deployment(), "stage", "bound")
			switch mode {
			case "changed endpoint":
				w.setEndpoints(w.bindingID, endpoint{w.dev.Port, "new.lab.example.test"})
			case "latest mismatch":
				w.dev.SetFaults(fortiosdouble.Faults{Broken: fortiosdouble.Service})
				w.expect(w.probeBinding(w.bindingID), "verified", false)
				w.dev.SetFaults(fortiosdouble.Faults{})
			case "stale":
				w.clk.Advance(25 * time.Hour)
			}
			w.setEndpoints(auth, endpoint{w.dev.AuthPort, "auth.lab.example.test"})
			w.expect(w.probeBinding(auth), "verified", true)
			w.expect(w.deployment(), "stage", "bound")
			w.expect(objects(w.get(retentionPath)["items"])[0], "state", "unknown")
			w.expect(w.probeBinding(w.bindingID), "verified", true)
			w.expect(w.deployment(), "stage", "verified")
			want := "current"
			if mode == "stale" {
				want = "unknown" // A live probe does not refresh configuration.
			}
			w.expect(objects(w.get(retentionPath)["items"])[0], "state", want)
		})
	}
}

func TestRetentionChangedEndpointDuringInterruptedControlBind(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	auth := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{w.dev.AuthPort, "auth.lab.example.test"}})
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		return kind == "deploy" && step == "bind_control" && at == engine.BeforeOutcome
	}
	w.issue()
	if err := w.driveUntil(nil); !errors.Is(err, engine.ErrCrashed) {
		t.Fatalf("expected interruption after the control write, got %v", err)
	}
	writes := len(w.dev.Writes())
	w.restart()
	q := w.app.DB.SQL()
	backupOK(t, store.SetConnectionStatus(w.ctx, q, w.connID, store.StatusCredentialRejected, "test rejection"))
	_, err := w.app.Engine.Tick(w.ctx)
	backupOK(t, err)
	dep := w.deployment()
	w.expect(dep, "state", "needs_attention")
	w.setEndpoints(auth, endpoint{w.dev.AuthPort, "portal.lab.example.test"})
	backupOK(t, store.SetConnectionStatus(w.ctx, q, w.connID, store.StatusOK, ""))
	w.admin().must(202, "POST", "/api/v1/jobs/"+dep["jobId"].(string)+"/retry", nil)
	_, err = w.app.Engine.Tick(w.ctx)
	backupOK(t, err)
	w.expect(w.deployment(), "state", "succeeded")
	w.expect(w.deployment(), "stage", "bound")
	w.expect(objects(w.get(retentionPath)["items"])[0], "state", "unknown")
	w.expect(w.probeBinding(auth), "verified", true)
	w.expect(w.deployment(), "stage", "verified")
	w.expect(objects(w.get(retentionPath)["items"])[0], "state", "current")
	if len(w.dev.Writes()) != writes || w.versionCount() != 1 || len(w.jobsOfKind("rollback")) != 0 {
		t.Fatal("recovery repeated a write, reissued or started a rollback")
	}
}
