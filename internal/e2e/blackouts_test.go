package e2e_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func blackoutBody(starts, ends time.Time) map[string]any {
	const minute = "2006-01-02T15:04"
	return map[string]any{"name": "Quarter end", "reason": "The accounts are closed.", "starts": starts.UTC().Format(minute), "ends": ends.UTC().Format(minute), "allSystems": true}
}

// saveBlackout saves a period that began a minute ago, from the middle of a step too.
func (w *world) saveBlackout(d time.Duration) {
	now := w.clk.Now()
	if err := store.SaveBlackout(w.ctx, w.app.DB.SQL(), store.Blackout{ID: "p", Name: "Quarter end", Reason: "r", AllSystems: true, Revision: 1, Starts: now.Add(-time.Minute), Ends: now.Add(d)}); err != nil {
		w.t.Errorf("save the period: %v", err)
	}
}

// inPeriod runs what is due for some hours. drive would go on to the end.
func (w *world) inPeriod() {
	w.t.Helper()
	for range 60 {
		if _, err := w.step(); err != nil {
			w.t.Fatal(err)
		}
		w.clk.Advance(5 * time.Minute)
	}
}

func (w *world) endBlackout() {
	w.t.Helper()
	w.admin().must(204, "DELETE", "/api/v1/blackouts/p?revision=1", nil)
}

// During a period a renewed certificate waits, although a standing approval
// covers its delivery. A person lets one delivery go, with the approval it has.
// The next version waits again, and goes out when the period is deleted.
func exerciseBlackouts(t *testing.T) *world {
	w := productionWorld(t, options{})
	c := w.admin()
	cert := [2]string{"certificate", w.certID}
	renew := func() {
		t.Helper()
		w.singleUse(c, "force_renew", cert)
		c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	}
	served := func(version float64) {
		t.Helper()
		if d := w.deployment(); d["versionNumber"] != version || d["stage"] != "verified" {
			t.Fatalf("want version %v in use, the newest delivery is %v %v\n%s", version, d["versionNumber"], d["stage"], w.jobs())
		}
	}
	w.singleUse(c, "issue", cert)
	w.standing(c, 60*24*60, "deliver")
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	served(1)

	// The period begins when the next delivery is in line and has not started.
	renew()
	backupOK(t, w.driveUntil(func() bool { return w.versionCount() == 2 }))
	backupOK(t, w.app.Service.Schedule(w.ctx))
	if d := w.deployment(); d["versionNumber"] != 2.0 || d["stage"] == "verified" {
		t.Fatalf("version 2 is not in line: %v", d)
	}
	now, writes := w.clk.Now(), len(w.dev.Writes())
	body := blackoutBody(now.Add(-time.Hour), now.Add(7*24*time.Hour))
	c.must(200, "POST", "/api/v1/blackouts/preview", body)
	period := id(w, c.must(201, "POST", "/api/v1/blackouts", body))
	backupOK(t, w.driveUntil(func() bool {
		why, _ := w.job(w.deployment()["jobId"].(string))["cause"].(map[string]any)
		return why["code"] == cause.DeliveryWindowClosed
	}))
	if len(w.dev.Writes()) != writes {
		t.Fatal("something was written in the period")
	}
	system := w.get("/api/v1/consumers/" + w.consumerID)
	if held, _ := system["deliveriesHeld"].(map[string]any); held == nil || held["blackout"].(map[string]any)["name"] != "Quarter end" {
		t.Fatalf("the system does not say what holds its deliveries: %v", system["deliveriesHeld"])
	}
	path := "/api/v1/jobs/" + w.deployment()["jobId"].(string) + "/run-now"
	tokens := []any{}
	for _, b := range objects(system["bindings"]) {
		tokens = append(tokens, b["reviewToken"])
	}
	c.must(409, "POST", path, map[string]any{"reviewedBindings": []any{strings.Repeat("a", 64)}})
	for _, started := range []bool{true, false} { // the same request once more changes nothing
		if a := c.must(202, "POST", path, map[string]any{"reviewedBindings": tokens}); (a["started"] == true) != started || a["state"] != "queued" {
			t.Fatalf("want started %v: %v", started, a)
		}
	}
	w.drive()
	served(2)
	if w.auditActions()["consumer.delivered_now"] != 1 {
		t.Error("History does not name the delivery once")
	}

	renew()
	w.drive()
	served(2)
	if n := w.versionCount(); n != 3 {
		t.Fatalf("the period kept the certificate from being renewed: %d versions", n)
	}
	row := c.must(200, "GET", "/api/v1/blackouts", nil)["blackouts"].([]any)[0].(map[string]any)
	if row["state"] != "active" || row["revision"] != 1.0 {
		t.Fatalf("the period: %v", row)
	}
	body["name"], body["revision"] = "Quarter end 2", 1
	c.must(204, "PUT", "/api/v1/blackouts/"+period, body)
	c.must(204, "DELETE", "/api/v1/blackouts/"+period+"?revision=2", nil)
	w.drive()
	served(3)
	return w
}

// An agent that was away takes no first operation in a period. A delivery that
// has its plan goes on to its end.
func TestBlackoutAndTheFirstOperationOfAnAgent(t *testing.T) {
	for when, query := range map[string]string{
		"offered": `SELECT EXISTS(SELECT 1 FROM worker_operations o JOIN jobs j ON j.id=o.job_id WHERE j.kind='deploy' AND o.state='offered')`,
		"planned": `SELECT EXISTS(SELECT 1 FROM deployment_bindings)`,
	} {
		t.Run(when, func(t *testing.T) {
			w := workerSetup(t, false)
			reached := func() (yes bool) {
				backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, query).Scan(&yes))
				return yes
			}
			w.issue()
			for n := 0; !reached(); n++ {
				if n == 200 {
					t.Fatalf("not %s\n%s", when, w.jobs())
				}
				if _, err := w.step(); err != nil {
					t.Fatal(err)
				}
				if !reached() {
					backupOK(t, w.worker.Once(w.ctx))
					w.clk.Advance(2 * time.Second)
				}
			}
			ends := w.clk.Now().Add(48 * time.Hour)
			w.saveBlackout(48 * time.Hour)
			if when == "offered" {
				w.steps(20, 5*time.Minute)
				if n := w.worker.Writes; n[workerchan.ImportPFX] != 0 || n[workerchan.Bind] != 0 {
					t.Fatalf("written in the period: %v", n)
				}
				if j := w.jobOf(w.dep()); j.State != engine.JobQueued || j.CauseCode != cause.DeliveryWindowClosed || j.CauseEvidence["blackout"] != "Quarter end" {
					t.Fatalf("the delivery does not wait for the end: %s %s %v", j.State, j.CauseCode, j.CauseEvidence)
				}
				w.endBlackout()
			}
			w.run(func() bool { return w.dep().State == "succeeded" })
			if n := w.worker.Writes; n[workerchan.ImportPFX] != 1 || n[workerchan.Bind] != 1 || !w.clk.Now().Before(ends) {
				t.Fatalf("writes %v at %v, the period ends %v", n, w.clk.Now(), ends)
			}
		})
	}
}

// No removal of an old import starts in a period, also when it was in line
// before.
func TestBlackoutHoldsARemoval(t *testing.T) {
	for name, queued := range map[string]bool{"not in line": false, "in line": true} {
		t.Run(name, func(t *testing.T) {
			w, c := retirementVersions(t)
			c.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
			w.clk.Advance(25 * time.Hour)
			if queued {
				backupOK(t, w.app.Service.Schedule(w.ctx))
			}
			w.saveBlackout(48 * time.Hour)
			w.inPeriod()
			held := 0
			for _, j := range w.active() {
				if j.Kind == deploy.KindRetire && j.CauseCode == cause.DeliveryWindowClosed && j.CauseEvidence["blackout"] == "Quarter end" {
					held++
				}
			}
			if n := w.dev.Calls(fortiosdouble.CallDelete); n != 0 || (held == 1) != queued {
				t.Fatalf("%d removals in the period, %d wait\n%s", n, held, w.jobs())
			}
			w.endBlackout()
			w.clk.Advance(time.Minute) // the next look at old imports
			w.drive()
			if n := w.dev.Calls(fortiosdouble.CallDelete); n != 1 {
				t.Fatalf("after the period: %d removals\n%s", n, w.jobs())
			}
		})
	}
}

// elsewhere is other work on the same device.
type elsewhere struct {
	deploy.Retirement
	did *bool
}

func (elsewhere) Gate(context.Context, engine.Job, string) error { return nil }
func (elsewhere) Starts(context.Context, *sql.Tx, engine.Job) (wait, err error) {
	return nil, nil
}
func (e elsewhere) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "write", Do: func(context.Context, engine.Job) error { *e.did = true; return nil }}}
}

// A removal that waits for the end of a period does not keep the device.
func TestARemovalThatWaitsLetsOtherWorkPass(t *testing.T) {
	w, c := retirementVersions(t)
	c.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
	w.clk.Advance(25 * time.Hour)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	w.saveBlackout(48 * time.Hour)
	w.inPeriod()
	did := false
	w.app.Engine.Register("elsewhere", elsewhere{did: &did})
	jobs := w.active()
	if len(jobs) != 1 || jobs[0].Kind != deploy.KindRetire || jobs[0].LockKey == "" {
		t.Fatalf("no removal waits: %+v", jobs)
	}
	_, _, err := w.app.Engine.Submit(w.ctx, engine.JobSpec{Kind: "elsewhere", IdempotencyKey: "elsewhere", LockKey: jobs[0].LockKey})
	backupOK(t, err)
	for range 10 { // between two looks of the removal at the time
		_, err := w.step()
		backupOK(t, err)
		w.clk.Advance(time.Minute)
	}
	if !did || len(w.active()) != 1 || w.dev.Calls(fortiosdouble.CallDelete) != 0 {
		t.Fatalf("done %v\n%s", did, w.jobs())
	}
}

func (w *world) active() []engine.Job {
	w.t.Helper()
	jobs, err := w.app.Engine.Active(w.ctx)
	backupOK(w.t, err)
	return jobs
}

// gateThen runs a function when the gate has read the system and let the job pass.
type gateThen struct {
	*deploy.Deployer
	then func()
}

func (g gateThen) Gate(ctx context.Context, j engine.Job, step string) error {
	err := g.Deployer.Gate(ctx, j, step)
	if err == nil {
		g.then()
	}
	return err
}

// A period that is committed after a delivery was judged, and before its first
// intent is written, holds it.
func TestABlackoutBetweenTheGateAndTheFirstIntent(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	saved := false
	w.app.Engine.Register(deploy.Kind, gateThen{w.app.Deployer, func() {
		if !saved {
			saved = true
			w.saveBlackout(48 * time.Hour)
		}
	}})
	w.issue()
	backupOK(t, w.driveUntil(func() bool { return saved }))
	w.inPeriod()
	if d := w.deployment(); !saved || len(w.dev.Writes()) != 0 || d["stage"] == "verified" {
		t.Fatalf("saved %v, written %v\n%s", saved, w.dev.Writes(), w.jobs())
	}
	w.endBlackout()
	w.drive()
	if d := w.deployment(); d["stage"] != "verified" {
		t.Fatalf("after the period: %v\n%s", d, w.jobs())
	}
}

// A delivery that was in line when the backup was made has not started either.
func TestABlackoutHoldsARestoredDelivery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	backupOK(t, w.driveUntil(func() bool { return w.versionCount() == 2 }))
	backupOK(t, w.app.Service.Schedule(w.ctx))
	w.saveBlackout(48 * time.Hour)
	writes := len(w.dev.Writes())
	_, archive := w.copyBackup()
	w.restoreFrom(archive)
	c := w.admin()
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/paused", map[string]any{"paused": false})
	w.inPeriod()
	if n := len(w.dev.Writes()); n != writes || w.deployment()["versionNumber"] != 2.0 {
		t.Fatalf("%d writes in the period\n%s", n-writes, w.jobs())
	}
	w.endBlackout()
	w.drive()
	if d := w.deployment(); d["versionNumber"] != 2.0 || d["stage"] != "verified" {
		t.Fatalf("after the period: %v\n%s", d, w.jobs())
	}
}

// A period that is saved when a delivery has its plan does not stop it, and the
// next delivery does not start.
func TestADeliveryThatHasStartedGoesOnInABlackout(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.issue()
	w.drive()
	renew := func() { c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil) }
	renew()
	planned := false
	w.app.Engine.Crash = func(kind, step string, at engine.CrashPoint) bool {
		if kind == "deploy" && step == "plan" && at == engine.BeforeOutcome && !planned {
			planned = true
			w.saveBlackout(48 * time.Hour)
		}
		return false
	}
	w.drive()
	if d := w.deployment(); !planned || d["versionNumber"] != 2.0 || d["stage"] != "verified" {
		t.Fatalf("a delivery that has started is not finished: %v %v\n%s", d["versionNumber"], d["stage"], w.jobs())
	}
	writes := len(w.dev.Writes())
	renew()
	w.drive()
	if len(w.dev.Writes()) != writes || w.versionCount() != 3 {
		t.Fatalf("written in the period: %v", w.dev.Writes()[writes:])
	}
}

func TestBlackoutPeriodHoldsAndOneDeliveryGoes(t *testing.T) { exerciseBlackouts(t) }
