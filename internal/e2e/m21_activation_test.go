package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/redfish"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vcenter"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/redfishdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/vcenterdouble"
)

type m21ActivationDevice struct {
	hold            func(time.Time)
	clear           func()
	absent          func()
	activate        func()
	writes          func() int
	reads           func() int
	served          func() string
	restoreManually func()
	serveForeign    func()
	binding         adapters.Binding
}

func vCenterActivationDevice(t *testing.T, w *world) m21ActivationDevice {
	issueVCenterCert(w, "rsa-3072", vcenterdouble.PNID)
	d := vcenterdouble.Start(t, w.clk)
	d.AddTrust(t, w.ca.IssuerRootPEM)
	b := adapters.Binding{Kind: vcenter.KindMachineSSL}
	pairM21CertificateDevice(w, vcenter.New(), vcenterdouble.PNID, d.Port, d.FactoryPin(), d.Credential, b)
	return m21ActivationDevice{
		hold:            func(until time.Time) { d.SetFaults(vcenterdouble.Faults{ServeOldUntil: until}) },
		clear:           func() { d.SetFaults(vcenterdouble.Faults{}) },
		absent:          func() { d.SetFaults(vcenterdouble.Faults{Missing: true}) },
		activate:        d.Activate,
		writes:          func() int { _, n, _ := d.Counts(); return n },
		reads:           func() int { n, _, _ := d.Counts(); return n },
		served:          d.Served,
		restoreManually: d.RestoreServed,
		binding:         b,
		serveForeign: func() {
			// A second operator-approved pin can make drift observable.
			if err := store.SetConnectionPins(w.ctx, w.app.DB.SQL(), w.connID, append(w.connection().Pins, d.FactoryPin())); err != nil {
				t.Fatal(err)
			}
			d.ServeFactory()
		},
	}
}

func redfishActivationDevice(t *testing.T, w *world) m21ActivationDevice {
	w.configureCA(options{noBinding: true})
	w.issue()
	w.drive()
	d := redfishdouble.Start(t, w.clk, false)
	b := redfishBinding("")
	pairM21CertificateDevice(w, redfish.New(), "bmc.lab.example.test", d.Port, d.FactoryPin(), d.Credential, b)
	return m21ActivationDevice{
		hold:     func(until time.Time) { d.SetFaults(redfishdouble.Faults{ServeOldUntil: until}) },
		clear:    func() { d.SetFaults(redfishdouble.Faults{}) },
		absent:   func() { d.SetFaults(redfishdouble.Faults{Missing: true}) },
		activate: d.Activate,
		writes: func() int {
			_, n, resets := d.Counts()
			if resets != 0 {
				t.Fatal("default profile sent a reset")
			}
			return n
		},
		served:  d.Served,
		reads:   func() int { n, _ := d.CertificateReads(); return n },
		binding: b,
	}
}

func TestVCenterActivationWindowAndRecovery(t *testing.T) {
	testM21ActivationWindow(t, true, 10*time.Minute, vCenterActivationDevice)
}

func TestRedfishActivationWindowAndRecovery(t *testing.T) {
	testM21ActivationWindow(t, false, 5*time.Minute, redfishActivationDevice)
}

func testM21ActivationWindow(t *testing.T, rsa bool, window time.Duration, device func(*testing.T, *world) m21ActivationDevice) {
	t.Helper()
	type scenario struct {
		name                  string
		delay                 time.Duration
		stop, manual, foreign bool
		absent, alreadyActive bool
	}
	tests := []scenario{
		{name: "activates before deadline", delay: window - 30*time.Second},
		{name: "parks at deadline and rolls back", delay: window + 90*time.Second},
		{name: "administrator stops the wait", delay: time.Hour, stop: true},
		{name: "certificate absent throughout the window", delay: time.Hour, absent: true},
		{name: "administrator sees the certificate is already active", delay: time.Hour, stop: true, alreadyActive: true},
	}
	if rsa {
		tests = append(tests,
			scenario{name: "manual restoration closes the wait", delay: time.Hour, manual: true},
			scenario{name: "different served leaf closes the wait", delay: time.Hour, foreign: true},
		)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{caRSA: rsa, noDev: true})
			d := device(t, w)
			m21Deliver(w, 1, true)
			w.drive()
			first := w.fingerprint()
			m21AssertVerified(w, first)

			c := w.admin()
			cert := "/api/v1/certificates/" + w.certID
			consumer := "/api/v1/consumers/" + w.consumerID
			d.hold(w.clk.Now().Add(tt.delay))
			c.must(202, "POST", cert+"/force-renew", nil)
			waitForApply := func() bool {
				if w.versionCount() < 2 {
					return false
				}
				dep := w.deploymentFor(w.consumerID)
				if dep.VersionID == "" || dep.JobID == "" || d.writes() < 2 {
					return false
				}
				j, err := w.app.Engine.Job(w.ctx, dep.JobID)
				return err == nil && (j.State == engine.JobNeedsAttention ||
					j.State == engine.JobQueued && j.CauseEvidence["applyIntent"] != nil)
			}
			if tt.stop || tt.manual || tt.foreign || tt.absent {
				if err := w.driveUntil(waitForApply); err != nil {
					t.Fatal(err)
				}
			} else {
				w.drive()
			}
			if tt.delay < window {
				m21AssertVerified(w, w.fingerprint())
				if w.auditActions()["deployment.service_apply_closed"] != 0 || d.writes() != 2 {
					t.Fatal("activation inside the window was abandoned or written again")
				}
				return
			}
			dep := w.deploymentFor(w.consumerID)
			path := "/api/v1/jobs/" + dep.JobID + "/retry"
			if tt.absent {
				d.absent()
				configured := func() string {
					places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
					if err != nil || len(places) != 1 {
						t.Fatalf("could not read back the deployment binding: %v", err)
					}
					return places[0].ConfiguredFP
				}
				j, err := w.app.Engine.Job(w.ctx, dep.JobID)
				if err != nil || j.State != engine.JobQueued || configured() != w.fingerprint() {
					t.Fatalf("expected the activation job and a positive configured read-back before the fault: %v\n%s", err, w.jobs())
				}
				w.clk.Set(j.NextRun)
				if _, err := w.step(); err != nil {
					t.Fatal(err)
				}
				w.app.Engine.Wait()
				j, err = w.app.Engine.Job(w.ctx, dep.JobID)
				if err != nil || j.State != engine.JobQueued || j.CauseCode != "service_apply_unknown" || w.auditActions()["deployment.service_apply_closed"] != 0 {
					t.Fatalf("missing read-back ended the wait early: %v\n%s", err, w.jobs())
				}
				w.drive()
				j, err = w.app.Engine.Job(w.ctx, dep.JobID)
				dep = w.deploymentFor(w.consumerID)
				if err != nil || j.State != engine.JobNeedsAttention || j.CauseCode != "service_apply_unknown" ||
					configured() != w.fingerprint() || w.auditActions()["deployment.service_apply_closed"] != 0 {
					t.Fatalf("missing read-back erased a positive observation or released its reservation: %v\n%s", err, w.jobs())
				}
				c.must(409, "POST", consumer+"/rollback", map[string]any{"bindingId": w.bindingID})
				c.must(409, "POST", path, map[string]any{"applyIntent": j.CauseEvidence["applyIntent"], "applyResolution": "stop_waiting", "reason": "API did not identify a certificate"})
				d.clear()
				d.activate()
				c.must(409, "POST", path, map[string]any{"applyIntent": j.CauseEvidence["applyIntent"], "applyResolution": "stop_waiting", "reason": "Check for activation before stopping"})
				c.must(202, "POST", path, map[string]any{"applyIntent": j.CauseEvidence["applyIntent"], "applyResolution": "check_again"})
				w.drive()
				m21AssertVerified(w, w.fingerprint())
				if d.writes() != 2 {
					t.Fatal("resolving the missing read-back repeated the upload")
				}
				return
			}
			if tt.stop {
				j, err := w.app.Engine.Job(w.ctx, dep.JobID)
				if err != nil || j.CauseEvidence["observeOnly"] != true {
					t.Fatalf("no observe-only job to stop: %v\n%s", err, w.jobs())
				}
				decision := map[string]any{"applyIntent": j.CauseEvidence["applyIntent"], "applyResolution": "stop_waiting"}
				c.must(400, "POST", path, decision)
				decision["reason"] = "Controller needs manual attention"
				w.user("operator").must(403, "POST", path, decision)
				if tt.alreadyActive {
					d.activate()
					c.must(409, "POST", path, decision)
					w.drive()
					m21AssertVerified(w, w.fingerprint())
					if d.writes() != 2 || w.auditActions()["deployment.service_apply_closed"] != 0 {
						t.Fatal("stopping would have closed an already activated delivery")
					}
					return
				}
				before := d.reads()
				c.must(202, "POST", path, decision)
				if d.reads() <= before {
					t.Fatal("stopping did not read back the certificate")
				}
				c.must(409, "POST", path, decision)
				dep = w.deploymentFor(w.consumerID)
				if dep.FailureCode != "service_apply_wait_stopped" || w.auditActions()["deployment.service_apply_closed"] != 1 {
					t.Fatalf("stop did not close the reservation once\n%s", w.jobs())
				}
				rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
				if err != nil || !slices.ContainsFunc(rows, func(row audit.Row) bool {
					return row.Action == "deployment.service_apply_closed" && row.Actor != "system" &&
						row.Detail["reason"] == decision["reason"] && row.Detail["servedFingerprint"] == first
				}) {
					t.Fatalf("stop did not audit the reason and served certificate: %v", err)
				}
				if !slices.ContainsFunc(rows, func(row audit.Row) bool {
					return row.Action == "job.needs_attention" && row.ObjectID == dep.JobID
				}) {
					t.Fatal("stop did not audit that the job needs attention")
				}
				alerts, err := store.ListAlerts(w.ctx, w.app.DB.SQL())
				if err != nil || !slices.ContainsFunc(alerts, func(alert store.Alert) bool {
					return alert.ObjectID == w.consumerID && alert.Condition == deploy.ConditionFailed+w.certID &&
						alert.State == "open" && strings.Contains(alert.Message, "stopped waiting for certificate activation")
				}) {
					t.Fatalf("stop did not raise the deployment alert: %v", err)
				}
			} else {
				if tt.manual || tt.foreign {
					before := w.clk.Now()
					if tt.manual {
						d.restoreManually()
					} else {
						d.serveForeign()
					}
					w.drive()
					if w.clk.Now().Sub(before) > time.Minute {
						t.Fatalf("read-back drift did not close the wait promptly\n%s", w.jobs())
					}
					dep = w.deploymentFor(w.consumerID)
				}
				if dep.State != "needs_attention" || dep.FailureCode != "service_apply_not_activated" ||
					dep.FailureEvidence["observeOnly"] != true || w.auditActions()["deployment.service_apply_closed"] != 1 {
					t.Fatalf("unactivated delivery did not park and close the reservation\n%s", w.jobs())
				}
			}
			c.must(409, "POST", path, nil)
			c.must(409, "POST", "/api/v1/deployments/"+dep.ID+"/retry", nil)
			if hold, err := deploy.UnresolvedAtomicWrite(w.ctx, w.app.DB.SQL(), w.connID, []adapters.Binding{d.binding}, "", ""); err != nil || hold != nil {
				t.Fatalf("activation closure left an upload reservation: %v (%v)", hold, err)
			}
			if tt.foreign {
				if d.writes() != 2 || d.served() == first || d.served() == w.fingerprint() {
					t.Fatal("foreign peer was overwritten")
				}
				return
			}
			if d.served() != first || d.writes() != 2 {
				t.Fatal("stopping observation wrote the device or changed what it served")
			}
			d.clear()
			c.must(202, "POST", consumer+"/rollback", map[string]any{"bindingId": w.bindingID})
			w.drive()
			want := 3
			if tt.manual {
				want = 2
			}
			if d.served() != first || d.writes() != want || w.deploymentFor(w.consumerID).State != "rolled_back" {
				t.Fatalf("rollback did not restore v1 with %d total writes (saw %d)\n%s", want, d.writes(), w.jobs())
			}
			c.must(202, "POST", cert+"/force-renew", nil)
			w.drive()
			m21AssertVerified(w, w.fingerprint())
			if d.writes() != want+1 {
				t.Fatalf("the later renewal wrote %d times, want %d", d.writes(), want+1)
			}
		})
	}
}
