package e2e_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// deviceAgents is a device CA with two agents.
type deviceAgents struct {
	*deviceCA
	other    *deviceCA // the same CA as the second agent sees it
	settings map[string]any
	ids      [2]string
	names    [2]string
}

func newDeviceAgents(t *testing.T, environment string) *deviceAgents {
	t.Helper()
	w, _, intermediate, peer, settings, first := newADCSWorld(t)
	second := pendingWorker(t, w, workerServer(t, w), "second.lab.test", "lab")
	activateWorker(t, w, second)
	w.admin().must(200, "POST", "/api/v1/hosts/"+second.ID+"/mode", map[string]string{"mode": "deliver"})
	next, err := w.app.Service.Workers.Authenticate(w.ctx, second.Peer.Leaf, second.Source)
	if err != nil {
		t.Fatal(err)
	}
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	enableSCEP(w)
	a := &deviceAgents{settings: settings, ids: [2]string{first.ID, second.ID}, names: [2]string{first.Name, second.Name},
		deviceCA: &deviceCA{world: w, peer: peer, intermediate: intermediate, next: 100, release: deviceAgentRelease},
		other:    &deviceCA{world: w, peer: next, intermediate: intermediate, next: 200, release: deviceAgentRelease}}
	delete(settings, "hostId")
	settings["environment"], settings["hostIds"] = environment, a.ids[:]
	a.poll()
	a.other.poll()
	a.ca = id(w, w.admin().must(201, "POST", adcsPath, settings))
	return a
}

func (a *deviceAgents) use(hosts ...string) {
	a.t.Helper()
	a.settings["hostIds"] = hosts
	a.admin().must(204, "PUT", "/api/v1/ca-profiles/"+a.ca+"/adcs", a.settings)
}

// idle lets the issuer run a few times. No agent may get anything.
func (a *deviceAgents) idle(agents ...*deviceCA) {
	a.t.Helper()
	for range 5 {
		a.clk.Advance(35 * time.Second)
		for _, agent := range agents {
			if l := agent.poll(); l.ID != "" {
				a.t.Fatalf("an agent got %s\n%s", l.Operation.Kind, a.jobs())
			}
		}
		adcsTick(a.world)
	}
}

// request starts an enrollment and offers it to the first agent.
func (a *deviceAgents) request(path, url string) (device *scepDevice, repeat func() *wire.PKIMessage) {
	a.t.Helper()
	const name = "laptop.lab.example.test"
	secret := a.challenge(path, name)
	device = newSCEPDevice(a.world, url)
	repeat = func() *wire.PKIMessage { return device.enroll(name, secret) }
	if reply := repeat(); reply.PKIStatus != wire.PENDING {
		a.t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	a.clk.Advance(5 * time.Second)
	adcsTick(a.world)
	return device, repeat
}

// A device request moves to the next agent only on proof that the CA did not
// get it from the first one.
func TestSCEPADCSNextAgentTakesOver(t *testing.T) {
	report := func(result workerchan.EnrollmentResult) func(*deviceAgents) []byte {
		return func(a *deviceAgents) []byte {
			l := a.poll()
			a.report(l, result)
			return l.Operation.Enrollment.CSR
		}
	}
	for _, tt := range []struct {
		name string
		fail func(*deviceAgents) []byte
	}{
		{"offline", func(a *deviceAgents) []byte {
			a.clk.Advance(workerchan.SilentAfter + time.Second)
			a.other.poll()
			return nil
		}},
		{"replaced by an old release", func(a *deviceAgents) []byte {
			a.release = "1.1.41"
			if l := a.poll(); l.ID != "" {
				a.t.Fatalf("the old agent got %s", l.Operation.Kind)
			}
			return nil
		}},
		{"limits too narrow", report(workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_agent_device_limits"})},
		{"CA not reached", report(workerchan.EnrollmentResult{State: "not_submitted", Disposition: cause.ADCSRPCNotDispatched})},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := newDeviceAgents(t, "lab")
			path, url := a.profile(a.body("Laptops", "one_time"))
			_, repeat := a.request(path, url)
			csr := tt.fail(a)
			for range 3 {
				a.clk.Advance(35 * time.Second)
				adcsTick(a.world)
			}
			l := a.other.poll()
			if e := l.Operation.Enrollment; l.Operation.Kind != workerchan.SubmitCSR || e.Devices == nil || e.Resubmit || (csr != nil && !bytes.Equal(csr, e.CSR)) {
				t.Fatalf("the next agent got %+v\n%s", l.Operation, a.jobs())
			}
			a.other.report(l, a.other.sign(l.Operation.Enrollment.CSR, nil))
			a.drive()
			if reply := repeat(); reply.PKIStatus != wire.SUCCESS {
				t.Fatalf("the device gets %v %v\n%s", reply.PKIStatus, reply.FailInfo, a.jobs())
			}
			if l := a.poll(); l.ID != "" {
				t.Fatalf("the first agent got %s afterwards", l.Operation.Kind)
			}
		})
	}
}

func TestSCEPADCSUncertainRequestStaysWithItsAgent(t *testing.T) {
	for name, after := range map[string]func(*deviceAgents, workerchan.Lease){
		"no answer": func(*deviceAgents, workerchan.Lease) {},
		"unknown": func(a *deviceAgents, l workerchan.Lease) {
			a.report(l, workerchan.EnrollmentResult{State: "unknown"})
		},
		"pending": func(a *deviceAgents, l workerchan.Lease) {
			a.report(l, workerchan.EnrollmentResult{State: "pending", RequestID: 300})
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := newDeviceAgents(t, "lab")
			path, url := a.profile(a.body("Laptops", "one_time"))
			_, repeat := a.request(path, url)
			submit := a.poll()
			after(a, submit)
			a.clk.Advance(workerchan.LeaseDuration + workerchan.SilentAfter)
			a.idle(a.other)
			a.wantSubmissions(1)
			if reply := repeat(); reply.PKIStatus != wire.PENDING {
				t.Fatalf("the device gets %v", reply.PKIStatus)
			}
			read := a.poll()
			if read.Operation.Kind != workerchan.RetrieveRequest {
				t.Fatalf("the agent with the receipt got %q\n%s", read.Operation.Kind, a.jobs())
			}
			issued := a.sign(submit.Operation.Enrollment.CSR, nil)
			issued.RequestID = 300
			a.report(read, issued)
			a.drive()
			if reply := repeat(); reply.PKIStatus != wire.SUCCESS {
				t.Fatalf("the device gets %v %v\n%s", reply.PKIStatus, reply.FailInfo, a.jobs())
			}
			a.wantSubmissions(1)
		})
	}
}

// Every agent refuses, so nothing was submitted. The device learns it, and it
// may ask again once the limits are right.
func TestSCEPADCSRefusedByEveryAgent(t *testing.T) {
	a := newDeviceAgents(t, "lab")
	path, url := a.profile(a.body("Laptops", "one_time"))
	_, repeat := a.request(path, url)
	refused := workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_agent_device_limits"}
	a.report(a.poll(), refused)
	a.other.report(a.other.lease(workerchan.SubmitCSR), refused)
	a.drive()
	if reply := repeat(); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("the device gets %v\n%s", reply.PKIStatus, a.jobs())
	}
	if h := a.history(path); h["state"] != "refused" || h["cause"] != "adcs_not_sent" {
		t.Fatalf("history = %v", h)
	}
	a.idle(a.deviceCA, a.other)
}

// An agent that runs as a scheduled task can be read-only on its computer,
// although the console lets it deliver and it reports that requests are allowed.
func TestSCEPADCSNamesTheReadOnlyAgent(t *testing.T) {
	d := newDeviceCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "one_time"))
	secret := d.challenge(path, endedName)
	device := newSCEPDevice(d.world, url)
	device.enroll(endedName, secret)
	d.report(d.lease(workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "refused", Disposition: "worker_read_only"})
	d.drive()
	job := d.newestJob()
	if out := fmt.Sprint(d.admin().must(200, "GET", "/api/v1/jobs/"+job.ID, nil)); !strings.Contains(out, "set to read-only on its computer") {
		t.Fatalf("the job says %v", out)
	}
	if reply := device.enroll(endedName, secret); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("the device gets %v\n%s", reply.PKIStatus, d.jobs())
	}
	if h := d.history(path); h["cause"] != "adcs_not_sent" || !strings.Contains(fmt.Sprint(h["message"]), "set to read-only on its computer") {
		t.Fatalf("history = %v", h)
	}
}

// A stopped job keeps the device waiting. The history says why and what to do.
func TestSCEPADCSHistoryNamesTheStoppedJob(t *testing.T) {
	a := newDeviceAgents(t, "lab")
	a.use(a.ids[0])
	path, url := a.profile(a.body("Laptops", "one_time"))
	mode := func(m string) {
		a.admin().must(200, "POST", "/api/v1/hosts/"+a.ids[0]+"/mode", map[string]string{"mode": m})
	}
	mode("inspect")
	_, repeat := a.request(path, url)
	for range 4 {
		a.clk.Advance(9 * time.Hour)
		adcsTick(a.world)
	}
	job := a.newestJob()
	if job.State != engine.JobNeedsAttention || job.CauseCode != cause.HostInspectOnly {
		t.Fatalf("job = %+v", job)
	}
	h := a.history(path)
	if text := fmt.Sprint(h["message"]); h["state"] != "issuing" || h["cause"] != cause.HostInspectOnly || !strings.Contains(text, "inspect-only mode") || !strings.Contains(text, "choose Retry on the job") {
		t.Fatalf("history = %v", h)
	}
	mode("deliver")
	a.poll()
	a.admin().must(202, "POST", "/api/v1/jobs/"+job.ID+"/retry", nil)
	if h := a.history(path); h["message"] != nil || h["cause"] != nil {
		t.Fatalf("history after the retry = %v", h)
	}
	submit := a.lease(workerchan.SubmitCSR)
	a.report(submit, a.sign(submit.Operation.Enrollment.CSR, nil))
	a.drive()
	if reply := repeat(); reply.PKIStatus != wire.SUCCESS {
		t.Fatalf("the device gets %v\n%s", reply.PKIStatus, a.jobs())
	}
	a.wantSubmissions(1)
}

func TestSCEPADCSGrantNamesItsAgents(t *testing.T) {
	grant := func(a *deviceAgents, path string, agents ...string) {
		a.t.Helper()
		admin := a.admin()
		objects := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "scep_grant_create", "scepProfileId": strings.TrimPrefix(path, scepProfiles+"/")})["named"].([]any)
		var hosts []string
		for _, o := range objects {
			if o := o.(map[string]any); o["type"] == "worker_host" {
				hosts = append(hosts, o["id"].(string))
			}
		}
		if slices.Sort(hosts); !slices.Equal(hosts, slices.Sorted(slices.Values(agents))) {
			a.t.Fatalf("the approval names %v, want the agents %v", objects, agents)
		}
		a.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "laptops", "objects": objects})
		admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
	}
	refused := workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_agent_device_limits"}

	t.Run("an added agent gets nothing before it is approved", func(t *testing.T) {
		a := newDeviceAgents(t, "production")
		a.use(a.ids[0])
		path, url := a.profile(a.body("Laptops", "one_time"))
		grant(a, path, a.ids[0])
		a.use(a.ids[1], a.ids[0])
		view := a.admin().must(200, "GET", path, nil)
		if view["status"] != "active" || !slices.Equal(view["unapprovedAgents"].([]any), []any{a.names[1]}) {
			t.Fatalf("profile = %v", view)
		}
		_, repeat := a.request(path, url)
		if l := a.other.poll(); l.ID != "" {
			t.Fatalf("the agent without an approval got %s", l.Operation.Kind)
		}
		a.report(a.poll(), refused)
		a.drive()
		a.idle(a.other)
		if reply := repeat(); reply.PKIStatus != wire.FAILURE {
			t.Fatalf("the device gets %v\n%s", reply.PKIStatus, a.jobs())
		}
	})
	t.Run("the grant ends with its last agent", func(t *testing.T) {
		a := newDeviceAgents(t, "production")
		a.use(a.ids[0])
		path, url := a.profile(a.body("Laptops", "one_time"))
		grant(a, path, a.ids[0])
		a.use(a.ids[1])
		if view := a.admin().must(200, "GET", path, nil); view["status"] != "grant_needed" || view["grantState"] != "scope_changed" {
			t.Fatalf("profile = %v", view)
		}
		const name = "other.lab.example.test"
		if reply := newSCEPDevice(a.world, url).enroll(name, a.challenge(path, name)); reply.PKIStatus != wire.FAILURE || a.history(path)["cause"] != "grant" {
			t.Fatalf("without a usable grant: %v %v", reply.PKIStatus, a.history(path))
		}
		grant(a, path, a.ids[1])
		_, repeat := a.request(path, url)
		l := a.other.poll()
		a.other.report(l, a.other.sign(l.Operation.Enrollment.CSR, nil))
		a.drive()
		if reply := repeat(); reply.PKIStatus != wire.SUCCESS {
			t.Fatalf("the device gets %v %v\n%s", reply.PKIStatus, reply.FailInfo, a.jobs())
		}
	})
	// The first agent proved that it sent nothing. The next offer is a new
	// submission, so it needs the grant and the profile as they are then.
	for name, change := range map[string]func(*deviceAgents, string){
		"withdrawn between two agents": func(a *deviceAgents, path string) { a.admin().must(204, "DELETE", path+"/grant", nil) },
		"names removed between two agents": func(a *deviceAgents, path string) {
			body := a.body("Laptops", "one_time")
			body["names"] = map[string]any{"dns": []string{"other.lab.example.test"}}
			a.admin().must(200, "PUT", path, body)
		},
	} {
		for _, result := range []workerchan.EnrollmentResult{refused, {State: "not_submitted", Disposition: cause.ADCSRPCNotDispatched}} {
			t.Run(name+", "+result.State, func(t *testing.T) {
				a := newDeviceAgents(t, "production")
				path, url := a.profile(a.body("Laptops", "one_time"))
				grant(a, path, a.ids[:]...)
				a.request(path, url)
				adcsReport(a.world, a.peer, a.poll(), result)
				change(a, path)
				a.idle(a.deviceCA, a.other)
				a.wantSubmissions(1)
				if j := a.newestJob(); j.State == engine.JobRunning || j.State == engine.JobSucceeded {
					t.Fatalf("the order is %s\n%s", j.State, a.jobs())
				}
			})
		}
	}
}
