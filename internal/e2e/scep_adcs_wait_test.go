package e2e_test

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/agent"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const waitStep = 250 * time.Millisecond

// newWaitingCA is a deviceCA whose server lets devices and agents wait, as the
// released one does.
func newWaitingCA(t *testing.T, environment string) *deviceCA {
	t.Helper()
	d := newDeviceCA(t, environment)
	d.app.Service.SCEPWait = scep.AnswerWait
	enableSCEP(d.world)
	return d
}

// whileWaiting runs request and moves the clock by one step whenever it sleeps.
// Before each step, during sees how long the request has waited.
func (d *deviceCA) whileWaiting(request func(), during func(waited time.Duration)) (waited time.Duration) {
	d.t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); request() }()
	for {
		select {
		case <-done:
			return waited
		default:
		}
		if d.clk.Waiters() == 0 {
			_ = clock.Real().Sleep(d.ctx, time.Millisecond)
			continue
		}
		if during != nil {
			during(waited)
		}
		d.clk.Advance(waitStep)
		if waited += waitStep; waited > time.Minute {
			d.t.Fatal("the request never ends")
		}
	}
}

// first sends the first request of a device.
func (d *deviceCA) first(device *scepDevice, name, secret string, during func(time.Duration)) (status int, reply *wire.PKIMessage, waited time.Duration) {
	d.t.Helper()
	certs := device.authority()
	waited = d.whileWaiting(func() {
		status, reply = device.post(certs, wire.PKCSReq, device.key, secret, x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}})
	}, during)
	return status, reply, waited
}

// take gives the agent the request of the device, without moving the clock.
func (d *deviceCA) take() workerchan.Lease {
	d.t.Helper()
	adcsTick(d.world)
	l := d.poll()
	if l.Operation.Kind != workerchan.SubmitCSR {
		d.t.Fatalf("the agent got %q\n%s", l.Operation.Kind, d.jobs())
	}
	return l
}

func (d *deviceCA) answer(l workerchan.Lease, result workerchan.EnrollmentResult) {
	d.t.Helper()
	adcsReport(d.world, d.peer, l, result)
}

func (d *deviceCA) number(query string, args ...any) (n int64) {
	d.t.Helper()
	if err := d.app.DB.SQL().QueryRow(query, args...).Scan(&n); err != nil {
		d.t.Fatal(err)
	}
	return n
}

func (d *deviceCA) turnOff(path, authorization string) {
	d.t.Helper()
	body := d.body("Laptops", authorization)
	body["enabled"] = false
	d.admin().must(200, "PUT", path, body)
}

// Windows starts a second enrollment when the first answer is "wait". The first
// answer therefore waits for the CA, and is what a CertPoll at that moment gets.
func TestSCEPADCSFirstAnswerWaitsForTheCA(t *testing.T) {
	const name = "laptop.lab.example.test"
	const forCA = 2500 * time.Millisecond // what the slowest measured answer of a CA took
	issue := func(d *deviceCA, l workerchan.Lease) { d.answer(l, d.sign(l.Operation.Enrollment.CSR, nil)) }
	for what, tc := range map[string]struct {
		status      int
		reply       wire.PKIStatus // of the first answer
		least, most time.Duration
		answer      func(*deviceCA, workerchan.Lease)
		off         bool           // turned off after the CA has the request
		later       wire.PKIStatus // of a CertPoll after the CA has issued
	}{
		"issued in time": {200, wire.SUCCESS, forCA, forCA + time.Second, issue, false, wire.SUCCESS},
		"the CA is slow": {200, wire.PENDING, scep.AnswerWait, scep.AnswerWait, nil, false, wire.SUCCESS},
		"refused in time": {200, wire.FAILURE, forCA, forCA + time.Second, func(d *deviceCA, l workerchan.Lease) {
			d.answer(l, workerchan.EnrollmentResult{State: "denied", RequestID: 74, Disposition: "Denied by the test CA."})
		}, false, wire.FAILURE},
		"the CA manager decides": {200, wire.PENDING, forCA, forCA + time.Second, func(d *deviceCA, l workerchan.Lease) {
			d.answer(l, workerchan.EnrollmentResult{State: "pending", RequestID: 75})
		}, false, wire.PENDING},
		"turned off while it waited": {404, "", forCA, forCA + time.Second, issue, true, ""},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			d := newWaitingCA(t, "lab")
			path, url := d.profile(d.body("Laptops", "one_time"))
			device := newSCEPDevice(d.world, url)
			secret := d.challenge(path, name)
			var lease workerchan.Lease
			status, reply, waited := d.first(device, name, secret, func(waited time.Duration) {
				switch {
				case waited == 0:
					lease = d.take()
				case waited == time.Second && tc.off:
					d.turnOff(path, "one_time")
				case waited == forCA && tc.answer != nil:
					tc.answer(d, lease)
				}
				adcsTick(d.world)
			})
			if status != tc.status || (reply != nil && reply.PKIStatus != tc.reply) || waited < tc.least || waited > tc.most {
				t.Fatalf("answer %d %+v after %s\n%s", status, reply, waited, d.jobs())
			}
			if tc.reply == wire.SUCCESS && !device.key.PublicKey.Equal(reply.Certificate.PublicKey) {
				t.Fatal("the certificate has another key")
			}
			if tc.answer == nil {
				issue(d, lease)
				adcsTick(d.world)
			}
			if tc.later != "" {
				if later := device.send(wire.CertPoll, device.key, name, ""); later.PKIStatus != tc.later {
					t.Fatalf("the CertPoll gets %v", later.PKIStatus)
				}
			}
			if h := scepHistory(d.admin(), path); len(h) != 1 {
				t.Fatalf("history = %v", h)
			}
			d.wantSubmissions(1)
		})
	}
}

// Nobody knows when a person decides, so the device gets its answer at once.
// Once the request is approved and the CA works on it, a repetition by the
// device is not a first answer either.
func TestSCEPADCSManualApprovalDoesNotWait(t *testing.T) {
	t.Parallel()
	const name = "laptop.lab.example.test"
	d := newWaitingCA(t, "lab")
	path, url := d.profile(d.body("Laptops", "manual"))
	device := newSCEPDevice(d.world, url)
	if status, reply, waited := d.first(device, name, "", nil); status != 200 || reply.PKIStatus != wire.PENDING || waited != 0 {
		t.Fatalf("answer %d after %s", status, waited)
	}
	d.clk.Advance(time.Minute)
	d.admin().must(204, "POST", path+"/requests/"+d.history(path)["id"].(string)+"/approve", nil)
	if status, reply, waited := d.first(device, name, "", nil); status != 200 || reply.PKIStatus != wire.PENDING || waited != 0 {
		t.Fatalf("after the approval: answer %d after %s", status, waited)
	}
}

// The grant ends while the device waits and before an agent has the request:
// nothing reaches the CA and the device gets no certificate.
func TestSCEPADCSGrantEndsWhileTheDeviceWaits(t *testing.T) {
	t.Parallel()
	const name = "laptop.lab.example.test"
	d := newWaitingCA(t, "production")
	path, url := d.profile(d.body("Laptops", "one_time"))
	admin := d.admin()
	preview := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "scep_grant_create", "scepProfileId": path[len(scepProfiles)+1:]})
	d.approve(admin, map[string]any{"kind": "single_use", "action": "scep_grant_create", "reason": "laptops", "objects": preview["named"]})
	admin.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
	device := newSCEPDevice(d.world, url)
	status, reply, _ := d.first(device, name, d.challenge(path, name), func(waited time.Duration) {
		if waited == 0 {
			d.admin().must(204, "DELETE", path+"/grant", nil)
		}
		adcsTick(d.world)
		if l := d.poll(); l.ID != "" {
			t.Fatalf("the agent got %q", l.Operation.Kind)
		}
	})
	if status != 200 || reply.PKIStatus == wire.SUCCESS {
		t.Fatalf("answer %d %+v", status, reply)
	}
	d.wantSubmissions(0)
}

// Intune has to know about a certificate before the device gets it, in the first
// answer too.
func TestSCEPADCSFirstAnswerNeedsTheReportToIntune(t *testing.T) {
	const reported = "successNotification"
	for what, tc := range map[string]struct {
		before func(*intunedouble.Double) (after func())
		at     time.Duration // the CA answers
		want   wire.PKIStatus
	}{
		"reported": {func(*intunedouble.Double) func() { return func() {} }, time.Second, wire.SUCCESS},
		"failing": {func(s *intunedouble.Double) func() {
			s.Fail(reported, http.StatusBadGateway)
			return func() { s.Fail(reported, 0) }
		}, time.Second, wire.PENDING},
		// The time that is left ends the report. It counts on the wall clock.
		"late": {func(s *intunedouble.Double) func() { return s.Hold() }, scep.AnswerWait - 1500*time.Millisecond, wire.PENDING},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			d := newWaitingCA(t, "lab")
			service := intunedouble.Start(t, d.clk)
			d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
			enableSCEP(d.world)
			admin, body := d.admin(), d.body("Laptops", "intune")
			created := admin.must(201, "POST", scepProfiles, body)
			path := scepProfiles + "/" + created["id"].(string)
			body["registrationCertificateId"] = d.managed(d.ca, "scep.svc.lab.test", "rsa-3072", bothUses)
			service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))
			admin.must(200, "PUT", path, body)
			admin.must(200, "PUT", path+"/intune-connection", map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client})
			service.Issue("intune-challenge", laptop)
			device := newSCEPDevice(d.world, created["url"].(string))
			submitted := d.submissions()
			after := func() {}
			var lease workerchan.Lease
			status, reply, waited := d.first(device, laptop, "intune-challenge", func(waited time.Duration) {
				if waited == 0 {
					lease = d.take()
				}
				if waited == tc.at {
					after = tc.before(service)
					d.answer(lease, d.sign(lease.Operation.Enrollment.CSR, nil))
				}
				adcsTick(d.world)
			})
			if status != 200 || reply.PKIStatus != tc.want || waited > scep.AnswerWait {
				t.Fatalf("answer %d %+v after %s\n%s", status, reply, waited, d.jobs())
			}
			if n := len(service.Reports()); (n == 1) != (tc.want == wire.SUCCESS) {
				t.Fatalf("%d reports with this answer", n)
			}
			after()
			// A report whose answer did not come in time is sent again for the same transaction.
			if later := device.send(wire.CertPoll, device.key, laptop, ""); later.PKIStatus != wire.SUCCESS || len(service.Reports()) == 0 || len(service.Reports()) > 1 && what != "late" {
				t.Fatalf("the CertPoll gets %v, %d reports", later.PKIStatus, len(service.Reports()))
			}
			d.wantSubmissions(submitted + 1)
		})
	}
}

// heldPoll is a poll of the agent as the server holds it in service.
func (d *deviceCA) heldPoll(ctx context.Context, permission string) (workerchan.Lease, error) {
	return d.app.Service.Workers.PollHeld(ctx, d.peer, d.release, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true, ADCSPermission: permission})
}

// An agent of a CA for devices waits at the server for the next request. All
// other hosts get their answer at once.
func TestTheAgentOfADeviceCAWaitsAtTheServer(t *testing.T) {
	t.Parallel()
	const name = "laptop.lab.example.test"
	d := newDeviceCA(t, "lab")
	d.app.Service.Workers.Hold = workerchan.AgentHold
	poll := func(ctx context.Context, permission string, during func(time.Duration)) (l workerchan.Lease, waited time.Duration) {
		t.Helper()
		var err error
		waited = d.whileWaiting(func() { l, err = d.heldPoll(ctx, permission) }, during)
		if err != nil {
			t.Fatal(err)
		}
		return l, waited
	}
	const on, file = workerchan.ADCSPermissionOn, workerchan.ADCSPermissionFile
	idle := func(what, permission string) {
		t.Helper()
		if l, waited := poll(d.ctx, permission, nil); l.ID != "" || l.AskAgain || waited != 0 {
			t.Fatalf("%s: %q after %s, again %v", what, l.ID, waited, l.AskAgain)
		}
	}
	idle("a CA without a profile for devices", on)
	path, url := d.profile(d.body("Laptops", "one_time"))
	idle("an agent from before the permission", "")
	idle("an agent that may not ask the CA", workerchan.ADCSPermissionOff)
	idle("an agent whose local file cannot be used", workerchan.ADCSPermissionInvalid)

	// Nothing happens: one write at the start, no audit event, and the request
	// to come back at once.
	seen := func() int64 {
		return d.number(`SELECT last_seen_ms FROM worker_hosts WHERE id=?`, d.agent.ID)
	}
	events, from := d.number(`SELECT count(*) FROM audit_log`), d.clk.Now().UnixMilli()
	if l, waited := poll(d.ctx, file, nil); l.ID != "" || !l.AskAgain || waited != workerchan.AgentHold || seen() != from {
		t.Fatalf("idle: %q after %s, again %v, contact %d ms after the start", l.ID, waited, l.AskAgain, seen()-from)
	}
	if n := d.number(`SELECT count(*) FROM audit_log`); n != events {
		t.Fatalf("an idle poll wrote %d audit events", n-events)
	}

	// A device asks during the poll.
	enroll := func(waited time.Duration) {
		if waited != time.Second {
			return
		}
		if reply := newSCEPDevice(d.world, url).enroll(name, d.challenge(path, name)); reply.PKIStatus != wire.PENDING {
			t.Fatalf("enrollment answers %v", reply.PKIStatus)
		}
		adcsTick(d.world)
	}
	if l, waited := poll(d.ctx, on, enroll); l.Operation.Kind != workerchan.SubmitCSR || l.AskAgain || waited > 1500*time.Millisecond {
		t.Fatalf("got %q after %s", l.Operation.Kind, waited)
	}

	// While the agent has that one, another offer stands that it may not take.
	// The poll looks at it once and does not write four times a second.
	from = d.clk.Now().UnixMilli()
	if l, waited := poll(d.ctx, on, enroll); l.ID != "" || !l.AskAgain || waited != workerchan.AgentHold || seen() != from+1250 {
		t.Fatalf("got %q after %s, last contact %d ms after the start", l.ID, waited, seen()-from)
	}

	// The server stops during the wait.
	var stopping atomic.Bool
	if l, waited := poll(serverstop.With(d.ctx, stopping.Load), on, func(waited time.Duration) { stopping.Store(waited >= time.Second) }); l.ID != "" || !l.AskAgain || waited > 1250*time.Millisecond {
		t.Fatalf("the stop left the poll waiting for %s: %+v", waited, l)
	}

	d.turnOff(path, "one_time")
	idle("a CA whose profile is turned off", on)
}

// The request to come back at once is a header that only such an agent gets.
func TestTheAnswerToAHeldPollNamesTheNextOne(t *testing.T) {
	t.Parallel()
	w, _, _, _, settings, a := newADCSWorld(t)
	enableSCEP(w)
	d := &deviceCA{world: w, agent: a}
	d.ca = id(w, w.admin().must(201, "POST", adcsPath, settings))
	a.PayloadVersion, a.ADCS = deviceAgentRelease, workerchan.ADCSPermissionOn
	w.app.Service.Workers.Hold = workerchan.AgentHold
	for _, devices := range []bool{false, true} {
		again, hold := "", time.Duration(0)
		if devices {
			d.profile(d.body("Laptops", "one_time"))
			again, hold = "1", workerchan.AgentHold
		}
		var status int
		var err error
		waited := d.whileWaiting(func() { _, status, err = a.Poll(w.ctx) }, nil)
		wantWorkerStatus(t, 204, status, err)
		if a.AskAgain != again || waited != hold {
			t.Fatalf("devices %v: Retry-After %q after %s", devices, a.AskAgain, waited)
		}
	}
}

// agentLoop runs the real loop of the agent against the server. Its other end,
// the Windows scripts and the CA, is this function. caTime is how long they
// take for one certificate.
func (d *deviceCA) agentLoop(ctx context.Context, clk clock.Clock, caTime time.Duration, old bool) *agent.Loop {
	var lease workerchan.Lease
	var result workerchan.EnrollmentResult
	return agent.NewLoop(clk, func(req agent.Request, _ time.Duration) (agent.Reply, error) {
		switch req.Action {
		case "poll":
			l, err := d.heldPoll(ctx, workerchan.ADCSPermissionOn)
			if err != nil {
				return agent.Reply{Failure: "transport"}, nil
			}
			lease = l
			reply := agent.Reply{Status: http.StatusOK, LeaseSeconds: l.Seconds, Mode: "deliver"}
			if l.ID == "" {
				reply.Status, reply.LeaseSeconds = http.StatusNoContent, 0
			}
			if l.AskAgain && !old {
				reply.RetryAfter = 1
			}
			return reply, nil
		case "execute":
			_ = clk.Sleep(ctx, caTime)
			result = d.sign(lease.Operation.Enrollment.CSR, nil)
			return agent.Reply{HasReport: true}, nil
		case "report":
			raw, err := json.Marshal(result)
			if err == nil {
				err = d.app.Service.Workers.Report(ctx, d.peer, workerchan.Report{ID: lease.ID, Lease: lease.Lease, Status: "ok", Result: raw})
			}
			if err != nil {
				return agent.Reply{Failure: "transport"}, nil
			}
			return agent.Reply{Status: http.StatusNoContent}, nil
		}
		return agent.Reply{}, nil
	}, "test", agent.Reply{Hostname: d.agent.Name, Server: "server", Expiry: clk.Now().Add(300 * 24 * time.Hour)})
}

// enrollInRealTime lets the clock of the world run, speed times as fast as the
// wall clock, with the engine and the agent beside each other as in service. It
// returns the first answer and how long it took.
func (d *deviceCA) enrollInRealTime(name string, speed int, old bool) (*wire.PKIMessage, time.Duration, *scepDevice, func()) {
	d.t.Helper()
	d.app.Service.Workers.Hold = workerchan.AgentHold
	path, url := d.profile(d.body("Laptops", "one_time"))
	secret, device := d.challenge(path, name), newSCEPDevice(d.world, url)
	certs := device.authority()
	ctx, cancel := context.WithCancel(d.ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		from, done := clock.Real().Elapsed(), time.Duration(0)
		for clock.Real().Sleep(ctx, 2*time.Millisecond) == nil {
			now := (clock.Real().Elapsed() - from) * time.Duration(speed)
			d.clk.Advance(now - done)
			done = now
		}
	})
	wg.Go(func() {
		for ctx.Err() == nil {
			if _, err := d.app.Engine.Tick(ctx); err != nil && ctx.Err() == nil {
				d.t.Error(err)
			}
			_ = d.clk.Sleep(ctx, 2*time.Second) // the interval in service
		}
	})
	wg.Go(func() {
		if err := d.agentLoop(ctx, d.clk, 2400*time.Millisecond, old).Run(ctx); err != nil && ctx.Err() == nil {
			d.t.Error(err)
		}
	})
	stop := sync.OnceFunc(func() { cancel(); wg.Wait() })
	d.t.Cleanup(stop)
	_ = d.clk.Sleep(ctx, 1500*time.Millisecond) // the agent is in its rhythm
	from := d.clk.Elapsed()
	status, reply := device.post(certs, wire.PKCSReq, device.key, secret, x509.CertificateRequest{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}})
	if status != 200 {
		d.t.Fatalf("PKIOperation = %d", status)
	}
	return reply, d.clk.Elapsed() - from, device, stop
}

// One request, one certificate, and the device has it with the first answer.
func TestSCEPADCSDeviceGetsItsCertificateInTheFirstAnswer(t *testing.T) {
	const name = "laptop.lab.example.test"
	d := newWaitingCA(t, "lab")
	versions := d.number(`SELECT count(*) FROM versions`)
	reply, took, device, stop := d.enrollInRealTime(name, 1, false)
	stop()
	t.Logf("the first answer took %s", took)
	if reply.PKIStatus != wire.SUCCESS || !device.key.PublicKey.Equal(reply.Certificate.PublicKey) {
		t.Fatalf("the first answer is %v after %s\n%s", reply.PKIStatus, took, d.jobs())
	}
	if n := d.number(`SELECT count(*) FROM versions`) - versions; n != 1 || d.number(`SELECT count(*) FROM scep_requests`) != 1 {
		t.Fatalf("%d certificates", n)
	}
	d.wantSubmissions(1)
}
