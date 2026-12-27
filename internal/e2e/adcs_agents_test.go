package e2e_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

type adcsAgent struct {
	id, name string
	peer     workerchan.Peer
	// permission is what the agent reports about itself. Empty is an old agent.
	permission string
}

// poll asks for work as this agent. An empty kind expects none.
func (a adcsAgent) poll(w *world, kind string) workerchan.Lease {
	w.t.Helper()
	l, err := w.app.Service.Workers.PollBinary(w.ctx, a.peer, adcsAgentRelease, "",
		workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true, ADCSPermission: a.permission})
	if err != nil || l.Operation.Kind != kind {
		w.t.Fatalf("%s: expected %q, got %q (%v)\n%s", a.name, kind, l.Operation.Kind, err, w.jobs())
	}
	return l
}

type adcsAgents struct {
	*world
	c            *client
	first, next  adcsAgent
	intermediate testCA
	settings     map[string]any
	profile      string
}

func newADCSAgents(t *testing.T, environment string) *adcsAgents {
	t.Helper()
	w, _, intermediate, peer, settings, d := newADCSWorld(t)
	second := pendingWorker(t, w, workerServer(t, w), "second.lab.test", "lab")
	activateWorker(t, w, second)
	c := w.admin()
	c.must(200, "POST", "/api/v1/hosts/"+second.ID+"/mode", map[string]string{"mode": "deliver"})
	other, err := w.app.Service.Workers.Authenticate(w.ctx, second.Peer.Leaf, second.Source)
	if err != nil {
		t.Fatal(err)
	}
	a := &adcsAgents{world: w, c: c, intermediate: intermediate, settings: settings,
		first: adcsAgent{id: d.ID, name: d.Name, peer: peer}, next: adcsAgent{id: second.ID, name: second.Name, peer: other}}
	a.next.poll(w, "")
	delete(settings, "hostId")
	settings["environment"], settings["hostIds"] = environment, []string{a.first.id, a.next.id}
	a.profile = id(w, c.must(201, "POST", adcsPath, settings))
	return a
}

func (a *adcsAgents) issue(name string) (path, job string) {
	a.t.Helper()
	path = createADCSCertificate(a.world, a.profile, name)
	return path, a.c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
}

// settle lets the issuer react a few times. The agents that still answer poll.
func (a *adcsAgents) settle(alive ...adcsAgent) {
	a.t.Helper()
	for range 4 {
		a.clk.Advance(30 * time.Second)
		for _, agent := range alive {
			agent.poll(a.world, "")
		}
		adcsTick(a.world)
	}
}

func (a *adcsAgents) finish(agent adcsAgent, l workerchan.Lease, id int32) {
	a.t.Helper()
	adcsIssueTestLeaf(a.world, agent.peer, l, a.intermediate, id, nil)
	a.clk.Advance(30 * time.Second)
	adcsTick(a.world)
}

func (a *adcsAgents) holder(path string) any {
	a.t.Helper()
	return a.c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)["hostId"]
}

func (a *adcsAgents) submissions(job string) (n int) {
	a.t.Helper()
	if err := a.app.DB.SQL().QueryRow(`SELECT count(*) FROM worker_operations WHERE job_id=? AND lease<>'' AND json_extract(operation,'$.kind')='submit_csr'`, job).Scan(&n); err != nil {
		a.t.Fatal(err)
	}
	return n
}

func TestADCSNextAgentTakesOver(t *testing.T) {
	refuse := func(result workerchan.EnrollmentResult) func(*adcsAgents) {
		return func(a *adcsAgents) {
			adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), result)
		}
	}
	for _, tt := range []struct {
		name string
		// fail runs after the request was offered to the first agent.
		fail func(*adcsAgents)
		code string
	}{
		{"offline", func(a *adcsAgents) { a.clk.Advance(workerchan.SilentAfter + time.Second); a.next.poll(a.world, "") }, cause.ADCSAgentOffline},
		{"online but busy", func(a *adcsAgents) {
			for range 6 {
				a.clk.Advance(time.Minute)
				adcsExec(a.world, `UPDATE worker_hosts SET last_seen_ms=? WHERE id=?`, a.clk.Now().UnixMilli(), a.first.id)
				a.next.poll(a.world, "")
			}
		}, cause.ADCSAgent},
		{"retired", func(a *adcsAgents) {
			a.c.must(204, "POST", "/api/v1/hosts/"+a.first.id+"/revoke", typedName(a.first.name))
		}, cause.HostRevoked},
		{"blocked", func(a *adcsAgents) {
			adcsExec(a.world, `UPDATE worker_hosts SET suspension_reason=? WHERE id=?`, cause.HostSuspended, a.first.id)
		}, cause.HostSuspended},
		{"read-only", func(a *adcsAgents) {
			a.c.must(200, "POST", "/api/v1/hosts/"+a.first.id+"/mode", map[string]string{"mode": "inspect"})
		}, cause.HostInspectOnly},
		{"never enabled", func(a *adcsAgents) {
			adcsExec(a.world, `UPDATE worker_hosts SET adcs_permission='off' WHERE id=?`, a.first.id)
		}, cause.ADCSPermissionOff},
		{"pair not allowed", refuse(workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_pair_not_allowed"}), "adcs_pair_not_allowed"},
		{"permission refused", refuse(workerchan.EnrollmentResult{State: "refused", Disposition: cause.ADCSPermissionOff}), cause.ADCSPermissionOff},
		{"client missing", refuse(workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_client_unavailable"}), "adcs_client_unavailable"},
		{"CA not reached", refuse(workerchan.EnrollmentResult{State: "not_submitted", Disposition: cause.ADCSRPCNotDispatched}), cause.ADCSRPCNotDispatched},
		{"lease not used", refuse(workerchan.EnrollmentResult{State: "not_submitted", Disposition: cause.ADCSLeaseNotUsed}), cause.ADCSLeaseNotUsed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := newADCSAgents(t, "lab")
			path, job := a.issue("takeover.svc.lab.test")
			adcsTick(a.world)
			csr := adcsSavedCSR(a.world, job)
			if a.holder(path) != a.first.id {
				t.Fatal("the request did not start with the first agent")
			}
			tt.fail(a)
			// The issuer looks at the offer, withdraws it, and offers it again.
			for range 3 {
				a.clk.Advance(35 * time.Second)
				adcsTick(a.world)
			}
			l := a.next.poll(a.world, workerchan.SubmitCSR)
			if !bytes.Equal(csr, l.Operation.Enrollment.CSR) || l.Operation.Enrollment.Poll == 0 {
				t.Fatal("the next agent must get the same request under a new call key")
			}
			var why string
			if err := a.app.DB.SQL().QueryRow(`SELECT json_extract(detail,'$.cause') FROM audit_log WHERE action='adcs.request_moved' AND object_id=?`, job).Scan(&why); err != nil || why != tt.code {
				t.Fatalf("the move is recorded with %q, want %q: %v", why, tt.code, err)
			}
			a.finish(a.next, l, 73)
			request := a.c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)
			if request["state"] != "issued" || request["hostId"] != a.next.id || request["hostName"] != a.next.name {
				t.Fatalf("the certificate does not show the agent that submitted: %v", request)
			}
		})
	}
}

// Whatever happens to the first agent after it may have called the CA, the
// second one never gets the request.
func TestADCSUncertainRequestStaysWithItsAgent(t *testing.T) {
	report := func(result workerchan.EnrollmentResult) func(*adcsAgents, workerchan.Lease) {
		return func(a *adcsAgents, l workerchan.Lease) { adcsReport(a.world, a.first.peer, l, result) }
	}
	for _, tt := range []struct {
		name  string
		after func(*adcsAgents, workerchan.Lease)
	}{
		{"no answer", func(*adcsAgents, workerchan.Lease) {}},
		{"server restart before the answer", func(a *adcsAgents, _ workerchan.Lease) { a.restart(); a.c = a.admin() }},
		{"pending", report(workerchan.EnrollmentResult{State: "pending", RequestID: 73})},
		{"unknown", report(workerchan.EnrollmentResult{State: "unknown"})},
		{"reply missing", report(workerchan.EnrollmentResult{State: "unknown", Disposition: cause.ADCSReplyMissing})},
		{"unusable report", func(a *adcsAgents, l workerchan.Lease) {
			if err := a.app.Service.Workers.Report(a.ctx, a.first.peer, workerchan.Report{ID: l.ID, Lease: l.Lease, Status: "failed"}); err != nil {
				a.t.Log(err)
			}
		}},
	} {
		for _, fate := range []string{"offline", "read-only", "suspended"} {
			t.Run(tt.name+", then "+fate, func(t *testing.T) {
				a := newADCSAgents(t, "lab")
				path, job := a.issue("uncertain.svc.lab.test")
				adcsTick(a.world)
				l := a.first.poll(a.world, workerchan.SubmitCSR)
				tt.after(a, l)
				switch fate {
				case "read-only":
					a.c.must(200, "POST", "/api/v1/hosts/"+a.first.id+"/mode", map[string]string{"mode": "inspect"})
				case "suspended":
					adcsExec(a.world, `UPDATE worker_hosts SET suspension_reason=? WHERE id=?`, cause.HostSuspended, a.first.id)
				}
				a.clk.Advance(workerchan.LeaseDuration + workerchan.SilentAfter)
				for range 6 {
					a.settle(a.next)
				}
				if a.holder(path) != a.first.id || a.submissions(job) != 1 {
					t.Fatalf("an uncertain request left its agent: holder %v, %d submissions", a.holder(path), a.submissions(job))
				}
				if fate != "offline" {
					return
				}
				// The answer comes later, from the agent that has the receipt.
				read := a.first.poll(a.world, workerchan.RetrieveRequest)
				csr, err := x509.ParseCertificateRequest(adcsSavedCSR(a.world, job))
				if err != nil {
					t.Fatal(err)
				}
				leaf := signTestCertificate(t, adcsLeafTemplate(a.world, csr), a.intermediate.cert, a.intermediate.key, csr.PublicKey)
				adcsReport(a.world, a.first.peer, read, workerchan.EnrollmentResult{State: "issued", RequestID: 73, Leaf: leaf.Raw, Chain: [][]byte{a.intermediate.cert.Raw}})
				a.settle(a.next)
				if v := a.c.must(200, "GET", path, nil)["currentVersion"]; v != float64(1) || a.submissions(job) != 1 {
					t.Fatalf("the read-back did not complete the request: version %v", v)
				}
			})
		}
	}
}

// A revoked computer never answers again. A request with a known ID is then read
// back through another agent. Without an ID nothing moves until a person decides.
func TestADCSRequestOfARevokedAgent(t *testing.T) {
	revoke := func(a *adcsAgents) {
		a.c.must(204, "POST", "/api/v1/hosts/"+a.first.id+"/revoke", typedName(a.first.name))
	}
	issued := func(a *adcsAgents, path, job string, read workerchan.Lease) {
		a.t.Helper()
		csr, err := x509.ParseCertificateRequest(adcsSavedCSR(a.world, job))
		if err != nil {
			a.t.Fatal(err)
		}
		leaf := signTestCertificate(a.t, adcsLeafTemplate(a.world, csr), a.intermediate.cert, a.intermediate.key, csr.PublicKey)
		adcsReport(a.world, a.next.peer, read, workerchan.EnrollmentResult{State: "issued", RequestID: 73, Leaf: leaf.Raw, Chain: [][]byte{a.intermediate.cert.Raw}})
		a.settle(a.next)
		if v := a.c.must(200, "GET", path, nil)["currentVersion"]; v != float64(1) || a.holder(path) != a.next.id {
			a.t.Fatalf("version %v, holder %v\n%s", v, a.holder(path), a.jobs())
		}
	}
	t.Run("pending at the CA", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		path, job := a.issue("pending.svc.lab.test")
		adcsTick(a.world)
		adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "pending", RequestID: 73})
		a.clk.Advance(time.Second)
		adcsTick(a.world)
		revoke(a)
		var read workerchan.Lease
		for range 30 {
			a.clk.Advance(time.Minute)
			adcsTick(a.world)
			l, err := a.app.Service.Workers.PollBinary(a.ctx, a.next.peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true})
			if err != nil {
				t.Fatal(err)
			}
			if l.ID != "" {
				read = l
				break
			}
		}
		if read.Operation.Kind != workerchan.RetrieveRequest || read.Operation.Enrollment.RequestID != 73 || a.submissions(job) != 1 {
			t.Fatalf("the other agent got %+v after %d submissions\n%s", read.Operation, a.submissions(job), a.jobs())
		}
		issued(a, path, job, read)
	})
	for _, decision := range []string{"read_back", "resubmit"} {
		t.Run("no answer, then "+decision, func(t *testing.T) {
			a := newADCSAgents(t, "lab")
			path, job := a.issue("lost.svc.lab.test")
			adcsTick(a.world)
			a.first.poll(a.world, workerchan.SubmitCSR)
			revoke(a)
			a.settle(a.next)
			a.clk.Advance(24 * time.Hour)
			a.next.poll(a.world, "")
			adcsTick(a.world)
			a.c = a.admin()
			if a.holder(path) != a.first.id || a.submissions(job) != 1 {
				t.Fatalf("an uncertain request moved by itself to %v", a.holder(path))
			}
			recovery, body, kind := "/api/v1/jobs/"+job+"/adcs-recovery", map[string]any{"decision": decision, "requestId": 73}, workerchan.RetrieveRequest
			if decision == "resubmit" {
				body, kind = map[string]any{"decision": decision}, workerchan.SubmitCSR
				a.c.must(403, "POST", recovery, body)
				objects := [][2]string{{"job", job}, {"certificate", strings.TrimPrefix(path, "/api/v1/certificates/")}, {"ca_profile", a.profile}}
				a.singleUse(a.c, approval.ActionADCSResubmit, append(slices.Clone(objects), [2]string{"worker_host", a.first.id})...)
				a.c.must(403, "POST", recovery, body) // the approval has to name the agent that gets the request
				a.singleUse(a.c, approval.ActionADCSResubmit, append(objects, [2]string{"worker_host", a.next.id})...)
			}
			a.c.must(202, "POST", recovery, body)
			adcsTick(a.world)
			issued(a, path, job, a.next.poll(a.world, kind))
		})
	}
}

// lose lets the first agent take the request and never answer. The issuer then
// gives up and asks a person.
func (a *adcsAgents) lose(job string) {
	a.t.Helper()
	adcsTick(a.world)
	a.first.poll(a.world, workerchan.SubmitCSR)
	for _, wait := range []time.Duration{workerchan.LeaseDuration + time.Second, 24 * time.Hour, time.Minute} {
		a.clk.Advance(wait)
		adcsTick(a.world)
	}
	a.c = a.admin()
	a.wantRequest(job, "unknown")
}

func (a *adcsAgents) wantRequest(job, want string) {
	a.t.Helper()
	var state string
	if err := a.app.DB.SQL().QueryRow(`SELECT state FROM adcs_requests WHERE job_id=?`, job).Scan(&state); err != nil || state != want {
		a.t.Fatalf("the request is %q, want %q (%v)\n%s", state, want, err, a.jobs())
	}
}

func (a *adcsAgents) approveResubmit(path, job string, agent adcsAgent) {
	a.t.Helper()
	a.singleUse(a.c, approval.ActionADCSResubmit, [2]string{"job", job}, [2]string{"certificate", strings.TrimPrefix(path, "/api/v1/certificates/")},
		[2]string{"ca_profile", a.profile}, [2]string{"worker_host", agent.id})
}

func (a *adcsAgents) revokeFirst() {
	a.t.Helper()
	a.c.must(204, "POST", "/api/v1/hosts/"+a.first.id+"/revoke", typedName(a.first.name))
}

// A resubmission must never be bound to an agent that is gone: the request
// would wait for ever and block every later order of the certificate.
func TestADCSResubmissionNeedsALivingAgent(t *testing.T) {
	resubmit := map[string]any{"decision": "resubmit"}
	recovery := func(job string) string { return "/api/v1/jobs/" + job + "/adcs-recovery" }
	refused := func(a *adcsAgents, path, job string) {
		a.t.Helper()
		a.approveResubmit(path, job, a.first)
		for url, body := range map[string]map[string]any{
			recovery(job):               resubmit,
			"/api/v1/approvals/preview": {"action": approval.ActionADCSResubmit, "jobId": job},
		} {
			if text, _ := a.c.must(409, "POST", url, body)["error"].(string); !strings.Contains(text, "was revoked") || !strings.Contains(text, "Add another agent to this CA first") {
				a.t.Fatalf("%s: %q", url, text)
			}
		}
		a.wantRequest(job, "unknown")
	}
	issued := func(a *adcsAgents, path, job string, submissions int) {
		a.t.Helper()
		adcsTick(a.world)
		a.finish(a.next, a.next.poll(a.world, workerchan.SubmitCSR), 74)
		if v := a.c.must(200, "GET", path, nil)["currentVersion"]; v != float64(1) || a.holder(path) != a.next.id || a.submissions(job) != submissions {
			a.t.Fatalf("version %v, holder %v, %d submissions\n%s", v, a.holder(path), a.submissions(job), a.jobs())
		}
	}
	edit := func(a *adcsAgents, ids ...string) {
		a.t.Helper()
		a.settings["hostIds"] = ids
		a.c.must(204, "PUT", "/api/v1/ca-profiles/"+a.profile+"/adcs", a.settings)
	}

	t.Run("revoked before the decision, the only agent", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		edit(a, a.first.id)
		path, job := a.issue("only.svc.lab.test")
		a.lose(job)
		a.revokeFirst()
		refused(a, path, job)
		a.next.poll(a.world, "")
		edit(a, a.first.id, a.next.id)
		a.approveResubmit(path, job, a.next)
		a.c.must(202, "POST", recovery(job), resubmit)
		issued(a, path, job, 2)
	})
	t.Run("revoked before the decision, the other agent offline", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		path, job := a.issue("offline.svc.lab.test")
		a.lose(job)
		a.revokeFirst()
		refused(a, path, job)
		a.next.poll(a.world, "")
		a.approveResubmit(path, job, a.next)
		a.c.must(202, "POST", recovery(job), resubmit)
		issued(a, path, job, 2)
	})
	for _, offered := range []bool{true, false} {
		name := "revoked after the decision, never offered"
		if offered {
			name = "revoked after the decision, offered and never leased"
		}
		t.Run(name, func(t *testing.T) {
			a := newADCSAgents(t, "lab")
			path, job := a.issue("later.svc.lab.test")
			a.lose(job)
			// The agent is only offline now. It may come back.
			agent, _ := a.c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": approval.ActionADCSResubmit, "jobId": job})["enrollmentAgent"].(map[string]any)
			if agent["name"] != a.first.name || agent["cause"] != cause.ADCSAgentOffline || agent["text"] == "" {
				t.Fatalf("the preview does not say that the agent is offline: %v", agent)
			}
			a.approveResubmit(path, job, a.first)
			a.c.must(202, "POST", recovery(job), resubmit)
			if offered {
				adcsTick(a.world)
			}
			a.wantRequest(job, "submitting")
			a.revokeFirst()
			a.settle(a.next)
			a.wantRequest(job, "unknown")
			if a.submissions(job) != 1 || a.holder(path) != a.first.id {
				t.Fatalf("the request moved by itself: holder %v, %d submissions", a.holder(path), a.submissions(job))
			}
			if j, err := a.app.Engine.Job(a.ctx, job); err != nil || j.State != engine.JobNeedsAttention || j.CauseCode != cause.ADCSUnknown {
				t.Fatalf("a person has to decide again: %+v, %v", j, err)
			}
			// The used approval named the revoked agent and pays for nothing else.
			a.c.must(403, "POST", recovery(job), resubmit)
			a.approveResubmit(path, job, a.next)
			a.c.must(202, "POST", recovery(job), resubmit)
			issued(a, path, job, 2)
		})
	}
	t.Run("revoked after the request stopped waiting", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		path, job := a.issue("parked.svc.lab.test")
		a.lose(job)
		a.approveResubmit(path, job, a.first)
		a.c.must(202, "POST", recovery(job), resubmit)
		adcsTick(a.world)
		a.clk.Advance(25 * time.Hour)
		adcsTick(a.world)
		a.c = a.admin()
		a.revokeFirst()
		if j, err := a.app.Engine.Job(a.ctx, job); err != nil || j.State != engine.JobNeedsAttention {
			t.Fatalf("the job still waits: %+v, %v", j, err)
		}
		a.wantRequest(job, "submitting")
		a.next.poll(a.world, "")
		a.c.must(202, "POST", "/api/v1/jobs/"+job+"/retry", nil)
		adcsTick(a.world)
		a.wantRequest(job, "unknown")
		a.approveResubmit(path, job, a.next)
		a.c.must(202, "POST", recovery(job), resubmit)
		issued(a, path, job, 2)
	})
	t.Run("revoked after the lease", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		path, job := a.issue("leased.svc.lab.test")
		a.lose(job)
		a.approveResubmit(path, job, a.first)
		a.c.must(202, "POST", recovery(job), resubmit)
		adcsTick(a.world)
		a.first.poll(a.world, workerchan.SubmitCSR)
		a.revokeFirst()
		a.settle(a.next)
		a.wantRequest(job, "unknown")
		var ended int
		if err := a.app.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='adcs.request_recovery' AND json_extract(detail,'$.decision')='resubmit_ended'`).Scan(&ended); err != nil || ended != 0 {
			t.Fatalf("a leased resubmission was treated as unused: %d, %v", ended, err)
		}
		if a.submissions(job) != 2 || a.holder(path) != a.first.id {
			t.Fatalf("the request moved by itself: holder %v, %d submissions", a.holder(path), a.submissions(job))
		}
		a.clk.Advance(20 * time.Minute)
		a.next.poll(a.world, "")
		adcsTick(a.world)
		a.c.must(403, "POST", recovery(job), resubmit) // only a new approval submits once more
	})
}

func TestADCSRefusalByEveryAgentEndsTheRequest(t *testing.T) {
	a := newADCSAgents(t, "lab")
	path, job := a.issue("refused.svc.lab.test")
	adcsTick(a.world)
	refused := workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_pair_not_allowed"}
	adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), refused)
	a.settle()
	adcsReport(a.world, a.next.peer, a.next.poll(a.world, workerchan.SubmitCSR), refused)
	a.settle(a.first, a.next)
	assertADCSTerminal(a.world, job, "adcs_pair_not_allowed")
	if state := a.c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)["state"]; state != "refused" {
		t.Fatalf("state %v", state)
	}
}

// A CA profile can still list a removed computer. The reason of the one that
// answered counts then, not that the other was removed.
func TestADCSRefusalDoesNotWaitForARemovedAgent(t *testing.T) {
	a := newADCSAgents(t, "lab")
	a.c.must(204, "POST", "/api/v1/hosts/"+a.next.id+"/revoke", typedName(a.next.name))
	path, job := a.issue("removed.svc.lab.test")
	adcsTick(a.world)
	adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_pair_not_allowed"})
	a.settle(a.first)
	assertADCSTerminal(a.world, job, "adcs_pair_not_allowed")
	if state := a.c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)["state"]; state != "refused" {
		t.Fatalf("state %v", state)
	}
}

// The other agent is removed only after the first one refused. The request then
// ends with the reason of the refusal. An agent that is only paused can still
// come back, so the request waits for it.
func TestADCSRefusalCountsAfterTheOtherAgentIsRemoved(t *testing.T) {
	refused := workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_pair_not_allowed"}
	for name, offered := range map[string]bool{"before it was asked": false, "after it was asked": true} {
		t.Run(name, func(t *testing.T) {
			a := newADCSAgents(t, "lab")
			path, job := a.issue("later.svc.lab.test")
			adcsTick(a.world)
			adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), refused)
			adcsTick(a.world)
			if offered {
				a.clk.Advance(30 * time.Second)
				adcsTick(a.world)
			}
			a.c.must(204, "POST", "/api/v1/hosts/"+a.next.id+"/revoke", typedName(a.next.name))
			a.settle(a.first)
			a.settle(a.first) // an offer that the removed agent did not take first has to run out
			assertADCSTerminal(a.world, job, "adcs_pair_not_allowed")
			if state := a.c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)["state"]; state != "refused" {
				t.Fatalf("state %v", state)
			}
		})
	}
	t.Run("only paused", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		_, job := a.issue("paused.svc.lab.test")
		adcsTick(a.world)
		adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), refused)
		adcsExec(a.world, `UPDATE worker_hosts SET suspension_reason=? WHERE id=?`, cause.HostSuspended, a.next.id)
		a.settle(a.first)
		if j, err := a.app.Engine.Job(a.ctx, job); err != nil || j.State == engine.JobFailed {
			t.Fatalf("the request ended although the other computer can come back: %+v, %v", j, err)
		}
	})
}

// Agents that could not reach the CA get another turn, a refusing one does not.
func TestADCSAgentsTakeTurns(t *testing.T) {
	a := newADCSAgents(t, "lab")
	_, job := a.issue("turns.svc.lab.test")
	adcsTick(a.world)
	unreachable := workerchan.EnrollmentResult{State: "not_submitted", Disposition: cause.ADCSRPCNotDispatched}
	adcsReport(a.world, a.first.peer, a.first.poll(a.world, workerchan.SubmitCSR), workerchan.EnrollmentResult{State: "refused", Disposition: "adcs_pair_not_allowed"})
	for range 3 {
		for range 6 {
			a.clk.Advance(time.Minute)
			a.first.poll(a.world, "")
			adcsTick(a.world)
		}
		adcsReport(a.world, a.next.peer, a.next.poll(a.world, workerchan.SubmitCSR), unreachable)
		a.clk.Advance(5 * time.Second)
		adcsTick(a.world)
	}
	if j, err := a.app.Engine.Job(a.ctx, job); err != nil || j.State != engine.JobQueued {
		t.Fatalf("the request should keep waiting: %+v, %v", j, err)
	}
}

func TestADCSAgentListRules(t *testing.T) {
	a := newADCSAgents(t, "lab")
	edit := "/api/v1/ca-profiles/" + a.profile + "/adcs"
	agents := func(ids ...string) map[string]any { a.settings["hostIds"] = ids; return a.settings }
	stranger := pendingWorker(t, a.world, workerServer(t, a.world), "third.lab.test", "lab")
	activateWorker(t, a.world, stranger)
	if _, status, err := stranger.Poll(a.ctx); status != 204 {
		t.Fatal(status, err)
	}
	a.c.must(200, "POST", "/api/v1/hosts/"+stranger.ID+"/mode", map[string]string{"mode": "deliver"})
	adcsExec(a.world, `UPDATE worker_hosts SET environment='staging' WHERE id=?`, stranger.ID)
	for name, ids := range map[string][]string{
		"none": {}, "twice": {a.first.id, a.first.id}, "unknown": {a.first.id, "wrk_none"}, "other environment": {a.first.id, stranger.ID},
		"too many": {"1", "2", "3", "4", "5", "6", "7", "8", "9"},
	} {
		if status, out := a.c.do("PUT", edit, agents(ids...), nil); status != http.StatusBadRequest {
			t.Errorf("%s: status %d %v", name, status, out)
		}
	}
	old := agents(a.first.id)
	delete(old, "hostIds")
	old["hostId"] = a.first.id
	a.c.must(409, "PUT", edit, old) // an old client must not drop the other agent
	delete(old, "hostId")

	path, _ := a.issue("list.svc.lab.test")
	adcsTick(a.world)
	refusal := a.c.must(409, "PUT", edit, agents(a.next.id))
	if message, _ := refusal["error"].(string); !strings.Contains(message, a.first.name) || !strings.Contains(message, "open certificate request") {
		t.Fatalf("the refusal does not say why: %v", refusal)
	}
	// The order may change while the request is open; it stays where it is.
	a.c.must(204, "PUT", edit, agents(a.next.id, a.first.id))
	if a.holder(path) != a.first.id {
		t.Fatal("a new order moved an offered request")
	}
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 73)
	a.c.must(204, "PUT", edit, agents(a.next.id))
	a.c.must(204, "POST", "/api/v1/hosts/"+a.next.id+"/revoke", typedName(a.next.name))
	a.c.must(409, "POST", "/api/v1/hosts/"+a.next.id+"/delete", nil)
	var shown map[string]any
	for _, p := range a.c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"].([]any) {
		if p := p.(map[string]any); p["id"] == a.profile {
			shown = p["adcs"].(map[string]any)["agents"].([]any)[0].(map[string]any)
		}
	}
	if shown["id"] != a.next.id || shown["cause"] != cause.HostRevoked || shown["text"] == "" {
		t.Fatalf("the CA does not show that its last agent cannot work: %v", shown)
	}
}

func TestADCSApprovalNamesEveryAgent(t *testing.T) {
	a := newADCSAgents(t, "production")
	edit := "/api/v1/ca-profiles/" + a.profile + "/adcs"
	one := func(ids ...string) { a.settings["hostIds"] = ids; a.c.must(204, "PUT", edit, a.settings) }
	one(a.first.id)
	path := createADCSCertificate(a.world, a.profile, "approved.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	object := [2]string{"certificate", certificate}
	// With one agent the approval looks as it always did.
	a.singleUse(a.c, approval.ActionIssue, object)
	job := a.c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(a.world)
	one(a.first.id, a.next.id)
	a.clk.Advance(workerchan.SilentAfter + time.Second)
	for range 3 {
		a.settle(a.next)
	}
	if a.holder(path) != a.first.id {
		t.Fatal("an agent that the approval does not name received the request")
	}
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 73)
	if a.submissions(job) != 1 {
		t.Fatal("more than one submission")
	}

	// From now on an approval has to name both.
	a.singleUse(a.c, approval.ActionForceRenew, object)
	a.c.must(403, "POST", path+"/force-renew", nil)
	preview := a.c.must(200, "POST", approvals+"/preview", map[string]any{"action": "force_renew", "certificateId": certificate})
	if raw := preview["named"].([]any); len(raw) != 3 {
		t.Fatalf("the preview must name the certificate and both agents: %v", raw)
	}
	a.singleUse(a.c, approval.ActionForceRenew, object, [2]string{"worker_host", a.first.id}, [2]string{"worker_host", a.next.id})
	a.clk.Advance(workerchan.SilentAfter + time.Second)
	a.next.poll(a.world, "")
	renewal := a.c.must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
	adcsTick(a.world)
	a.finish(a.next, a.next.poll(a.world, workerchan.SubmitCSR), 74)
	if a.holder(path) != a.next.id || a.submissions(renewal) != 1 {
		t.Fatal("the named agent did not take over")
	}
}

// renew moves to the renewal of the certificate and returns its job.
func (a *adcsAgents) renew(path string) string {
	a.t.Helper()
	due, err := time.Parse(time.RFC3339, a.c.must(200, "GET", path, nil)["renewalStartsAt"].(string))
	if err != nil {
		a.t.Fatal(err)
	}
	a.clk.Set(due)
	if _, err := a.step(); err != nil {
		a.t.Fatal(err)
	}
	a.c = a.admin()
	j, err := a.app.Engine.LatestJobOf(a.ctx, "issue", strings.TrimPrefix(path, "/api/v1/certificates/"))
	if err != nil || j.Params["action"] != approval.ActionRenew {
		a.t.Fatalf("no renewal: %+v, %v", j, err)
	}
	return j.ID
}

// A newer approval that names one more agent reaches a renewal that already
// waits for an agent which is offline.
func TestADCSNewerApprovalReachesAWaitingRenewal(t *testing.T) {
	a := newADCSAgents(t, "production")
	list := func(ids ...string) {
		a.settings["hostIds"] = ids
		a.c.must(204, "PUT", "/api/v1/ca-profiles/"+a.profile+"/adcs", a.settings)
	}
	list(a.first.id)
	path := createADCSCertificate(a.world, a.profile, "newer.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	a.singleUse(a.c, approval.ActionIssue, [2]string{"certificate", certificate})
	a.c.must(202, "POST", path+"/issue", nil)
	adcsTick(a.world)
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 73)
	grant := map[string]any{"kind": "standing", "certificateId": certificate, "bindingIds": []string{}, "actions": []string{"renew"}, "reason": "test"}
	a.approve(a.c, grant)
	list(a.first.id, a.next.id)
	job := a.renew(path)
	a.next.poll(a.world, "")
	a.settle(a.next)
	if a.holder(path) != a.first.id {
		t.Fatal("the renewal went to an agent the standing approval does not name")
	}
	delete(grant, "scopeHash")
	if ids := a.approve(a.c, grant)["enrollmentAgentIds"].([]any); len(ids) != 2 {
		t.Fatalf("the approval does not name both agents: %v", ids)
	}
	for range 3 {
		a.clk.Advance(35 * time.Second)
		adcsTick(a.world)
	}
	a.finish(a.next, a.next.poll(a.world, workerchan.SubmitCSR), 74)
	if v := a.c.must(200, "GET", path, nil)["currentVersion"]; v != float64(2) || a.holder(path) != a.next.id || a.submissions(job) != 1 {
		t.Fatalf("version %v, holder %v, %d submissions", v, a.holder(path), a.submissions(job))
	}
}

// A standing approval keeps renewing through the agents it names. It does not
// follow the CA to an agent that was added or exchanged later.
func TestADCSStandingApprovalDoesNotCoverAnAddedAgent(t *testing.T) {
	a := newADCSAgents(t, "production")
	edit := "/api/v1/ca-profiles/" + a.profile + "/adcs"
	list := func(ids ...string) { a.settings["hostIds"] = ids; a.c.must(204, "PUT", edit, a.settings) }
	list(a.first.id)
	path := createADCSCertificate(a.world, a.profile, "standing.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	a.singleUse(a.c, approval.ActionIssue, [2]string{"certificate", certificate})
	a.c.must(202, "POST", path+"/issue", nil)
	adcsTick(a.world)
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 73)
	grant := map[string]any{"kind": "standing", "certificateId": certificate, "bindingIds": []string{}, "actions": []string{"renew"}, "reason": "test"}
	hash := a.standingScopeHash(a.c, certificate)
	list(a.first.id, a.next.id)
	stale := map[string]any{"scopeHash": hash, "password": adminPassword}
	for k, v := range grant {
		stale[k] = v
	}
	if status, _ := a.c.do("POST", "/api/v1/approvals", stale, nil); status == 201 {
		t.Fatal("an approval was given for agents the approver did not see")
	}
	list(a.first.id)
	a.approve(a.c, grant)

	renew := func() string { t.Helper(); return a.renew(path) }
	list(a.next.id, a.first.id)
	renew()
	a.settle(a.next)
	if a.holder(path) != a.first.id {
		t.Fatal("the renewal went to an agent the standing approval does not name")
	}
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 74)

	list(a.next.id)
	job := renew()
	a.settle(a.first, a.next)
	j, err := a.app.Engine.Job(a.ctx, job)
	if err != nil || j.State != engine.JobNeedsAttention || j.CauseCode != cause.ApprovalMissing {
		t.Fatalf("without an approved agent the renewal must wait for an approval: %+v, %v", j, err)
	}
	preview := a.c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": certificate})
	names := preview["enrollmentAgents"].([]any)
	if len(names) != 1 || names[0].(map[string]any)["name"] != a.next.name {
		t.Fatalf("the preview does not show the agent: %v", names)
	}
	grant["scopeHash"] = nil
	given := a.approve(a.c, grant)
	if ids := given["enrollmentAgentIds"].([]any); !slices.Equal(ids, []any{a.next.id}) {
		t.Fatalf("the approval does not show its agents: %v", given)
	}
	if _, err := a.step(); err != nil {
		t.Fatal(err)
	}
	a.settle()
	a.finish(a.next, a.next.poll(a.world, workerchan.SubmitCSR), 75)
	if v := a.c.must(200, "GET", path, nil)["currentVersion"]; v != float64(3) {
		t.Fatalf("version %v", v)
	}
}

// A change of the names keeps the approval for the agent it names. Only a change
// of the CA brings other agents, and the review names them.
func TestADCSChangeKeepsTheApprovedAgents(t *testing.T) {
	a := newADCSAgents(t, "production")
	list := func(ids ...string) {
		a.settings["hostIds"] = ids
		a.c.must(204, "PUT", "/api/v1/ca-profiles/"+a.profile+"/adcs", a.settings)
	}
	list(a.first.id)
	path := createADCSCertificate(a.world, a.profile, "kept.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	a.singleUse(a.c, approval.ActionIssue, [2]string{"certificate", certificate})
	a.c.must(202, "POST", path+"/issue", nil)
	adcsTick(a.world)
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 73)
	a.approve(a.c, map[string]any{"kind": "standing", "certificateId": certificate, "bindingIds": []string{}, "actions": []string{"renew"}, "reason": "test"})
	list(a.first.id, a.next.id)

	change := func(draft map[string]any) map[string]any {
		t.Helper()
		plan := a.c.must(200, "POST", path+"/change/review", draft)
		a.c.must(202, "POST", path+"/change", map[string]any{"change": draft, "review": plan["review"], "ownPassword": adminPassword})
		return plan["approval"].(map[string]any)
	}
	agents := func() (ids []any) {
		t.Helper()
		if _, err := a.step(); err != nil {
			t.Fatal(err)
		}
		for _, g := range objects(a.c.must(200, "GET", approvals, nil)["approvals"]) {
			if g["kind"] == "standing" && g["state"] == "active" {
				named, _ := g["enrollmentAgentIds"].([]any)
				ids = append(append(ids, "approval"), named...)
			}
		}
		return ids
	}
	if kept := change(map[string]any{"caProfileId": a.profile, "names": []string{"kept.svc.lab.test", "more.svc.lab.test"}, "keyPolicy": "ecdsa-p256"}); kept["enrollmentAgents"] != nil {
		t.Fatalf("the CA stays, and the review names agents: %v", kept)
	}
	adcsTick(a.world)
	a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 74)
	// Without a name it covers the agent chosen with the CA alone.
	if got := agents(); !slices.Equal(got, []any{"approval"}) {
		t.Fatalf("the approval that was kept names %v, and the first one named nobody", got)
	}

	a.settings["name"], a.settings["hostIds"] = "Another CA", []string{a.next.id, a.first.id}
	other := id(a.world, a.c.must(201, "POST", adcsPath, a.settings))
	shown := change(map[string]any{"caProfileId": other, "names": []string{"kept.svc.lab.test"}, "keyPolicy": "ecdsa-p256"})["enrollmentAgents"].([]any)
	if len(shown) != 2 {
		t.Fatalf("the review does not name the agents of the other CA: %v", shown)
	}
	adcsTick(a.world)
	a.finish(a.next, a.next.poll(a.world, workerchan.SubmitCSR), 75)
	if got := agents(); len(got) != 3 {
		t.Fatalf("after the change of the CA the approval covers %v", got)
	}
}

// The names travel with the lease only, and only to an agent that knows them.
func TestADCSLeaseCarriesTheAllowedNames(t *testing.T) {
	for _, permission := range []string{"", workerchan.ADCSPermissionOn} {
		a := newADCSAgents(t, "lab")
		a.first.permission = permission
		a.issue("svc.lab.test")
		adcsTick(a.world)
		e := a.first.poll(a.world, workerchan.SubmitCSR).Operation.Enrollment
		want := []string(nil)
		if permission != "" {
			want = []string{"svc.lab.test"}
		}
		if !slices.Equal(e.AllowedNames, want) || len(e.AllowedSuffixes) != 0 {
			t.Fatalf("permission %q: names %v, suffixes %v", permission, e.AllowedNames, e.AllowedSuffixes)
		}
	}
}

func TestADCSDirectoryRead(t *testing.T) { exerciseADCSDirectory(t) }

func exerciseADCSDirectory(t *testing.T) *world {
	t.Helper()
	w, root, _, peer, _, d := newADCSWorld(t)
	c := w.admin()
	path := "/api/v1/hosts/" + d.ID + "/adcs-directory"
	if view := c.must(200, "GET", path, nil); view["supported"] != false {
		t.Fatalf("an old agent cannot read the directory: %v", view)
	}
	if message, _ := c.must(409, "POST", path, nil)["error"].(string); !strings.Contains(message, "enter the CA and template name") {
		t.Fatalf("the refusal does not offer typing: %q", message)
	}
	agent := adcsAgent{id: d.ID, name: d.Name, peer: peer, permission: workerchan.ADCSPermissionFile}
	agent.poll(w, "")
	// Reading needs neither Deliver mode nor the local permission.
	c.must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "inspect"})
	job := c.must(202, "POST", path, nil)["jobId"].(string)
	adcsTick(w)
	old := agent
	old.permission = ""
	old.poll(w, "") // the same computer after a downgrade gets no operation it cannot read
	l := agent.poll(w, workerchan.ADCSDirectory)
	raw, err := json.Marshal(workerchan.DirectoryResult{
		Certificates: [][]byte{root.cert.Raw},
		Authorities:  []workerchan.DirectoryCA{{Config: `ca.lab.test\Lab CA`, Name: "Lab CA", Certificates: []int{0}, Templates: []string{"VernimpLabTLS"}}},
		Templates: []workerchan.DirectoryTemplate{{Name: "VernimpLabTLS", DisplayName: "Lab <TLS>", NameFlags: 1, KeyUsage: 0xa0, MinKeySize: 2048,
			Usages: []string{"1.3.6.1.5.5.7.3.1"}, ValiditySeconds: 86400 * 365, RenewalSeconds: 86400 * 42, Enroll: "yes"}},
		LocalPairs: []workerchan.DirectoryPair{{CAConfig: `ca.lab.test\Lab CA`, Template: "VernimpLabTLS"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bad := workerchan.Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: bytes.Replace(raw, []byte("Lab CA"), []byte(`Lab\u202eCA`), 1)}
	if err := w.app.Service.Workers.Report(w.ctx, peer, bad); err == nil {
		t.Fatal("a name with formatting characters was accepted")
	}
	if err := w.app.Service.Workers.Report(w.ctx, peer, workerchan.Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: raw}); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(30 * time.Second)
	adcsTick(w)
	if j, err := w.app.Engine.Job(w.ctx, job); err != nil || j.State != engine.JobSucceeded {
		t.Fatalf("%+v, %v", j, err)
	}
	view := c.must(200, "GET", path, nil)
	ca := view["directory"].(map[string]any)["authorities"].([]any)[0].(map[string]any)
	template := ca["templates"].([]any)[0].(map[string]any)
	if view["supported"] != true || view["permission"] != "file" || view["jobId"] != job || ca["config"] != `ca.lab.test\Lab CA` || ca["rootsPem"] == "" ||
		template["displayName"] != "Lab <TLS>" || template["renewalDays"] != float64(42) || len(template["problems"].([]any)) != 0 {
		t.Fatalf("unexpected view: %v", view)
	}
	// The form learns the environment of the root before it saves the CA.
	if ca["environment"] != "lab" {
		t.Fatalf("the root is listed for the lab: %v", ca)
	}
	// The read is no inventory: the host page stays as it was.
	if inventory := c.must(200, "GET", "/api/v1/hosts/"+d.ID+"/inventory", nil); inventory["inventory"] != nil {
		t.Fatalf("the directory appears in the inventory: %v", inventory)
	}
	w.user("operator").must(403, "POST", path, nil)

	// A read that fails says why, and the earlier result stays.
	failed := c.must(202, "POST", path, nil)["jobId"].(string)
	adcsTick(w)
	l = agent.poll(w, workerchan.ADCSDirectory)
	if err := w.app.Service.Workers.Report(w.ctx, peer, workerchan.Report{ID: l.ID, Lease: l.Lease, Status: "failed", Result: json.RawMessage(`{"reason":"adcs_directory_unavailable"}`)}); err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(30 * time.Second)
	adcsTick(w)
	why := c.must(200, "GET", "/api/v1/jobs/"+failed, nil)
	if evidence, _ := why["cause"].(map[string]any)["evidence"].(map[string]any); why["state"] != "failed" || evidence["hostReason"] != "adcs_directory_unavailable" {
		t.Fatalf("the failed read gives no reason: %v", why)
	}
	if again := c.must(200, "GET", path, nil); again["jobId"] != job {
		t.Fatalf("a failed read replaced the earlier result: %v", again)
	}
	return w
}

// The root decides the environment of a CA. The refusal names it, so that the
// form can say so at the environment.
func TestADCSEnvironmentFollowsTheRoot(t *testing.T) {
	w, root, _, _, settings, _ := newADCSWorld(t)
	settings["environment"] = "lab"
	for environment, listed := range map[string]*[]string{"staging": &w.cfg.IssuingCAAnchors.Staging, "production": nil} {
		w.cfg.IssuingCAAnchors.Lab, w.cfg.IssuingCAAnchors.Staging = nil, nil
		if listed != nil {
			*listed = []string{pki.SPKIFingerprint(root.cert)}
		}
		w.restart()
		refused := w.admin().must(400, "POST", adcsPath, settings)
		why, _ := refused["cause"].(map[string]any)
		if evidence, _ := why["evidence"].(map[string]any); why["code"] != "ca_environment_required" || evidence["environment"] != environment ||
			!strings.Contains(refused["error"].(string), environment) {
			t.Fatalf("%s: %v", environment, refused)
		}
	}
	settings["environment"] = "production"
	w.admin().must(201, "POST", adcsPath, settings)
}

// Another tenant's agent answers like one that does not exist, in the CA form,
// next to an own agent, and when its directory is read.
func TestTenantADCSAgentsStayInTheirTenant(t *testing.T) {
	s, server := tenantHosts(t)
	alpha := cellLogin(t, s.a.API.Handler())
	beta := s.person("beta-admin", map[string]authz.Role{"beta": authz.Admin}, "beta")
	var ids []string
	for _, name := range []string{"one.example.test", "two.example.test"} {
		d := s.host(alpha, server, name, "lab")
		alpha.must(t, 200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
		ids = append(ids, d.ID)
	}
	root, _ := newTestCAChainAt(t, s.clk.Now(), 2)
	settings := func(hosts ...string) map[string]any {
		return map[string]any{"name": "Example AD CS", "hostIds": hosts, "environment": "production", "caConfig": "ca.example.test\\Example CA", "template": "ExampleTLS",
			"allowedNames": []string{"www.example.test"}, "allowedSuffixes": []string{}, "issuerRootsPem": string(pki.EncodeCertificatesPEM(root.cert)), "renewalDays": 10}
	}
	profile := alpha.must(t, 201, "POST", adcsPath, settings(ids...))["id"].(string)
	code, foreign := beta.status(t, "POST", adcsPath, settings(ids[0]))
	none, unknown := beta.status(t, "POST", adcsPath, settings(store.NewID("wkr")))
	if code != 400 || none != code || foreign != unknown {
		t.Fatalf("another tenant's agent answers %d %s, an unknown one %d %s", code, foreign, none, unknown)
	}
	for _, method := range []string{"GET", "POST"} {
		beta.must(t, 404, method, "/api/v1/hosts/"+ids[0]+"/adcs-directory", nil)
	}
	code, foreign = beta.status(t, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings(ids[0]))
	none, unknown = beta.status(t, "PUT", "/api/v1/ca-profiles/"+store.NewID("ca")+"/adcs", settings(ids[0]))
	if code < 400 || none != code || foreign != unknown {
		t.Fatalf("another tenant's CA answers %d %s, an unknown one %d %s", code, foreign, none, unknown)
	}
	if n := s.count(s.cell("beta"), `SELECT count(*) FROM adcs_profile_agents`); n != 0 {
		t.Fatalf("beta stored %d agents", n)
	}
	if n := s.count(s.cell("alpha"), `SELECT count(*) FROM adcs_profile_agents`); n != 2 {
		t.Fatalf("alpha stored %d agents", n)
	}
}
