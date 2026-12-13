package e2e_test

import (
	"bytes"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestADCSConfirmedFinalDispositionsAllowReplacement(t *testing.T) {
	for _, code := range []string{cause.ADCSCAError, cause.ADCSIssuedOutOfBand, cause.ADCSRevoked} {
		t.Run(code, func(t *testing.T) {
			w := newWorld(t)
			_, _, peer, settings, _ := adcsFixture(w)
			c := w.admin()
			production := code == cause.ADCSCAError
			if production {
				settings["environment"] = "production"
			}
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "final.svc.lab.test")
			certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
			if production {
				w.singleUse(c, approval.ActionIssue, [2]string{"certificate", certificate})
			}
			job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			first := adcsLease(w, peer, workerchan.SubmitCSR)
			var keyID string
			if err := w.app.DB.SQL().QueryRow("SELECT key_secret_id FROM adcs_requests WHERE job_id=?", job).Scan(&keyID); err != nil || keyID == "" {
				t.Fatalf("read request key reference: %v", err)
			}
			adcsReport(w, peer, first, workerchan.EnrollmentResult{State: "pending", RequestID: 73})
			w.clk.Advance(5 * time.Second)
			adcsTick(w)
			w.clk.Advance(2 * time.Minute)
			read := adcsLease(w, peer, workerchan.RetrieveRequest)
			adcsReport(w, peer, read, workerchan.EnrollmentResult{State: "parked", RequestID: 73, Disposition: code})
			w.clk.Advance(5 * time.Second)
			adcsTick(w)

			assertADCSTerminal(w, job, code)
			if code == cause.ADCSCAError || code == cause.ADCSRevoked {
				var retained string
				if err := w.app.DB.SQL().QueryRow(`SELECT s.id FROM adcs_requests r JOIN secrets s ON s.id=r.key_secret_id
					WHERE r.job_id=?`, job).Scan(&retained); err != nil || retained != keyID {
					t.Fatalf("confirmed %s discarded the request key: %v", code, err)
				}
			}
			status := c.must(200, "GET", path, nil)["adcsRequest"].(map[string]any)
			if status["state"] != "failed" || status["requestId"] != float64(73) || status["canRecover"] == true {
				t.Fatalf("unexpected terminal request status: %v", status)
			}
			c.must(409, "POST", "/api/v1/jobs/"+job+"/retry", nil)
			c.must(409, "POST", "/api/v1/jobs/"+job+"/adcs-recovery", map[string]string{"decision": "resubmit"})
			c.must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
			action := "/force-renew"
			if production {
				c.must(403, "POST", path+action, nil)
				w.singleUse(c, approval.ActionForceRenew, [2]string{"certificate", certificate})
			} else if code == cause.ADCSRevoked {
				action = "/issue"
			}
			c.must(202, "POST", path+action, nil)
			assertADCSNewKey(t, first, adcsLease(w, peer, workerchan.SubmitCSR))
		})
	}
}

func TestADCSClientAuthFailureUnlocksProfileAndStartsFreshRequest(t *testing.T) {
	w := newWorld(t)
	_, intermediate, peer, settings, _ := adcsFixture(w)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "client-usage.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	first := adcsLease(w, peer, workerchan.SubmitCSR)
	adcsIssueTestLeaf(w, peer, first, intermediate, 73, enableADCSClientAuth)
	assertADCSTerminal(w, job, cause.ADCSInvalidCertificate)
	c.must(409, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	nextJob := c.must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
	second := adcsLease(w, peer, workerchan.SubmitCSR)
	assertADCSNewKey(t, first, second)
	adcsIssueTestLeaf(w, peer, second, intermediate, 74, enableADCSClientAuth)
	assertADCSTerminal(w, nextJob, cause.ADCSInvalidCertificate)

	var count int
	var message string
	if err := w.app.DB.SQL().QueryRow(`SELECT count(*),max(message) FROM alerts WHERE object_type='certificate'
		AND object_id=? AND condition=? AND state='open'`, certificate, cause.ADCSInvalidCertificate).Scan(&count, &message); err != nil ||
		count != 1 || !strings.Contains(message, "Allow client authentication") || !strings.Contains(message, "template") {
		t.Fatalf("expected one actionable alert, got %d %q: %v", count, message, err)
	}
	settings["allowClientAuth"] = true
	c.must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
	c.must(202, "POST", path+"/force-renew", nil)
	third := adcsLease(w, peer, workerchan.SubmitCSR)
	assertADCSNewKey(t, second, third)
	adcsIssueTestLeaf(w, peer, third, intermediate, 75, enableADCSClientAuth)
	if got := c.must(200, "GET", path, nil)["currentVersion"]; got != float64(1) {
		t.Fatalf("expected the new request to succeed after the profile edit, got version %v", got)
	}
	if err := w.app.DB.SQL().QueryRow("SELECT count(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'",
		certificate, cause.ADCSInvalidCertificate).Scan(&count); err != nil || count != 0 {
		t.Fatalf("successful replacement left the old alert open: %d, %v", count, err)
	}
}

func TestADCSScheduledRenewalStartsNewRequestAfterConfirmedFailure(t *testing.T) {
	w := newWorld(t)
	_, intermediate, peer, settings, _ := adcsFixture(w)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "renew-terminal.svc.lab.test")
	c.must(202, "POST", path+"/issue", nil)
	initial := adcsLease(w, peer, workerchan.SubmitCSR)
	adcsIssueTestLeaf(w, peer, initial, intermediate, 73, nil)
	due, err := time.Parse(time.RFC3339, c.must(200, "GET", path, nil)["renewalStartsAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Set(due)
	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	first := adcsLease(w, peer, workerchan.SubmitCSR)
	adcsIssueTestLeaf(w, peer, first, intermediate, 74, enableADCSClientAuth)
	assertADCSTerminal(w, first.Operation.Enrollment.Intent, cause.ADCSInvalidCertificate)
	settings["allowClientAuth"] = true
	w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
	w.clk.Advance(48 * time.Hour)
	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	next := adcsLease(w, peer, workerchan.SubmitCSR)
	assertADCSNewKey(t, first, next)
	if j, err := w.app.Engine.Job(w.ctx, next.Operation.Enrollment.Intent); err != nil || j.Params["action"] != approval.ActionRenew {
		t.Fatalf("expected a fresh scheduled renewal, got %+v: %v", j, err)
	}
}

func TestADCSRecoveryUsesProductionRetryWindow(t *testing.T) {
	for _, decision := range []string{"read_back", "resubmit"} {
		t.Run(decision, func(t *testing.T) {
			w := newWorld(t)
			_, _, peer, settings, d := adcsFixture(w)
			c := w.admin()
			settings["environment"] = "production"
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "retry-window.svc.lab.test")
			certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
			w.singleUse(c, approval.ActionIssue, [2]string{"certificate", certificate})
			job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			adcsLease(w, peer, workerchan.SubmitCSR)
			adcsParkLostSubmit(w, 30*time.Hour)
			c = w.admin()
			endpoint := "/api/v1/jobs/" + job + "/adcs-recovery"
			input := map[string]any{"decision": decision}
			kind := workerchan.SubmitCSR
			if decision == "read_back" {
				input["requestId"] = 73
				kind = workerchan.RetrieveRequest
			} else {
				adcsApproveResubmit(w, c, job, certificate, profile, d.ID)
			}
			c.must(403, "POST", endpoint, input)
			grant := w.singleUse(c, approval.ActionRetry, [2]string{"job", job})["id"].(string)
			c.must(202, "POST", endpoint, input)
			adcsLease(w, peer, kind)
			if j, err := w.app.Engine.Job(w.ctx, job); err != nil || j.ApprovalID != grant {
				t.Fatalf("recovery did not use the fresh retry approval: %+v, %v", j, err)
			}
		})
	}
}

func TestADCSUnknownOfferWithoutLeaseReadsBack(t *testing.T) {
	w := newWorld(t)
	_, _, peer, settings, _ := adcsFixture(w)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "unknown-offer.svc.lab.test")
	job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(w)
	// A restored snapshot can mark an offered operation unknown after taking
	// the snapshot before the original instance recorded its lease.
	adcsExec(w, "UPDATE worker_operations SET state='unknown' WHERE job_id=? AND state='offered' AND lease=''", job)
	w.clk.Advance(5 * time.Second)
	adcsTick(w)
	w.clk.Advance(2 * time.Minute)
	adcsLease(w, peer, workerchan.RetrieveRequest)
}

func TestADCSLeaseRechecksResubmitApprovalAndOperation(t *testing.T) {
	for _, changed := range []string{"approval action", "approval objects", "operation flag"} {
		t.Run(changed, func(t *testing.T) {
			w := newWorld(t)
			_, _, peer, settings, d := adcsFixture(w)
			c := w.admin()
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "lease-recheck.svc.lab.test")
			certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
			job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			adcsLease(w, peer, workerchan.SubmitCSR)
			adcsParkLostSubmit(w, 24*time.Hour)
			c = w.admin()
			grant := adcsApproveResubmit(w, c, job, certificate, profile, d.ID)
			c.must(202, "POST", "/api/v1/jobs/"+job+"/adcs-recovery", map[string]string{"decision": "resubmit"})
			adcsTick(w)
			// Start at a valid offer and change only one authorization fact
			// before polling. SQL lets the test exercise the lease boundary.
			var offer string
			if err := w.app.DB.SQL().QueryRow(`SELECT id FROM worker_operations WHERE job_id=? AND state='offered'`, job).Scan(&offer); err != nil {
				t.Fatal(err)
			}
			switch changed {
			case "approval action":
				adcsExec(w, "UPDATE approvals SET action=? WHERE id=?", approval.ActionIssue, grant)
			case "approval objects":
				adcsExec(w, "UPDATE approvals SET objects='[]' WHERE id=?", grant)
			case "operation flag":
				adcsExec(w, "UPDATE worker_operations SET operation=json_remove(operation,'$.enrollment.resubmit') WHERE id=?", offer)
			}
			l, err := w.app.Service.Workers.PollBinary(w.ctx, peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true})
			if err != nil || l.ID != "" {
				t.Fatalf("lease did not refuse the altered %s: %v, %v", changed, l.ID, err)
			}
		})
	}
}

func TestADCSSpentResubmitApprovalCannotAuthorizeAnotherSubmit(t *testing.T) {
	w := newWorld(t)
	_, _, peer, settings, d := adcsFixture(w)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "single-resubmit.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsLease(w, peer, workerchan.SubmitCSR)
	adcsParkLostSubmit(w, 24*time.Hour)
	c = w.admin()
	adcsApproveResubmit(w, c, job, certificate, profile, d.ID)
	recovery := "/api/v1/jobs/" + job + "/adcs-recovery"
	request := map[string]string{"decision": "resubmit"}
	c.must(202, "POST", recovery, request)
	adcsLease(w, peer, workerchan.SubmitCSR)
	adcsParkLostSubmit(w, 24*time.Hour)
	c = w.admin()
	c.must(403, "POST", recovery, request)
	adcsApproveResubmit(w, c, job, certificate, profile, d.ID)
	c.must(202, "POST", recovery, request)
}

func adcsParkLostSubmit(w *world, wait time.Duration) {
	w.t.Helper()
	w.clk.Advance(workerchan.LeaseDuration + time.Second)
	adcsTick(w)
	w.clk.Advance(wait)
	adcsTick(w)
}

func adcsApproveResubmit(w *world, c *client, job, certificate, profile, host string) string {
	w.t.Helper()
	return w.singleUse(c, approval.ActionADCSResubmit, [2]string{"job", job}, [2]string{"certificate", certificate},
		[2]string{"ca_profile", profile}, [2]string{"worker_host", host})["id"].(string)
}

func adcsIssueTestLeaf(w *world, peer workerchan.Peer, l workerchan.Lease, ca testCA, id int32, change func(*x509.Certificate)) {
	w.t.Helper()
	csr, err := x509.ParseCertificateRequest(l.Operation.Enrollment.CSR)
	if err != nil {
		w.t.Fatal(err)
	}
	template := adcsLeafTemplate(w, csr)
	if change != nil {
		change(template)
	}
	leaf := signTestCertificate(w.t, template, ca.cert, ca.key, csr.PublicKey)
	adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "issued", RequestID: id, Leaf: leaf.Raw, Chain: [][]byte{ca.cert.Raw}})
	w.clk.Advance(5 * time.Second)
	adcsTick(w)
}

func enableADCSClientAuth(template *x509.Certificate) {
	template.ExtKeyUsage = append(template.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
}

func assertADCSTerminal(w *world, job, code string) {
	w.t.Helper()
	j, err := w.app.Engine.Job(w.ctx, job)
	if err != nil || j.State != engine.JobFailed || j.CauseCode != code {
		w.t.Fatalf("expected terminal %s, got %+v: %v", code, j, err)
	}
	var step string
	if err := w.app.DB.SQL().QueryRow("SELECT state FROM steps WHERE job_id=? AND name='enroll_csr'", job).Scan(&step); err != nil || step != engine.StepFailed {
		w.t.Fatalf("expected failed_terminal step, got %q: %v", step, err)
	}
}

func assertADCSNewKey(t *testing.T, previous, next workerchan.Lease) {
	t.Helper()
	a, err := x509.ParseCertificateRequest(previous.Operation.Enrollment.CSR)
	if err != nil {
		t.Fatal(err)
	}
	b, err := x509.ParseCertificateRequest(next.Operation.Enrollment.CSR)
	if err != nil {
		t.Fatal(err)
	}
	if next.Operation.Enrollment.Intent == previous.Operation.Enrollment.Intent || bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo) {
		t.Fatal("replacement reused the terminal request or its private key")
	}
}
