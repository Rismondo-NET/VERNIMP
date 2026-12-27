package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestADCSScheduledRenewalStopsAfterCAIssuedUnusableCertificate(t *testing.T) {
	for _, code := range []string{cause.ADCSInvalidCertificate, cause.ADCSIssuedOutOfBand} {
		t.Run(code, func(t *testing.T) {
			w, _, intermediate, peer, settings, _ := newADCSWorld(t)
			c := w.admin()
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "repeat.svc.lab.test")
			certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
			c.must(202, "POST", path+"/issue", nil)
			adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
			advanceToADCSRenewal(w, c, path)
			first := adcsLease(w, peer, workerchan.SubmitCSR)
			job := first.Operation.Enrollment.Intent
			var key string
			if err := w.app.DB.SQL().QueryRow("SELECT key_secret_id FROM adcs_requests WHERE job_id=?", job).Scan(&key); err != nil || key == "" {
				t.Fatalf("read request key reference: %v", err)
			}
			// A prior unresolved episode used the generic issuance alert.
			if err := w.app.Service.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "certificate", certificate, "issuance_failed", "Waiting for AD CS."); err != nil {
				t.Fatal(err)
			}
			reportFailure := func(l workerchan.Lease, requestID int32) {
				if code == cause.ADCSInvalidCertificate {
					adcsIssueTestLeaf(w, peer, l, intermediate, requestID, enableADCSClientAuth)
				} else {
					reportADCSDisposition(w, peer, l, requestID, code)
				}
				assertADCSTerminal(w, l.Operation.Enrollment.Intent, code)
			}
			reportFailure(first, 74)
			// Re-saving identical enrollment settings must not clear the stop.
			w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
			submits := 1
			for range 12 {
				w.clk.Advance(13 * time.Hour)
				scheduleAndTickADCS(w)
				l, err := w.app.Service.Workers.PollBinary(w.ctx, peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true})
				if err != nil {
					t.Fatal(err)
				}
				if l.ID != "" {
					if l.Operation.Kind != workerchan.SubmitCSR {
						t.Fatalf("unexpected worker operation: %s", l.Operation.Kind)
					}
					reportFailure(l, int32(74+submits))
					submits++
				}
			}
			if submits != 1 {
				t.Fatalf("CA received %d renewal submissions with unchanged enrollment settings, want 1", submits)
			}
			assertADCSFailureAlert(w, certificate, code, "request 74", "still valid", "Revoke")
			var count int
			if err := w.app.DB.SQL().QueryRow("SELECT count(*) FROM secrets WHERE id=?", key).Scan(&count); err != nil || count != 0 {
				t.Fatalf("rejected key remained in the keystore: count=%d, %v", count, err)
			}
			if err := w.app.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log
				WHERE action='adcs.key_deleted' AND object_type='certificate' AND object_id=?
				AND json_extract(detail,'$.request_id')=74`, certificate).Scan(&count); err != nil || count != 1 {
				t.Fatalf("expected one deletion audit event for the CA request: count=%d, %v", count, err)
			}
			// A forced request after a real edit must pause the new revision
			// too if the CA issues another unusable certificate.
			settings["allowedNames"] = []string{"other.svc.lab.test"}
			w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
			w.admin().must(202, "POST", path+"/force-renew", nil)
			forced := adcsLease(w, peer, workerchan.SubmitCSR)
			assertADCSNewKey(t, first, forced)
			reportFailure(forced, 75)
			w.clk.Advance(13 * time.Hour)
			scheduleAndTickADCS(w)
			l, err := w.app.Service.Workers.PollBinary(w.ctx, peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true})
			if err != nil || l.ID != "" {
				t.Fatalf("failed forced renewal reopened automatic enrollment: %s %v", l.ID, err)
			}
		})
	}
}

func TestADCSExhaustedFailureKeepsOneAlertAndAllowsProfileEdit(t *testing.T) {
	w, _, intermediate, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "exhausted.svc.lab.test")
	certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
	w.setRenewalPolicy(1, 120)
	c.must(202, "POST", path+"/issue", nil)
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
	advanceToADCSRenewal(w, c, path)
	l := adcsLease(w, peer, workerchan.SubmitCSR)
	reportADCSDisposition(w, peer, l, 74, cause.ADCSCAError)
	assertADCSTerminal(w, l.Operation.Enrollment.Intent, cause.ADCSCAError)
	w.clk.Advance(13 * time.Hour)
	scheduleAndTickADCS(w)
	scheduleAndTickADCS(w)
	j, err := w.app.Engine.Job(w.ctx, l.Operation.Enrollment.Intent)
	if err != nil || j.State != engine.JobNeedsAttention {
		t.Fatalf("expected exhausted job to be parked: %+v %v", j, err)
	}
	w.admin().must(204, "PUT", "/api/v1/ca-profiles/"+profile+"/adcs", settings)
	assertADCSFailureAlert(w, certificate, cause.ADCSCAError, "Attempts so far: 1.", "74")
}

func TestADCSScheduledRenewalResumesAfterTrustAnchorEdit(t *testing.T) {
	w, originalRoot, intermediate, peer, settings, _ := newADCSWorld(t)
	newRoot, newIntermediate := newTestCAChain(w, 2)
	w.cfg.IssuingCAAnchors.Lab = append(w.cfg.IssuingCAAnchors.Lab, pki.SPKIFingerprint(newRoot.cert))
	w.restart()
	w.setRenewalPolicy(5, 120)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	path := createADCSCertificate(w, profile, "rotate-root.svc.lab.test")
	c.must(202, "POST", path+"/issue", nil)
	adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
	advanceToADCSRenewal(w, c, path)
	rejected := adcsLease(w, peer, workerchan.SubmitCSR)
	adcsIssueTestLeaf(w, peer, rejected, newIntermediate, 74, nil)
	assertADCSTerminal(w, rejected.Operation.Enrollment.Intent, cause.ADCSInvalidCertificate)
	job, err := w.app.Engine.Job(w.ctx, rejected.Operation.Enrollment.Intent)
	if err != nil || !strings.Contains(job.LastError, "no valid path to a configured root") {
		t.Fatalf("expected trust verification to reject the certificate: %q, %v", job.LastError, err)
	}

	profilePath := "/api/v1/ca-profiles/" + profile + "/adcs"
	revision := func() int {
		t.Helper()
		var current int
		if err := w.app.DB.SQL().QueryRow("SELECT enrollment_revision FROM adcs_profiles WHERE ca_profile_id=?", profile).Scan(&current); err != nil {
			t.Fatal(err)
		}
		return current
	}
	before := revision()
	settings["issuerRootsPem"] = strings.ReplaceAll(settings["issuerRootsPem"].(string), "\n", "\r\n")
	w.admin().must(204, "PUT", profilePath, settings)
	if got := revision(); got != before {
		t.Fatalf("equivalent PEM changed enrollment revision from %d to %d", before, got)
	}
	w.clk.Advance(3 * time.Hour)
	scheduleAndTickADCS(w)
	l, err := w.app.Service.Workers.PollBinary(w.ctx, peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true})
	if err != nil || l.ID != "" {
		t.Fatalf("equivalent PEM changed enrollment: %s %v", l.ID, err)
	}
	settings["issuerRootsPem"] = string(pki.EncodeCertificatesPEM(originalRoot.cert, newRoot.cert))
	w.admin().must(204, "PUT", profilePath, settings)
	if got := revision(); got != before+1 {
		t.Fatalf("changed anchors did not advance enrollment revision from %d: got %d", before, got)
	}
	scheduleAndTickADCS(w)
	next := adcsLease(w, peer, workerchan.SubmitCSR)
	assertADCSNewKey(t, rejected, next)
	adcsIssueTestLeaf(w, peer, next, newIntermediate, 75, nil)
	if got := w.admin().must(200, "GET", path, nil)["currentVersion"]; got != float64(2) {
		t.Fatalf("expected renewal with the newly trusted chain, got version %v", got)
	}
}

func advanceToADCSRenewal(w *world, c *client, path string) {
	w.t.Helper()
	due, err := time.Parse(time.RFC3339, c.must(200, "GET", path, nil)["renewalStartsAt"].(string))
	if err != nil {
		w.t.Fatal(err)
	}
	w.clk.Set(due)
	scheduleAndTickADCS(w)
}

func scheduleAndTickADCS(w *world) {
	w.t.Helper()
	if _, err := w.step(); err != nil {
		w.t.Fatal(err)
	}
}

func reportADCSDisposition(w *world, peer workerchan.Peer, l workerchan.Lease, id int32, code string) {
	w.t.Helper()
	adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "parked", RequestID: id, Disposition: code})
	w.clk.Advance(5 * time.Second)
	adcsTick(w)
}

func assertADCSFailureAlert(w *world, certificate, code string, details ...string) {
	w.t.Helper()
	db := w.app.DB.SQL()
	var count int
	var message string
	if err := db.QueryRow(`SELECT count(*) FROM alerts WHERE object_id=? AND state='open'
		AND (condition LIKE 'adcs_%' OR condition='issuance_failed')`, certificate).Scan(&count); err != nil || count != 1 {
		w.t.Fatalf("expected one open certificate alert, got %d: %v", count, err)
	}
	if err := db.QueryRow(`SELECT message FROM alerts WHERE object_id=? AND condition=? AND state='open'`, certificate, code).Scan(&message); err != nil {
		w.t.Fatal(err)
	}
	for _, detail := range details {
		if !strings.Contains(message, detail) {
			w.t.Errorf("alert %q lacks %q", message, detail)
		}
	}
}

// A request whose outcome at the CA is open belongs to a person. The attempt
// limit does not turn it into a confirmed failure that is tried again.
func TestADCSUnresolvedRequestIsNeverQueuedAgainAtTheAttemptLimit(t *testing.T) {
	for _, tt := range []struct {
		name, code, state string
		report            workerchan.EnrollmentResult
	}{
		{"CA error without a request ID", cause.ADCSCAError, "parked", workerchan.EnrollmentResult{State: "parked", Disposition: cause.ADCSCAError}},
		{"revoked without a request ID", cause.ADCSRevoked, "parked", workerchan.EnrollmentResult{State: "parked", Disposition: cause.ADCSRevoked}},
		{"issued without a request ID", cause.ADCSIssuedOutOfBand, "parked", workerchan.EnrollmentResult{State: "parked", Disposition: cause.ADCSIssuedOutOfBand}},
		{"refused read-back", "adcs_pair_not_allowed", "pending", workerchan.EnrollmentResult{State: "refused", RequestID: 74, Disposition: "adcs_pair_not_allowed"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w, _, intermediate, peer, settings, _ := newADCSWorld(t)
			c := w.admin()
			profile := id(w, c.must(201, "POST", adcsPath, settings))
			path := createADCSCertificate(w, profile, "unresolved.svc.lab.test")
			certificate := strings.TrimPrefix(path, "/api/v1/certificates/")
			w.setRenewalPolicy(1, 120)
			c.must(202, "POST", path+"/issue", nil)
			adcsIssueTestLeaf(w, peer, adcsLease(w, peer, workerchan.SubmitCSR), intermediate, 73, nil)
			advanceToADCSRenewal(w, c, path)
			l := adcsLease(w, peer, workerchan.SubmitCSR)
			job := l.Operation.Enrollment.Intent
			if tt.report.State == "refused" {
				adcsReport(w, peer, l, workerchan.EnrollmentResult{State: "pending", RequestID: 74})
				w.clk.Advance(5 * time.Second)
				adcsTick(w)
				w.clk.Advance(2 * time.Minute)
				l = adcsLease(w, peer, workerchan.RetrieveRequest)
			}
			adcsReport(w, peer, l, tt.report)
			w.clk.Advance(5 * time.Second)
			adcsTick(w)
			before, err := w.app.Engine.Job(w.ctx, job)
			if err != nil || before.State != engine.JobNeedsAttention || before.CauseCode != tt.code {
				t.Fatalf("request is not parked: %+v, %v", before, err)
			}
			var deadline int64
			if err := w.app.DB.SQL().QueryRow("SELECT deadline_ms FROM adcs_requests WHERE job_id=?", job).Scan(&deadline); err != nil {
				t.Fatal(err)
			}
			for range 6 {
				w.clk.Advance(31 * time.Hour)
				scheduleAndTickADCS(w)
				if l, err := w.app.Service.Workers.PollBinary(w.ctx, peer, adcsAgentRelease, "", workerchan.AgentPoll{Enrollment: true, EnrollmentRecovery: true}); err != nil || l.ID != "" {
					t.Fatalf("the unresolved request was offered to the agent again: %+v, %v", l, err)
				}
			}
			after, err := w.app.Engine.Job(w.ctx, job)
			if err != nil || after.State != engine.JobNeedsAttention || after.Attempt != before.Attempt || after.CauseCode != tt.code {
				t.Fatalf("the job changed from %+v to %+v, %v", before, after, err)
			}
			var requests int
			var state string
			var now int64
			if err := w.app.DB.SQL().QueryRow(`SELECT (SELECT count(*) FROM adcs_requests r JOIN jobs j ON j.id=r.job_id WHERE j.subject_id=?),state,deadline_ms
				FROM adcs_requests WHERE job_id=?`, certificate, job).Scan(&requests, &state, &now); err != nil || requests != 2 || state != tt.state || now != deadline {
				t.Fatalf("requests=%d state=%s deadline moved=%v, %v", requests, state, now != deadline, err)
			}
			var message string
			if err := w.app.DB.SQL().QueryRow(`SELECT message FROM alerts WHERE object_id=? AND state='open' AND condition='issuance_failed'`, certificate).Scan(&message); err != nil || strings.Contains(message, "keeps trying") {
				t.Fatalf("alert %q, %v", message, err)
			}
		})
	}
}
