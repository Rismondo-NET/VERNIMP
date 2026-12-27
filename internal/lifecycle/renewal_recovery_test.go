package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// Start with a real admitted renewal and no running workers. Each case restores
// the journal state the scheduler sees after a failed attempt and a restart.
func recoveryRenewal(t *testing.T) (*Service, *clock.Fake, engine.Job) {
	t.Helper()
	return recoveryRenewalWithHold(t, nil)
}

func recoveryRenewalWithHold(t *testing.T, hold *engine.Parked) (*Service, *clock.Fake, engine.Job) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "renewal.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(testNotBefore)
	aud := audit.New(db, clk)
	s := &Service{DB: db, Clock: clk, Audit: aud, Engine: engine.New(db, clk, aud, slog.New(slog.DiscardHandler)),
		Approvals: &approval.Service{DB: db, Clock: clk, Audit: aud},
		Issuer:    &acme.Issuer{DB: db, Clock: clk, Audit: aud}}
	s.Engine.Register(acme.Kind, s.IssuanceHandler())
	if err := store.CreateCAProfile(ctx, db.SQL(), store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvLab, Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateDNSProfile(ctx, db.SQL(), store.DNSProfile{ID: "dns", Name: "dns", Environment: store.EnvLab, Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCertificate(ctx, db.SQL(), store.Certificate{ID: "cert", Name: "cert", CAProfileID: "ca", DNSProfileIDs: []string{"dns"},
		Names: []string{"renew.example.test"}, Environment: store.EnvLab, Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVersion(ctx, db.SQL(), store.Version{ID: "version", CertificateID: "cert", OrderID: "first", Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	pass, err := s.beginApprovalPass(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.renew(ctx, pass, "cert", "version", false, hold); err != nil {
		t.Fatal(err)
	}
	job, err := s.Engine.LatestJobOf(ctx, acme.Kind, "cert")
	if err != nil {
		t.Fatal(err)
	}
	return s, clk, job
}

func TestRenewalReplacesConfirmedInvalidOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk, j := recoveryRenewal(t)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed' WHERE id=?`, j.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
		VALUES('invalid','cert',?,'ca','abandoned','key',1,1,1)`, j.ID); err != nil {
		t.Fatal(err)
	}
	j, err := s.Engine.Job(ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.retry(ctx, "admin", j, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("manual retry should not reopen an invalid order: %v", err)
	}
	clk.Advance(24 * time.Hour)
	if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.issueJobs(ctx, "cert")
	if err != nil || len(jobs) != 2 || jobs[0].State != engine.JobQueued || jobs[1].State != engine.JobFailed {
		t.Fatalf("expected a fresh scheduled attempt after explicit invalidity: %v, %v", jobs, err)
	}
}

func TestRenewalCollectsDespiteLegacyParkedOpenOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _, j := recoveryRenewal(t)
	q := s.DB.SQL()
	parked, _, err := s.Engine.Submit(ctx, engine.JobSpec{Kind: acme.Kind, IdempotencyKey: "later",
		SubjectType: "certificate", SubjectID: "cert", Params: map[string]string{"action": approval.ActionForceRenew}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state=CASE WHEN id=? THEN 'failed' ELSE 'needs_attention' END`, j.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,finalize_sent_ms,created_ms,updated_ms,order_url)
		VALUES('first','cert',?,'ca','failed','key',1,1,1,'https://127.0.0.1/first'),('later','cert',?,'ca','open','key',NULL,2,2,'https://127.0.0.1/later')`, j.ID, parked.ID); err != nil {
		t.Fatal(err)
	}
	j, err = s.Engine.Job(ctx, j.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.retry(ctx, "admin", j, nil); err != nil {
		t.Fatalf("cannot collect a submitted order: %v", err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE acme_orders SET state='abandoned' WHERE id='first'; UPDATE jobs SET state='failed' WHERE id=?`, j.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.doIssue(ctx, "admin", "cert"); err != nil {
		t.Fatalf("abandoned slot blocked first issuance after invalidation: %v", err)
	}
}

func TestRenewalIgnoresSupersededPlan(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk, job := recoveryRenewal(t)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed' WHERE id=?`, job.ID); err != nil {
		t.Fatal(err)
	}
	clk.Advance(24 * time.Hour)
	// Another issuer job completed after Schedule read the old version.
	if err := store.CreateVersion(ctx, q, store.Version{ID: "new", CertificateID: "cert", OrderID: "next", Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.issueJobs(ctx, "cert")
	if err != nil || len(jobs) != 1 || jobs[0].State != engine.JobFailed {
		t.Fatalf("the old plan ordered again: %v, %v", jobs, err)
	}
}

func TestRenewalCanCollectOneOfTwoEarlierFailedDownloads(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _, job := recoveryRenewal(t)
	q := s.DB.SQL()
	// Older servers could admit another job after a terminal download error.
	// Two uncollected orders must not permanently block each other's retry.
	other, _, err := s.Engine.Submit(ctx, engine.JobSpec{Kind: acme.Kind, IdempotencyKey: "force:cert:older",
		SubjectType: "certificate", SubjectID: "cert", Params: map[string]string{"action": approval.ActionForceRenew}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{job.ID, other.ID} {
		if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed' WHERE id=?`, id); err != nil {
			t.Fatal(err)
		}
		if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,order_url,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
			VALUES(?,'cert',?,'ca','failed','https://127.0.0.1/order','key',1,1,1)`, "order-"+id, id); err != nil {
			t.Fatal(err)
		}
	}
	// An older server may park the second submitted order in the sole
	// open slot before the failed first download is recovered.
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='needs_attention' WHERE id=?; UPDATE acme_orders SET state='finalizing' WHERE job_id=?`, other.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	later, err := s.Engine.Job(ctx, other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.retry(ctx, "admin", later, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("permitted collecting a newer submission first: %v", err)
	}
	failed, err := s.Engine.Job(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := s.retry(ctx, "admin", failed, nil)
	if err != nil || retry.ID != job.ID || retry.State != engine.JobQueued {
		t.Fatalf("the administrator could not collect the original order: %v, %v", retry, err)
	}
	if pending, err := s.Issuer.UncollectedIn(ctx, q, other.ID); err != nil || !pending {
		t.Fatalf("the later submission must still be collectible: %v", err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='succeeded' WHERE id=?; UPDATE acme_orders SET state='valid' WHERE job_id=?`, job.ID, job.ID); err != nil {
		t.Fatal(err)
	}
	if retried, err := s.retry(ctx, "admin", later, nil); err != nil || retried.State != engine.JobQueued {
		t.Fatalf("cannot collect the second submission: %v", err)
	}
	// If a previous release already stored the newer leaf, a late download
	// must never promote an older submission over that version.
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed'; UPDATE acme_orders SET state=CASE WHEN job_id=? THEN 'valid' ELSE 'failed' END`, other.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.retry(ctx, "admin", failed, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("an older submission could replace a collected newer leaf: %v", err)
	}
}

func TestRenewalDoesNotReleaseStaleHold(t *testing.T) {
	t.Parallel()
	for _, action := range []string{"pause", "replace"} {
		t.Run(action, func(t *testing.T) {
			ctx := t.Context()
			s, clk, held := recoveryRenewalWithHold(t, &engine.Parked{Code: cause.ClockOffset, Reason: "admission held"})
			q := s.DB.SQL()
			if action == "pause" {
				if _, err := q.ExecContext(ctx, `UPDATE certificates SET paused=1 WHERE id='cert'`); err != nil {
					t.Fatal(err)
				}
			} else if err := store.CreateVersion(ctx, q, store.Version{ID: "new", CertificateID: "cert", OrderID: "next", Created: clk.Now()}); err != nil {
				t.Fatal(err)
			}
			if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
				t.Fatal(err)
			}
			job, err := s.Engine.Job(ctx, held.ID)
			if err != nil || job.State != engine.JobNeedsAttention || job.Attempt != 0 {
				t.Fatalf("released a hold after %s: %v, %v", action, job, err)
			}
		})
	}
}

func TestRenewalReplacementRollsBackOnAdmissionFailure(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk, job := recoveryRenewal(t)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='needs_attention',cause_code=? WHERE id=?`, cause.DeviceUnreachable, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('order','cert',?,'ca','open','key',1,1)`, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `CREATE TRIGGER reject_replacement BEFORE INSERT ON audit_log
		WHEN NEW.action='job.submitted' AND EXISTS (SELECT 1 FROM jobs WHERE state='cancelled')
		BEGIN SELECT RAISE(ABORT,'reject replacement'); END`); err != nil {
		t.Fatal(err)
	}
	clk.Advance(24 * time.Hour)
	if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err == nil || !strings.Contains(err.Error(), "reject replacement") {
		t.Fatalf("expected the injected admission failure, got %v", err)
	}
	var jobState, orderState string
	if err := q.QueryRowContext(ctx, `SELECT j.state,o.state FROM jobs j JOIN acme_orders o ON j.id=o.job_id WHERE j.id=?`, job.ID).Scan(&jobState, &orderState); err != nil {
		t.Fatal(err)
	}
	if jobState != engine.JobNeedsAttention || orderState != "open" {
		t.Fatalf("job and order lost before replacement committed: %s, %s", jobState, orderState)
	}
	if _, err := q.ExecContext(ctx, `DROP TRIGGER reject_replacement`); err != nil {
		t.Fatal(err)
	}
	if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.issueJobs(ctx, "cert")
	if err != nil || len(jobs) != 2 || jobs[0].State != engine.JobQueued || jobs[1].State != engine.JobCancelled {
		t.Fatalf("expected one replacement without another cooldown: %v, %v", jobs, err)
	}
}

func TestRenewalAdmissionHoldLeavesBothAttemptsAvailable(t *testing.T) {
	t.Parallel()
	for _, code := range []string{cause.ApprovalMissing, cause.ClockOffset} {
		t.Run(code, func(t *testing.T) {
			ctx := t.Context()
			s, clk, held := recoveryRenewalWithHold(t, &engine.Parked{Code: code, Reason: "admission held"})
			if held.State != engine.JobNeedsAttention || held.CauseCode != code {
				t.Fatalf("want initial admission hold, got %s (%s)", held.State, held.CauseCode)
			}
			q := s.DB.SQL()
			if _, err := q.ExecContext(ctx, `UPDATE policy SET renewal_attempts=2`); err != nil {
				t.Fatal(err)
			}
			run := func() []engine.Job {
				t.Helper()
				if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
					t.Fatal(err)
				}
				jobs, err := s.issueJobs(ctx, "cert")
				if err != nil {
					t.Fatal(err)
				}
				return jobs
			}
			jobs := run()
			if len(jobs) != 1 || jobs[0].ID != held.ID || jobs[0].State != engine.JobQueued {
				t.Fatalf("the held job should run first: %v", jobs)
			}
			for i, want := range []string{engine.JobQueued, engine.JobNeedsAttention} {
				_, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed',cause_code=?,last_error='CA timeout',updated_ms=? WHERE id=?`,
					cause.DeviceUnreachable, store.Ms(clk.Now()), jobs[0].ID)
				if err != nil {
					t.Fatal(err)
				}
				clk.Advance(24 * time.Hour)
				jobs = run()
				if len(jobs) != 2 || jobs[0].ID == held.ID || jobs[0].State != want {
					t.Fatalf("after %d issuance failures, expected the second job %s: %v", i+1, want, jobs)
				}
			}
		})
	}
}

func TestRenewalResumesRefusedCADownloadWithUnrelatedDNSRefusal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk, job := recoveryRenewal(t)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,order_url,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
		VALUES('order','cert',?,'ca','failed','https://127.0.0.1/order','key',1,1,1)`, job.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDNSStatus(ctx, q, "dns", store.StatusCredentialRejected, ""); err != nil {
		t.Fatal(err)
	}
	cert, err := store.GetCertificate(ctx, q, "cert")
	if err != nil {
		t.Fatal(err)
	}
	job.CauseCode = cause.CredentialRejected
	job.CauseEvidence = map[string]any{"dnsProfileId": "dns"}
	if blocked, err := s.renewalCredentialRejected(ctx, cert, job); err != nil || !blocked {
		t.Fatalf("a named DNS refusal must still block its own repair: %v", err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed',cause_code=?,cause_evidence='{"endpoint":"127.0.0.1"}' WHERE id=?`, cause.CredentialRejected, job.ID); err != nil {
		t.Fatal(err)
	}
	clk.Advance(24 * time.Hour)
	for _, status := range []string{store.StatusCredentialRejected, store.StatusOK} {
		if err := store.SetCAStatus(ctx, q, "ca", status, ""); err != nil {
			t.Fatal(err)
		}
		if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
			t.Fatal(err)
		}
		want := engine.JobFailed
		if status == store.StatusOK {
			want = engine.JobQueued
		}
		jobs, err := s.issueJobs(ctx, "cert")
		if err != nil || len(jobs) != 1 || jobs[0].ID != job.ID || jobs[0].State != want {
			t.Fatalf("CA status %s, expected original job %s, got %v, %v", status, want, jobs, err)
		}
	}
}

func TestRenewalResumesFailedDownloadAndKeepsLastCause(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk, job := recoveryRenewal(t)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `UPDATE policy SET renewal_attempts=2`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,order_url,key_secret_id,finalize_sent_ms,created_ms,updated_ms)
		VALUES('order','cert',?,'ca','failed','https://127.0.0.1/order','key',1,1,1)`, job.ID); err != nil {
		t.Fatal(err)
	}
	const reason = "terminal: download refused"
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='failed',last_error=?,updated_ms=? WHERE id=?`, reason, store.Ms(clk.Now()), job.ID); err != nil {
			t.Fatal(err)
		}
		clk.Advance(24 * time.Hour)
		for range 2 {
			if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
				t.Fatal(err)
			}
		}
		jobs, err := s.issueJobs(ctx, "cert")
		if err != nil || len(jobs) != 1 || jobs[0].ID != job.ID || jobs[0].Attempt != 1 {
			t.Fatalf("want a single retry of the original job, got %v, %v", jobs, err)
		}
		if attempt == 0 {
			var state string
			if err := q.QueryRowContext(ctx, `SELECT state FROM acme_orders WHERE id='order'`).Scan(&state); err != nil || state != "finalizing" || jobs[0].State != engine.JobQueued {
				t.Fatalf("order %s, job %s, error %v", state, jobs[0].State, err)
			}
		} else if jobs[0].State != engine.JobNeedsAttention {
			t.Fatalf("exhausted renewal is %s", jobs[0].State)
		}
	}
	alerts, err := store.ListAlerts(ctx, q)
	if err != nil || len(alerts) != 1 || alerts[0].Condition != acme.ConditionIssuance || !strings.Contains(alerts[0].Message, reason) {
		t.Fatalf("lost the original failure: %v, %v", alerts, err)
	}
	if got := store.JSONString(alerts[0].RenewalEvidence); got != `{"orderJob":"`+job.ID+`"}` {
		t.Fatalf("an alert that the scheduler opened knows %s", got)
	}
	// The next pass only counts the attempts. The facts of the failure stay, and
	// whoever sends messages is told that nothing new happened.
	facts := map[string]any{"orderCause": cause.SecretStoreUnreachable}
	if err := s.Audit.RaiseIssuanceFailure(ctx, q, "cert", job.ID, "another text", facts); err != nil {
		t.Fatal(err)
	}
	var told []audit.Event
	s.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
		if strings.HasPrefix(e.Action, "alert.") {
			told = append(told, e)
		}
		return nil
	})
	if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
		t.Fatal(err)
	}
	alerts, err = store.ListAlerts(ctx, q)
	if err != nil || len(alerts) != 1 || !strings.Contains(alerts[0].Message, reason) || alerts[0].RenewalEvidence["orderCause"] != cause.SecretStoreUnreachable || alerts[0].RenewalEvidence["orderJob"] != job.ID {
		t.Fatalf("the scheduler changed the facts: %v, %v", alerts, err)
	}
	if len(told) != 1 || told[0].Detail[audit.AlertRefreshed] != true || told[0].Detail["orderCause"] != cause.SecretStoreUnreachable {
		t.Fatalf("told %v", told)
	}
}

func TestRenewalWaitsForBothDNSAndCARepair(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk, job := recoveryRenewal(t)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, "UPDATE policy SET renewal_attempts=2"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='needs_attention',cause_code=?,cause_evidence='{"dnsProfileId":"dns"}' WHERE id=?`, cause.DNSProviderAuth, job.ID); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ dns, ca, want string }{
		{store.StatusCredentialRejected, store.StatusOK, engine.JobNeedsAttention},
		{store.StatusCredentialRejected, store.StatusCredentialRejected, engine.JobNeedsAttention},
		{store.StatusOK, store.StatusCredentialRejected, engine.JobNeedsAttention},
		{store.StatusCredentialRejected, store.StatusOK, engine.JobNeedsAttention},
		{store.StatusOK, store.StatusOK, engine.JobQueued},
	} {
		if err := store.SetDNSStatus(ctx, q, "dns", step.dns, ""); err != nil {
			t.Fatal(err)
		}
		if err := store.SetCAStatus(ctx, q, "ca", step.ca, ""); err != nil {
			t.Fatal(err)
		}
		clk.Advance(24 * time.Hour)
		if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
			t.Fatal(err)
		}
		jobs, err := s.issueJobs(ctx, "cert")
		if err != nil || len(jobs) != 1 || jobs[0].ID != job.ID || jobs[0].State != step.want {
			t.Fatalf("DNS %s CA %s: expected original job %s, got %v, %v", step.dns, step.ca, step.want, jobs, err)
		}
	}
}

func TestRenewalWaitsForRefusedDNSCredentialWithoutAbandoningOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, clk, job := recoveryRenewal(t)
	q := s.DB.SQL()
	if _, err := q.ExecContext(ctx, `UPDATE policy SET renewal_attempts=2`); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='needs_attention',cause_code=? WHERE id=?`, cause.CredentialRejected, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('order','cert',?,'ca','open','key',1,1)`, job.ID); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{store.StatusCredentialRejected, store.StatusOK} {
		if err := store.SetDNSStatus(ctx, q, "dns", status, ""); err != nil {
			t.Fatal(err)
		}
		clk.Advance(24 * time.Hour)
		if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
			t.Fatal(err)
		}
		want := engine.JobNeedsAttention
		if status == store.StatusOK {
			want = engine.JobQueued
		}
		jobs, err := s.issueJobs(ctx, "cert")
		if err != nil || len(jobs) != 1 || jobs[0].State != want || jobs[0].ID != job.ID {
			t.Fatalf("profile %s, want original job %s, got %v, %v", status, want, jobs, err)
		}
	}
	// A different failure on the resumed job must not reset its budget.
	if _, err := q.ExecContext(ctx, `UPDATE jobs SET state='needs_attention',cause_code=?,last_error='DNS timeout' WHERE id=?`, cause.DeviceUnreachable, job.ID); err != nil {
		t.Fatal(err)
	}
	clk.Advance(24 * time.Hour)
	if err := s.renew(ctx, &approvalPass{}, "cert", "version", false, nil); err != nil {
		t.Fatal(err)
	}
	jobs, err := s.issueJobs(ctx, "cert")
	if err != nil || len(jobs) != 1 || jobs[0].State != engine.JobNeedsAttention {
		t.Fatalf("the restored credential granted an extra attempt: %v, %v", jobs, err)
	}
}
