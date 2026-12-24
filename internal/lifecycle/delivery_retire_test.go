package lifecycle

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func init() {
	registerActionRoles(map[string]authz.Action{"RetireDelivery": authz.Manage, "StopDelivery": authz.Manage})
}

// orphan is a wholly synthetic copy of what 0.1.26 left behind on a host-agent
// consumer: a delivery parked in its plan, before any stage, whose only binding
// was removed; four inventory reads the agent reported as failed; and a fifth
// inventory offer that no agent leased, invalidated when the job stopped.
type orphan struct {
	t   *testing.T
	s   *Service
	db  *store.DB
	clk *clock.Fake
	job string
}

const (
	orphanDelivery = "dep_orphan"
	orphanCert     = "crt_orphan"
	orphanConsumer = "cns_orphan"
	orphanHost     = "wh_orphan"
	orphanAlert    = deploy.ConditionFailed + orphanCert
	orphanFailure  = "step plan: the agent could not read the certificate store"
)

func newOrphan(t *testing.T) *orphan {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "retire.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(t.Context(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	aud := audit.New(db, clk)
	o := &orphan{t: t, db: db, clk: clk, s: &Service{DB: db, Clock: clk, Audit: aud,
		Engine: engine.New(db, clk, aud, nil), Adapters: adapters.NewRegistry(consumerTestAdapter{})}}
	ctx, q := t.Context(), db.SQL()
	o.must(store.CreateTeam(ctx, q, store.Team{ID: "team", Name: "team"}))
	o.must(store.CreateTeam(ctx, q, store.Team{ID: "other", Name: "other"}))
	o.must(store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{ID: "connection", Name: "host", Adapter: "test",
		Host: "host.lab.example.test", Port: 443, Environment: store.EnvLab, Created: clk.Now()}))
	o.must(store.CreateConsumer(ctx, q, store.Consumer{ID: orphanConsumer, Name: "orphan", Adapter: "test", ConnectionProfileID: "connection",
		Environment: store.EnvLab, OwnerTeamID: "team", Created: clk.Now()}))
	o.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "ca", Name: "ca", Environment: store.EnvLab, Created: clk.Now()}))
	o.must(store.CreateCertificate(ctx, q, store.Certificate{ID: orphanCert, Name: "orphan", CAProfileID: "ca", Names: []string{"orphan.lab.example.test"},
		KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, OwnerTeamID: "team", Created: clk.Now()}))
	o.must(store.CreateVersion(ctx, q, store.Version{ID: "ver_orphan", CertificateID: orphanCert, OrderID: "ord_orphan", LeafPEM: "synthetic",
		ChainPEM: "synthetic", KeySecretID: "sec_synthetic", Fingerprint: strings.Repeat("ab", 32), NotBefore: clk.Now(),
		NotAfter: clk.Now().Add(90 * 24 * time.Hour), Serial: "01", Created: clk.Now()}))
	job, _, err := o.s.Engine.Submit(ctx, engine.JobSpec{Kind: "deploy", IdempotencyKey: "deploy:" + orphanDelivery,
		SubjectType: "deployment", SubjectID: orphanDelivery, LockKey: "consumer:" + orphanConsumer})
	o.must(err)
	o.job = job.ID
	o.must(store.CreateDeployment(ctx, q, store.Deployment{ID: orphanDelivery, VersionID: "ver_orphan", ConsumerID: orphanConsumer,
		CertificateID: orphanCert, JobID: job.ID, State: deploy.StateNeedsAttention, LastError: "the agent could not read the certificate store",
		Created: clk.Now(), Updated: clk.Now()}))
	// The plan acted (it offered reads) and parked; no later step began.
	for seq, name := range []string{"plan", "stage", "import", "bind", "verify"} {
		state, attempts := "pending", 0
		if name == "plan" {
			state, attempts = "retry", 5
		}
		o.exec(`INSERT INTO steps(job_id,seq,name,state,attempts,idempotency_key) VALUES(?,?,?,?,?,?)`, job.ID, seq, name, state, attempts, job.ID+"/"+name)
	}
	o.exec(`INSERT INTO journal(job_id,step,attempt,event,at_ms) VALUES(?,'plan',1,'intent',0)`, job.ID)
	o.exec(`UPDATE jobs SET state='needs_attention',last_error=? WHERE id=?`, orphanFailure, job.ID)
	o.exec(`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id,mode)
		VALUES(?,'host.lab.example.test','192.0.2.10','lab',?,'active',0,x'00','connection','deliver')`, orphanHost, strings.Repeat("cd", 32))
	for i := 1; i <= 4; i++ {
		o.op(fmt.Sprintf("wop_read%d", i), o.key("plan", i), job.ID, "reported", "inventory", fmt.Sprintf("lease%d", i), int64(i))
		o.exec(`UPDATE worker_operations SET reported_status='failed',result='{"error":"synthetic"}' WHERE id=?`, fmt.Sprintf("wop_read%d", i))
	}
	o.op("wop_never", o.key("plan", 5), job.ID, "unknown", "inventory", "", 0)
	o.must(aud.RaiseAlert(ctx, q, "consumer", orphanConsumer, orphanAlert, orphanFailure))
	return o
}

func (o *orphan) must(err error) {
	o.t.Helper()
	if err != nil {
		o.t.Fatal(err)
	}
}

func (o *orphan) exec(query string, args ...any) {
	o.t.Helper()
	if _, err := o.db.SQL().ExecContext(o.t.Context(), query, args...); err != nil {
		o.t.Fatal(err)
	}
}

// key is the call key the worker channel gives an operation of step.
func (o *orphan) key(step string, attempt int) string {
	return fmt.Sprintf("%s/1/%s/%d/false/0/%064x", o.job, step, attempt, attempt)
}

func (o *orphan) op(id, key, job, state, kind, lease string, expires int64) {
	o.t.Helper()
	o.exec(`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,lease,expires_ms)
		VALUES(?,?,?,?,?,?,?,0,?,?)`, id, key, orphanHost, job, orphanDelivery, state, `{"kind":"`+kind+`"}`, lease, expires)
}

func (o *orphan) admin() Acting { return o.s.As(Actor{ID: "usr_admin", Role: authz.Admin}) }

// snapshot is everything retirement must never change or remove: the worker
// operations, the journal, the steps and the plan.
func (o *orphan) snapshot() string {
	o.t.Helper()
	var out string
	for _, q := range []string{
		`SELECT group_concat(id||'|'||state||'|'||lease||'|'||expires_ms||'|'||reported_status, ';') FROM (SELECT * FROM worker_operations ORDER BY id)`,
		`SELECT group_concat(job_id||'|'||step||'|'||event, ';') FROM (SELECT * FROM journal ORDER BY id)`,
		`SELECT group_concat(name||'|'||state||'|'||attempts, ';') FROM (SELECT * FROM steps ORDER BY job_id,seq)`,
		`SELECT count(*) FROM deployment_bindings`,
		`SELECT count(*) FROM worker_agent_updates`,
	} {
		var v any
		o.must(o.db.SQL().QueryRowContext(o.t.Context(), q).Scan(&v))
		out += fmt.Sprint(v) + "\n"
	}
	return out
}

func (o *orphan) state() (delivery, job string) {
	o.t.Helper()
	o.must(o.db.SQL().QueryRowContext(o.t.Context(), `SELECT d.state,j.state FROM deployments d JOIN jobs j ON j.id=d.job_id WHERE d.id=?`, orphanDelivery).Scan(&delivery, &job))
	return delivery, job
}

func (o *orphan) audited(action string) []map[string]any {
	o.t.Helper()
	rows, err := o.db.SQL().QueryContext(o.t.Context(), `SELECT detail FROM audit_log WHERE action=? ORDER BY seq`, action)
	o.must(err)
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw string
		o.must(rows.Scan(&raw))
		var detail map[string]any
		o.must(json.Unmarshal([]byte(raw), &detail))
		out = append(out, detail)
	}
	o.must(rows.Err())
	return out
}

func (o *orphan) alertOpen() bool {
	o.t.Helper()
	var open bool
	o.must(o.db.SQL().QueryRowContext(o.t.Context(), `SELECT EXISTS (SELECT 1 FROM alerts WHERE object_type='consumer' AND object_id=? AND condition=? AND state='open')`,
		orphanConsumer, orphanAlert).Scan(&open))
	return open
}

// refused requires that retiring is refused with a conflict that names why,
// is not offered, and changes nothing.
func (o *orphan) refused(who Acting, want error, contains string) {
	o.t.Helper()
	before := o.snapshot()
	_, err := who.RetireDelivery(o.t.Context(), orphanDelivery)
	if !errors.Is(err, want) {
		o.t.Fatalf("retire: %v, want %v", err, want)
	}
	if contains != "" && !strings.Contains(err.Error(), contains) {
		o.t.Fatalf("refusal %q does not say %q", err, contains)
	}
	d, err := store.GetDeployment(o.t.Context(), o.db.SQL(), orphanDelivery)
	o.must(err)
	if want == ErrConflict {
		if ok, _ := o.s.DeliveryRetireAvailable(o.t.Context(), d); ok {
			o.t.Fatal("the delivery view offers a retirement the action refuses")
		}
	}
	if dep, job := o.state(); dep != deploy.StateNeedsAttention || job != engine.JobNeedsAttention {
		o.t.Fatalf("a refused retirement changed the delivery %s and job %s", dep, job)
	}
	if !o.alertOpen() {
		o.t.Fatal("a refused retirement closed the alert")
	}
	if n := len(o.audited("deployment.retired")) + len(o.audited("job.cancelled")); n != 0 {
		o.t.Fatalf("a refused retirement was audited %d times", n)
	}
	if after := o.snapshot(); after != before {
		o.t.Fatalf("a refused retirement changed history:\n%s\nwant\n%s", after, before)
	}
}

// Before the fix the invalidated, never-leased inventory offer counted as a
// worker operation of unknown outcome, so the record could never be retired.
func TestAnOrphanedPlanWithAnInvalidatedNeverLeasedReadIsRetired(t *testing.T) {
	t.Parallel()
	o := newOrphan(t)
	ctx := t.Context()
	d, err := store.GetDeployment(ctx, o.db.SQL(), orphanDelivery)
	o.must(err)
	f, err := store.GetDeliveryRetireFacts(ctx, o.db.SQL(), d, deliveryReads)
	o.must(err)
	if f.WorkerOperations != 0 || f.InvalidatedReads != 1 || f.Places != 0 || f.Pairings != 0 {
		t.Fatalf("facts of the orphan: %+v", f)
	}
	if ok, _ := o.s.DeliveryRetireAvailable(ctx, d); !ok {
		t.Fatal("the delivery view does not offer to retire the orphan")
	}
	before := o.snapshot()
	out, err := o.admin().RetireDelivery(ctx, orphanDelivery)
	o.must(err)
	if out.DeploymentID != orphanDelivery || out.JobID != o.job || out.State != deploy.StateFailed || !out.AlertClosed {
		t.Fatalf("outcome: %+v", out)
	}
	if dep, job := o.state(); dep != deploy.StateFailed || job != engine.JobCancelled {
		t.Fatalf("delivery %s, job %s", dep, job)
	}
	if o.alertOpen() {
		t.Fatal("the delivery-failure alert stayed open")
	}
	retired := o.audited("deployment.retired")
	if len(retired) != 1 || retired[0]["invalidatedPlanReads"] != float64(1) || retired[0]["previousState"] != deploy.StateNeedsAttention {
		t.Fatalf("audit: %v", retired)
	}
	// Nothing was sent to the host and no history was removed: the five
	// operations, the journal, the steps and the plan are as they were.
	if after := o.snapshot(); after != before {
		t.Fatalf("retiring changed history:\n%s\nwant\n%s", after, before)
	}
	if _, err := o.s.Engine.Retry(ctx, o.job, "usr_admin"); !errors.Is(err, engine.ErrNotRetryable) {
		t.Fatalf("a retired delivery's job can be retried: %v", err)
	}
	if _, err := o.admin().RetireDelivery(ctx, orphanDelivery); !errors.Is(err, ErrConflict) {
		t.Fatalf("retired twice: %v", err)
	}
	if n := len(o.audited("deployment.retired")); n != 1 {
		t.Fatalf("%d retirements audited", n)
	}
}

// Only an administrator, or a manager of the team that owns it, retires a
// delivery. A lower role or another team's grant changes nothing.
func TestRetiringAnOrphanNeedsTheRole(t *testing.T) {
	t.Parallel()
	o := newOrphan(t)
	o.refused(o.s.As(Actor{ID: "usr_viewer", Role: authz.Viewer}), authz.ErrRole, "")
	o.refused(o.s.As(Actor{ID: "usr_operator", Role: authz.Operator}), authz.ErrRole, "")
	o.refused(o.s.As(Actor{ID: "usr_reader", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamRead}}}), authz.ErrRole, "")
	o.refused(o.s.As(Actor{ID: "usr_other", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "other", Access: authz.TeamManage}}}), store.ErrNotFound, "")
}

// Everything else that is or may be live keeps the delivery: an operation
// that may have run or may still run, any write, an unknown kind, a read that
// is not the plan's, a step past the plan, a journal entry past the plan, a
// service apply, a rollback, a pairing and a changed place.
func TestAnOrphanIsNotRetiredWhileAnythingMayBeLive(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, why string
		mutate    func(o *orphan)
	}{
		{"offered read", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET state='offered' WHERE id='wop_never'`)
		}},
		{"leased read", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET state='leased',lease='live',expires_ms=1 WHERE id='wop_never'`)
		}},
		{"unknown read after a lease", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET lease='was-leased' WHERE id='wop_never'`)
		}},
		{"unknown read with a lease deadline", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET expires_ms=1 WHERE id='wop_never'`)
		}},
		{"never-leased write", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET operation='{"kind":"import_pfx"}' WHERE id='wop_never'`)
		}},
		{"reported write", "worker operation", func(o *orphan) {
			o.op("wop_write", o.key("plan", 6), o.job, "reported", "import_pfx", "lease6", 6)
		}},
		{"unrecognized kind", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET operation='{"kind":"inventory_v2"}' WHERE id='wop_never'`)
		}},
		{"no kind", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET operation='{}' WHERE id='wop_never'`)
		}},
		{"text that is not JSON", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET operation='inventory' WHERE id='wop_never'`)
		}},
		{"never-leased read of a later step", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET call_key=? WHERE id='wop_never'`, o.key("verify", 1))
		}},
		{"never-leased read with a malformed key", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET call_key=? WHERE id='wop_never'`, o.job+"/1/plan/x/false/0/ff")
		}},
		{"never-leased read of another job", "worker operation", func(o *orphan) {
			other, _, err := o.s.Engine.Submit(o.t.Context(), engine.JobSpec{Kind: "deploy", IdempotencyKey: "other", SubjectType: "deployment", SubjectID: orphanDelivery})
			o.must(err)
			o.exec(`UPDATE worker_operations SET job_id=?,call_key=? WHERE id='wop_never'`, other.ID, other.ID+"/1/plan/1/false/0/ff")
		}},
		{"never-leased read holding an artifact", "worker operation", func(o *orphan) {
			o.exec(`UPDATE worker_operations SET artifact_digest='synthetic' WHERE id='wop_never'`)
		}},
		{"step past the plan intended", "step stage started", func(o *orphan) {
			o.exec(`UPDATE steps SET state='intended' WHERE job_id=? AND name='stage'`, o.job)
		}},
		{"journal past the plan", "step stage started", func(o *orphan) {
			o.exec(`INSERT INTO journal(job_id,step,attempt,event,at_ms) VALUES(?,'stage',1,'intent',0)`, o.job)
		}},
		{"service apply", "service apply", func(o *orphan) {
			o.exec(`INSERT INTO service_apply_journal(intent_id,job_id,binding_id,selection,state,intended_ms) VALUES('int_orphan',?,'bnd_gone','x','intended',0)`, o.job)
		}},
		{"rollback", "rollback", func(o *orphan) {
			o.exec(`UPDATE deployments SET rollback_job_id='job_rollback' WHERE id=?`, orphanDelivery)
		}},
		{"pairing left", "still paired", func(o *orphan) {
			o.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('bnd_left',?,'connection',?,'service',0)`, orphanConsumer, orphanCert)
		}},
		{"changed place", "started to change a place", func(o *orphan) {
			o.exec(`INSERT INTO deployment_bindings(deployment_id,binding_key,binding_id,kind,state) VALUES(?,'k','bnd_gone','service','binding')`, orphanDelivery)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := newOrphan(t)
			c.mutate(o)
			o.refused(o.admin(), ErrConflict, c.why)
			if c.name != "pairing left" {
				o.refuseStop()
			}
		})
	}
}

func (o *orphan) refuseStop() {
	o.t.Helper()
	ctx := o.t.Context()
	before := o.snapshot()
	d, err := store.GetDeployment(ctx, o.db.SQL(), orphanDelivery)
	o.must(err)
	why, err := o.s.DeliveryStopReason(ctx, d)
	o.must(err)
	if _, err := o.admin().StopDelivery(ctx, orphanDelivery); !errors.Is(err, ErrConflict) || why == "" || !strings.Contains(err.Error(), why) {
		o.t.Fatalf("stop preview %q, action %v", why, err)
	}
	if after := o.snapshot(); before != after || !o.alertOpen() || len(o.audited("job.cancelled"))+len(o.audited("deployment.retired")) != 0 {
		o.t.Fatal("refusal changed evidence, alerts or cancellation history")
	}
}

func TestStopDeliveryRechecksJobAndReadOutcome(t *testing.T) {
	t.Parallel()
	for name, query := range map[string]string{
		"running job":           "UPDATE jobs SET state='running'",
		"other delivery":        "UPDATE jobs SET subject_id='another'",
		"other job kind":        "UPDATE jobs SET kind='rollback'",
		"open plan":             "UPDATE steps SET state='unknown' WHERE name='plan'",
		"unexpected step":       "UPDATE steps SET name='other' WHERE name='plan'",
		"unmatched intent":      "INSERT INTO journal(job_id,step,attempt,event,at_ms) SELECT id,'other',1,'intent',0 FROM jobs",
		"stage evidence":        "UPDATE deployments SET staged_ms=1",
		"missing read identity": "UPDATE worker_operations SET delivery_id=NULL WHERE id='wop_never'",
		"missing plan":          "DELETE FROM steps WHERE name='plan'",
		"invalid read digest":   "UPDATE worker_operations SET call_key=call_key||'x' WHERE id='wop_never'",
		"read with artifact":    "UPDATE worker_operations SET artifact_digest='synthetic' WHERE id='wop_read1'",
		"import":                "UPDATE deployments SET mode='import'",
	} {
		t.Run(name, func(t *testing.T) {
			o := newOrphan(t)
			o.exec(query)
			o.refuseStop()
		})
	}
}

func TestStopDeliveryWithPairingAndOnlyCompletedReads(t *testing.T) {
	t.Parallel()
	o := newOrphan(t)
	ctx := t.Context()
	o.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,created_ms) VALUES('bnd_left',?,'connection',?,'service',0)`, orphanConsumer, orphanCert)
	scoped := o.s.As(Actor{ID: "usr_manager", Role: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "team", Access: authz.TeamManage}}})
	if _, err := scoped.StopDelivery(ctx, orphanDelivery); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("stop without global administration: %v", err)
	}
	before := o.snapshot()
	out, err := o.admin().StopDelivery(ctx, orphanDelivery)
	o.must(err)
	if after := o.snapshot(); before != after || !out.AlertClosed || o.alertOpen() {
		t.Fatal("evidence changed or alert not settled")
	}
	if d, j := o.state(); d != deploy.StateFailed || j != engine.JobCancelled {
		t.Fatalf("stop left deployment %s and job %s", d, j)
	}
	_, err = consumerBinding(ctx, o.db.SQL(), orphanConsumer, "bnd_left")
	o.must(err)
	if _, err := o.admin().StopDelivery(ctx, orphanDelivery); !errors.Is(err, ErrConflict) {
		t.Fatalf("stopped twice: %v", err)
	}
}

func TestStopDeliveryAuditFailureRollsBackCancellation(t *testing.T) {
	t.Parallel()
	o := newOrphan(t)
	before := o.snapshot()
	o.exec(`CREATE TRIGGER refuse_stop BEFORE INSERT ON audit_log WHEN NEW.action='deployment.retired'
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	if _, err := o.admin().StopDelivery(t.Context(), orphanDelivery); err == nil {
		t.Fatal("stop succeeded without the audit trail")
	}
	if d, j := o.state(); d != deploy.StateNeedsAttention || j != engine.JobNeedsAttention ||
		before != o.snapshot() || !o.alertOpen() || len(o.audited("job.cancelled")) != 0 {
		t.Fatal("audit failure did not roll back stop")
	}
}

// The shared alert stays open while another failure of the same certificate
// and consumer still needs attention: retiring one delivery resolves only it.
func TestRetiringAnOrphanKeepsTheAlertOfAnotherOpenFailure(t *testing.T) {
	t.Parallel()
	o := newOrphan(t)
	ctx := t.Context()
	other, _, err := o.s.Engine.Submit(ctx, engine.JobSpec{Kind: "deploy", IdempotencyKey: "deploy:dep_other", SubjectType: "deployment", SubjectID: "dep_other"})
	o.must(err)
	o.exec(`UPDATE jobs SET state='needs_attention' WHERE id=?`, other.ID)
	o.must(store.CreateDeployment(ctx, o.db.SQL(), store.Deployment{ID: "dep_other", VersionID: "ver_orphan", ConsumerID: orphanConsumer,
		CertificateID: orphanCert, JobID: other.ID, State: deploy.StateNeedsAttention, LastError: "still failing",
		Created: o.clk.Now().Add(-time.Hour), Updated: o.clk.Now().Add(-time.Hour)}))
	out, err := o.admin().RetireDelivery(ctx, orphanDelivery)
	o.must(err)
	if out.AlertClosed || !o.alertOpen() {
		t.Fatalf("the alert of the other open failure was closed: %+v", out)
	}
	if j, err := engine.JobIn(ctx, o.db.SQL(), other.ID); err != nil || j.State != engine.JobNeedsAttention {
		t.Fatalf("the other delivery's job: %v %v", j.State, err)
	}
}
