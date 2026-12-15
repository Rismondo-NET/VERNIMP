package lifecycle

import (
	"errors"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
)

func TestMaintenanceStatusObservesWithoutChangingWork(t *testing.T) {
	o := newOrphan(t)
	ctx := t.Context()
	read := func() *MaintenanceStatus {
		t.Helper()
		before := o.snapshot()
		v, err := o.admin().MaintenanceStatus(ctx)
		o.must(err)
		if before != o.snapshot() || !v.CheckedAt.Equal(o.clk.Now()) {
			t.Fatal("maintenance read changed work or ignored the service clock")
		}
		return v
	}
	if v := read(); v.Blocker != nil || v.Quarantined || v.Running != 0 || v.Queued != 0 || v.InProcess != 0 {
		t.Fatal("parked job with an unclaimed plan read should not look active")
	}
	o.exec("UPDATE jobs SET state='queued' WHERE id=?", o.job)
	o.exec("UPDATE worker_operations SET lease='expired',expires_ms=10 WHERE id='wop_never'")
	o.must(o.s.Audit.RaiseAlert(ctx, o.db.SQL(), "system", "restore", "restored", "test"))
	if v := read(); !v.Quarantined || v.Queued != 1 || v.Running != 0 || v.Blocker == nil ||
		v.Blocker.JobID != o.job || !strings.Contains(v.Blocker.Reason, "unknown outcome") {
		t.Fatal("missing quarantine, queued job or unresolved host operation")
	}
	o.exec("UPDATE jobs SET state='running' WHERE id=?", o.job)
	o.exec("UPDATE worker_operations SET state='leased' WHERE id='wop_never'")
	if v := read(); v.Running != 1 || v.Queued != 0 || v.Blocker == nil || !strings.Contains(v.Blocker.Reason, "in progress") {
		t.Fatal("missing running job or leased operation")
	}
	o.exec("UPDATE worker_operations SET expires_ms='invalid' WHERE id='wop_never'")
	if v, err := o.admin().MaintenanceStatus(ctx); err == nil || v != nil {
		t.Fatal("unreadable work must not produce an idle or partial snapshot")
	}
}

func TestMaintenanceStatusCountsBeyondRecentJobsAndKeepsExternalBlockers(t *testing.T) {
	o := newOrphan(t)
	o.exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<501)
		INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms)
		SELECT 'queued_'||i,'deploy','key_'||i,'deployment','subject_'||i,'queued',0,i,i FROM n`)
	o.exec("INSERT INTO notification_channels(id,name,kind,settings) VALUES('ch','test','webhook','{}')")
	o.exec(`INSERT INTO notification_outbox(id,channel_id,channel_name,event,event_id,payload,actor,state,created_ms,updated_ms)
		VALUES('msg','ch','test','test','event','{}','system','sending',0,0)`)
	o.exec(`INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
		VALUES('upgrade',?,'release','2','test','1',0,'downloaded',0,0)`, orphanHost)
	for _, reason := range []string{"agent update", "notification"} {
		v, err := o.admin().MaintenanceStatus(t.Context())
		o.must(err)
		if v.Queued != 501 || v.Running != 0 || v.Blocker == nil || v.Blocker.JobID != "" ||
			!strings.Contains(v.Blocker.Reason, reason) {
			t.Fatalf("missing full queue or outstanding %s", reason)
		}
		if reason == "agent update" {
			o.exec("UPDATE worker_agent_updates SET state='succeeded' WHERE id='upgrade'")
		}
	}
}

func TestMaintenanceStatusRequiresConsoleAdministrator(t *testing.T) {
	s := &Service{}
	for _, role := range []authz.Role{authz.Operator, authz.Viewer, authz.Scoped, authz.Requester, authz.Admin} {
		ctx := t.Context()
		if role == authz.Admin {
			ctx = approval.WithMCPToken(ctx, "synthetic", string(role))
		}
		if v, err := s.As(Actor{Role: role}).MaintenanceStatus(ctx); v != nil || !errors.Is(err, authz.ErrRole) {
			t.Fatalf("unexpected access for %s", role)
		}
	}
}
