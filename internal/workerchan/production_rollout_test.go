package workerchan

import (
	"errors"
	"fmt"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func addProductionRolloutHost(t *testing.T, c *Channel, n int, original Peer) Peer {
	t.Helper()
	p := Peer{id: fmt.Sprintf("wrk_rollout_%d", n), serial: "1", fingerprint: fmt.Sprintf("%064x", n),
		address: fmt.Sprintf("192.0.2.%d", n), expires: original.expires}
	if _, err := c.DB.SQL().ExecContext(t.Context(), `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,serial,expires_ms,mode)
		VALUES(?,?,?,'production',?,'active',?,X'',?,?,'inspect')`, p.id, p.id+".test", p.address, p.fingerprint, store.Ms(c.Clock.Now()), p.serial, store.Ms(p.expires)); err != nil {
		t.Fatal(err)
	}
	return p
}

func rolloutPoll(t *testing.T, c *Channel, p Peer) Lease {
	t.Helper()
	l, err := c.PollBinary(t.Context(), p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func rolloutDownload(t *testing.T, c *Channel, p Peer, l Lease) {
	t.Helper()
	if l.ID == "" {
		t.Fatal("expected an update offer")
	}
	if err := closed(c.AgentBinary(t.Context(), p, "1.2.3", l.Lease)); err != nil {
		t.Fatal(err)
	}
}

func TestProductionDefaultOffersAndCommitsAgentRelease(t *testing.T) {
	t.Parallel()
	c, _, p := newTestChannel(t)
	digest := installAgentFixture(t, c)
	ctx := t.Context()
	if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment='production' WHERE id=?`, p.id); err != nil {
		t.Fatal(err)
	}
	lease, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || lease.AgentPolicy != "automatic" || lease.ID == "" {
		t.Fatalf("default policy %q, offered update %q: %v", lease.AgentPolicy, lease.ID, err)
	}
	if target := lease.Operation.AgentUpdate; target == nil || target.Version != "1.2.3" || target.SHA256 != digest {
		t.Fatalf("unexpected release: %+v", target)
	}
	if lease.AgentRollbackOverride != "" {
		t.Fatal("automatic policy can't override a locally rolled-back digest")
	}
	if err := closed(c.AgentBinary(ctx, p, "1.2.3", lease.Lease)); err != nil {
		t.Fatal(err)
	}
	ack, err := c.PollBinary(ctx, p, "1.2.3", "", AgentPoll{Supported: true, UpdateID: lease.ID})
	if err != nil || ack.AgentAck != lease.ID {
		t.Fatalf("update acknowledgement %q: %v", ack.AgentAck, err)
	}
	if state, _, _ := agentUpdateState(t, c, lease.ID); state != "succeeded" {
		t.Fatalf("automatic update ended in %q", state)
	}
}

func TestProductionManualOverrideNeedsExactSingleUseApproval(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	digest := installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, original)
	ctx := t.Context()
	if err := c.SetAgentUpdatePolicy(ctx, "admin", p.id, "manual"); err != nil {
		t.Fatal(err)
	}
	if lease := rolloutPoll(t, c, p); lease.AgentPolicy != "manual" || lease.ID != "" {
		t.Fatalf("manual override: policy %q, automatic offer %q", lease.AgentPolicy, lease.ID)
	}
	request := AgentUpdateTarget{Version: "1.2.3", SHA256: digest}
	if _, err := c.QueueAgentUpdate(ctx, "admin", p.id, request); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("manual request without approval: %v", err)
	}
	if _, err := c.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: AgentUpdate,
		Objects: []approval.Ref{{Type: "worker_host", ID: p.id}, (approval.AgentRelease{Version: request.Version, SHA256: request.SHA256}).Ref()}}); err != nil {
		t.Fatal(err)
	}
	queued, err := c.QueueAgentUpdate(ctx, "admin", p.id, request)
	if err != nil || queued.ID == "" || queued.Automatic {
		t.Fatalf("manual update: %+v %v", queued, err)
	}
	rolloutDownload(t, c, p, rolloutPoll(t, c, p))
}

func TestProductionPolicyChangesCancelWaitingAutomaticOffersAndAudit(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	digest := installAgentFixture(t, c)
	inherited := addProductionRolloutHost(t, c, 2, original)
	override := addProductionRolloutHost(t, c, 3, original)
	ctx := t.Context()
	if err := c.SetAgentUpdatePolicy(ctx, "admin", override.id, "automatic"); err != nil {
		t.Fatal(err)
	}
	for _, h := range []Peer{inherited, override} {
		if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
			VALUES(?,?,'1.2.3','1.2.3',?,'1.2.2',1,'queued',0,0)`, "wau_"+h.id, h.id, digest); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: "manual", ParallelLimit: 2}); err != nil {
		t.Fatal(err)
	}
	if state, _, code := agentUpdateState(t, c, "wau_"+inherited.id); state != "cancelled" || code != updatePolicyChanged {
		t.Fatalf("default policy change left inherited offer in %q with cause %q", state, code)
	}
	if state, _, _ := agentUpdateState(t, c, "wau_"+override.id); state != "queued" {
		t.Fatalf("default policy changed an explicit automatic override: %q", state)
	}
	if err := c.SetAgentUpdatePolicy(ctx, "admin", override.id, "manual"); err != nil {
		t.Fatal(err)
	}
	if state, _, code := agentUpdateState(t, c, "wau_"+override.id); state != "cancelled" || code != updatePolicyChanged {
		t.Fatalf("host policy change left explicit offer in %q with cause %q", state, code)
	}
	var n int
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log
		WHERE actor='admin' AND ((action='worker.production_agent_update_policy_set'
		AND json_extract(detail,'$.before.default')='automatic' AND json_extract(detail,'$.after.default')='manual'
		AND json_extract(detail,'$.before.parallel_limit')=1 AND json_extract(detail,'$.after.parallel_limit')=2)
		OR (action='worker.agent_update_policy_set' AND object_id=? AND json_extract(detail,'$.before.effective')='automatic'
		AND json_extract(detail,'$.after.effective')='manual' AND json_extract(detail,'$.after.source')='override'))`, override.id).Scan(&n); err != nil || n != 2 {
		t.Fatalf("expected both before-and-after policy audit rows, got %d: %v", n, err)
	}
}

func TestProductionAgentBrakeLimitsConcurrentTrials(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	installAgentFixture(t, c)
	first := addProductionRolloutHost(t, c, 2, original)
	second := addProductionRolloutHost(t, c, 3, original)
	l := rolloutPoll(t, c, first)
	rolloutDownload(t, c, first, l)
	if waiting := rolloutPoll(t, c, second); waiting.ID != "" {
		t.Fatalf("production brake allowed a second offer: %s", waiting.ID)
	}
	if _, err := c.PollBinary(t.Context(), first, "1.2.3", "", AgentPoll{Supported: true, UpdateID: l.ID}); err != nil {
		t.Fatal(err)
	}
	rolloutDownload(t, c, second, rolloutPoll(t, c, second))
}

func TestProductionRollbackHaltsReleaseUntilAdministratorClearsIt(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	digest := installAgentFixture(t, c)
	first := addProductionRolloutHost(t, c, 2, original)
	second := addProductionRolloutHost(t, c, 3, original)
	third := addProductionRolloutHost(t, c, 4, original)
	ctx := t.Context()
	if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: "automatic", ParallelLimit: 2}); err != nil {
		t.Fatal(err)
	}
	l := rolloutPoll(t, c, first)
	rolloutDownload(t, c, first, l)
	waiting := rolloutPoll(t, c, second)
	if waiting.ID == "" {
		t.Fatal("second host did not use the increased limit")
	}
	rollback := AgentPoll{Supported: true, UpdateID: l.ID, RolledBack: true}
	for range 2 {
		ack, err := c.PollBinary(ctx, first, "1.2.2", "", rollback)
		if err != nil || ack.AgentAck != l.ID {
			t.Fatalf("rollback acknowledgement %q: %v", ack.AgentAck, err)
		}
	}
	if state, _, code := agentUpdateState(t, c, waiting.ID); state != "cancelled" || code != updateReleaseHalted {
		t.Fatalf("waiting release: %q %q", state, code)
	}
	if _, _, err := c.AgentBinary(ctx, second, "1.2.3", waiting.Lease); !errors.Is(err, ErrLease) {
		t.Fatalf("halt permitted a pending download: %v", err)
	}
	if blocked := rolloutPoll(t, c, third); blocked.ID != "" {
		t.Fatalf("halt permitted a new offer: %s", blocked.ID)
	}
	var n int
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM worker_agent_updates WHERE host_id=?`, third.id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("halt recorded a new automatic attempt: %d %v", n, err)
	}
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE condition=? AND state='open'`, cause.AgentUpdateReleaseHalted).Scan(&n); err != nil || n != 1 {
		t.Fatalf("expected one open rollout alert, got %d: %v", n, err)
	}
	request := AgentUpdateTarget{Version: "1.2.3", SHA256: digest}
	if _, err := c.QueueAgentUpdate(ctx, "admin", third.id, request); !errors.Is(err, ErrAgentUpdateReleaseHalted) {
		t.Fatalf("manual request bypassed the halted release: %v", err)
	}
	if err := c.ClearProductionAgentReleaseHalt(ctx, "admin", request); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PollBinary(ctx, first, "1.2.2", "", rollback); err != nil {
		t.Fatal(err)
	}
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE condition=? AND state='open'`, cause.AgentUpdateReleaseHalted).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rollout alert did not stay closed: %d %v", n, err)
	}
	rolloutDownload(t, c, second, rolloutPoll(t, c, second))
	rolloutDownload(t, c, third, rolloutPoll(t, c, third))
}
