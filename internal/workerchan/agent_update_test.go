package workerchan

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestAgentUpdateLeaseAllowsDownloadAndExplainsExpiry(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	installAgentFixture(t, c)
	ctx := t.Context()
	poll := func() Lease {
		t.Helper()
		l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	poll()
	if _, err := queueApprovedAgentFixture(t, c, "operator", p.id); err != nil {
		t.Fatal(err)
	}
	if l := poll(); l.Seconds < 300 {
		t.Errorf("software lease needs time to download and stage: %d seconds", l.Seconds)
	}
	clk.Advance(3 * time.Minute)
	poll()
	status, err := c.AgentUpdateStatus(ctx, p.id)
	if err != nil || status.Latest == nil || status.Latest.State != "leased" {
		t.Errorf("lease expired during the transfer budget: %+v, %v", status.Latest, err)
	}
	clk.Advance(3 * time.Minute)
	poll()
	status, err = c.AgentUpdateStatus(ctx, p.id)
	raw, marshalErr := json.Marshal(status.Latest)
	if err != nil || marshalErr != nil || !bytes.Contains(raw, []byte(`"code":"agent_update_lease_expired"`)) {
		t.Errorf("missing expiry cause in host status: %s (%v, %v)", raw, err, marshalErr)
	}
	var auditCode, sentence sql.NullString
	err = c.DB.SQL().QueryRowContext(ctx, `SELECT json_extract(detail,'$.cause_code'),json_extract(detail,'$.cause')
		FROM audit_log WHERE action='worker.agent_update_cancelled' AND object_id=?`, p.id).Scan(&auditCode, &sentence)
	if err != nil || auditCode.String != "agent_update_lease_expired" || sentence.String == "" {
		t.Errorf("missing expiry cause in audit: %v, %v, %v", auditCode, sentence, err)
	}
}

func TestAgentUpdateVersionGuards(t *testing.T) {
	t.Parallel()
	h := identity{Host: Host{Environment: "lab", AgentUpdatePolicy: "manual"}}
	if canUpdate(h, "1.3.0", "1.2.99") {
		t.Error("would offer a downgrade")
	}
	for _, tier := range []string{"production", "staging"} {
		h.Environment = tier
		if canUpdate(h, "1.0.0", "0.0.0-dev.abcdabcdabcd") {
			t.Errorf("would offer a dev executable in %s", tier)
		}
	}
}

func TestAgentDownloadRechecksPolicyAfterReadingArtifact(t *testing.T) {
	t.Parallel()
	c, _, p := newTestChannel(t)
	want := installAgentFixture(t, c)
	ctx := t.Context()
	if _, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := queueApprovedAgentFixture(t, c, "admin", p.id); err != nil {
		t.Fatal(err)
	}
	l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || l.Lease == "" {
		t.Fatalf("download lease missing: %v", err)
	}
	_, _, err = c.agentBinary(ctx, p, "1.2.3", l.Lease, func(a agentrelease.Artifact) (*agentrelease.File, error) {
		if a.SHA256 != want {
			t.Fatal("wrong release")
		}
		// This write needs the database while the release file is being read.
		deadline, cancel := clock.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := c.SetAgentUpdatePolicy(deadline, "admin", p.id, "off"); err != nil {
			t.Fatal(err)
		}
		return c.AgentReleases.Open(a)
	})
	if !errors.Is(err, ErrLease) {
		t.Fatalf("download ignored policy change: %v", err)
	}
}

func TestLegacyInspectNarrowsHostOnceAndCancelsWriteLease(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	token, secretID := seedLease(t, c, Operation{Kind: ImportPFX, Fingerprint: strings.Repeat("a", 64)}, clk.Now().Add(LeaseDuration))
	defer token.Zero()
	l, err := c.PollAgent(t.Context(), p, "1.2.2", ModeInspect)
	if err != nil || l.Mode != ModeInspect {
		t.Fatalf("first legacy mode = %+v, %v", l, err)
	}
	assertErased(t, c, secretID, "unknown")
	h, err := c.SetMode(t.Context(), "admin", p.id, ModeDeliver, func(*sql.Tx, Host) error { return nil })
	if err != nil || h.Mode != ModeDeliver {
		t.Fatal(h, err)
	}
	l, err = c.PollAgent(t.Context(), p, "1.2.2", ModeInspect)
	if err != nil || l.Mode != ModeDeliver {
		t.Fatalf("historical retry undid explicit delivery: %+v %v", l, err)
	}
}

func installAgentFixture(t *testing.T, c *Channel) string {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "1.2.3")
	data := []byte("agent bytes with signature")
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, file := range []struct{ name, content string }{
		{agentrelease.Binary, string(data)},
		{"release-manifest.json", fmt.Sprintf(`{"version":"1.2.3","agent_version":"1.2.3","files":{"vernimp-agent.exe":%q}}`, digest)},
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file.name), []byte(file.content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c.AgentReleases = agentrelease.Catalog{Directory: base, Current: "1.2.3"}
	c.Approvals = &approval.Service{DB: c.DB, Audit: c.Audit, Clock: c.Clock}
	return digest
}

func TestAgentUpdateInInspectAndConfirmedBySuccessPoll(t *testing.T) {
	t.Parallel()
	c, _, p := newTestChannel(t)
	want := installAgentFixture(t, c)
	ctx := t.Context()
	if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET mode='inspect'`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil {
		t.Fatal(err)
	}
	update, err := queueApprovedAgentFixture(t, c, "operator", p.id)
	if err != nil || update.State != "queued" {
		t.Fatalf("queue: %+v %v", update, err)
	}
	if legacy, err := c.Poll(ctx, p, "1.2.2"); err != nil || legacy.ID != "" {
		t.Fatalf("legacy poll: %+v %v", legacy, err)
	}
	lease, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || lease.ID != update.ID || lease.Operation.AgentUpdate == nil || lease.Mode != ModeInspect {
		t.Fatalf("update poll: %+v %v", lease, err)
	}
	if _, _, err := c.AgentBinary(ctx, p, "1.2.3", "other_lease"); !errors.Is(err, ErrLease) {
		t.Fatalf("mismatched lease: %v", err)
	}
	file, hash, err := c.AgentBinary(ctx, p, "1.2.3", lease.Lease)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(file)
	if err != nil || file.Close() != nil || hash != want || string(data) != "agent bytes with signature" || file.Size != int64(len(data)) {
		t.Fatalf("download: %q %q %v", data, hash, err)
	}
	if got, err := c.PollBinary(ctx, p, "1.2.3", "", AgentPoll{Supported: true}); err != nil || got.AgentAck != "" {
		t.Fatalf("unrelated poll: %+v %v", got, err)
	}
	for range 2 {
		got, err := c.PollBinary(ctx, p, "1.2.3", "", AgentPoll{Supported: true, UpdateID: lease.ID})
		if err != nil || got.AgentAck != lease.ID || got.Mode != ModeInspect || got.ID != "" || got.AgentPolicy != "manual" {
			t.Fatalf("confirmation: %+v %v", got, err)
		}
	}
	status, err := c.AgentUpdateStatus(ctx, p.id)
	if err != nil || status.Latest.State != "succeeded" || status.Available != "1.2.3" {
		t.Fatalf("status: %+v %v", status, err)
	}
}

// closed closes a download that only its outcome is asked of.
func closed(file *agentrelease.File, _ string, err error) error {
	if file != nil {
		err = errors.Join(err, file.Close())
	}
	return err
}

func agentUpdateState(t *testing.T, c *Channel, id string) (state string, deadline int64, cause string) {
	t.Helper()
	if err := c.DB.SQL().QueryRowContext(t.Context(), `SELECT state,deadline_ms,cause_code FROM worker_agent_updates WHERE id=?`, id).Scan(&state, &deadline, &cause); err != nil {
		t.Fatal(err)
	}
	return
}

func TestAgentDownloadRequiresMatchingLeaseAndDigest(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	installAgentFixture(t, c)
	ctx := t.Context()
	if _, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil {
		t.Fatal(err)
	}
	u, err := queueApprovedAgentFixture(t, c, "operator", p.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.AgentBinary(ctx, p, "1.2.3", "wls_none"); !errors.Is(err, ErrLease) {
		t.Fatalf("download before lease: %v", err)
	}
	l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || l.Lease == "" || l.Seconds != 300 {
		t.Fatalf("download lease missing or invalid duration %d: %v", l.Seconds, err)
	}
	if err := closed(c.AgentBinary(ctx, p, "1.2.4", l.Lease)); err == nil {
		t.Fatal("download for a different version accepted")
	}
	other := p
	other.id = "wrk_other"
	if err := closed(c.AgentBinary(ctx, other, "1.2.3", l.Lease)); err == nil {
		t.Fatal("download for another peer accepted")
	}
	// The same length, so that only the digest tells.
	installed := filepath.Join(c.AgentReleases.Directory, "1.2.3", agentrelease.Binary)
	if err := os.WriteFile(installed, []byte("tampered bytes, same length"[:26]), 0o644); err != nil {
		t.Fatal(err)
	}
	if file, _, err := c.AgentBinary(ctx, p, "1.2.3", l.Lease); !errors.Is(err, ErrUnavailable) || file != nil {
		t.Fatalf("tampered bytes: %v", err)
	}
	if err := os.WriteFile(installed, []byte("agent bytes with signature"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, _, code := agentUpdateState(t, c, u.ID); st != "cancelled" || code != updateDownloadRefused {
		t.Fatalf("tampered read recorded %s %s", st, code)
	}
	if _, _, err := c.AgentBinary(ctx, p, "1.2.3", l.Lease); !errors.Is(err, ErrLease) {
		t.Fatalf("refused lease was still usable: %v", err)
	}
	u, err = queueApprovedAgentFixture(t, c, "operator", p.id)
	if err != nil {
		t.Fatal(err)
	}
	l, err = c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || l.ID != u.ID {
		t.Fatalf("fresh lease: %+v %v", l, err)
	}
	if err := closed(c.AgentBinary(ctx, p, "1.2.3", l.Lease)); err != nil {
		t.Fatal(err)
	}
	st, first, _ := agentUpdateState(t, c, u.ID)
	if st != "downloaded" {
		t.Fatalf("state %s", st)
	}
	clk.Advance(5 * time.Minute)
	if err := closed(c.AgentBinary(ctx, p, "1.2.3", l.Lease)); err != nil {
		t.Fatal(err)
	}
	if _, again, _ := agentUpdateState(t, c, u.ID); again != first {
		t.Fatalf("repeat download extended the window: %d -> %d", first, again)
	}
	clk.Advance(agentUpdateWindow)
	if _, _, err := c.AgentBinary(ctx, p, "1.2.3", l.Lease); !errors.Is(err, ErrLease) {
		t.Fatalf("download after window: %v", err)
	}
}

func TestAgentDownloadDeadlineExpiresAtLeaseEnd(t *testing.T) {
	t.Parallel()
	c, clk, p := newTestChannel(t)
	installAgentFixture(t, c)
	ctx := t.Context()
	if _, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil {
		t.Fatal(err)
	}
	u, err := queueApprovedAgentFixture(t, c, "operator", p.id)
	if err != nil {
		t.Fatal(err)
	}
	l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || l.Lease == "" {
		t.Fatalf("download lease missing: %v", err)
	}
	clk.Advance(AgentUpdateLeaseDuration)
	if _, _, err := c.AgentBinary(ctx, p, "1.2.3", l.Lease); !errors.Is(err, ErrLease) {
		t.Fatalf("download at lease end: %v", err)
	}
	again, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || again.ID != "" {
		t.Fatalf("poll after expiry returned update %q: %v", again.ID, err)
	}
	if st, _, cause := agentUpdateState(t, c, u.ID); st != "cancelled" || cause != updateLeaseExpired {
		t.Fatalf("expired lease: %s %q", st, cause)
	}
}

func TestDisablingHostAgentUpdatesCancelsItsLease(t *testing.T) {
	t.Parallel()
	c, _, p := newTestChannel(t)
	installAgentFixture(t, c)
	ctx := t.Context()
	if _, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil {
		t.Fatal(err)
	}
	u, err := queueApprovedAgentFixture(t, c, "operator", p.id)
	if err != nil {
		t.Fatal(err)
	}
	l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || l.Lease == "" {
		t.Fatalf("download lease missing: %v", err)
	}
	if err := c.SetAgentUpdatePolicy(ctx, "admin", p.id, "off"); err != nil {
		t.Fatal(err)
	}
	if st, _, cause := agentUpdateState(t, c, u.ID); st != "cancelled" || cause != updatePolicyChanged {
		t.Fatalf("policy off: %s %q", st, cause)
	}
	var n int
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='worker.agent_update_cancelled'
		AND json_extract(detail,'$.update')=? AND json_extract(detail,'$.cause_code')=?`, u.ID, updatePolicyChanged).Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit rows %d %v", n, err)
	}
	if _, _, err := c.AgentBinary(ctx, p, "1.2.3", l.Lease); !errors.Is(err, ErrLease) {
		t.Fatalf("download after cancel: %v", err)
	}
}

func TestProductionAgentUpdateSpendsApprovalOnce(t *testing.T) {
	t.Parallel()
	c, _, p := newTestChannel(t)
	digest := installAgentFixture(t, c)
	release := approval.AgentRelease{Version: "1.2.3", SHA256: digest}.Ref()
	ctx := t.Context()
	if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment='production',production_agent_update_override='manual' WHERE id=?`, p.id); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr)
		VALUES('wrk_other','other.test','127.0.0.2','production','other','active',0,X'')`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.QueueAgentUpdate(ctx, "operator", p.id, AgentUpdateTarget{Version: "1.2.3"}); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("queue without approval: %v", err)
	}

	if _, err := c.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: AgentUpdate,
		Objects: []approval.Ref{{Type: "worker_host", ID: "wrk_other"}, release}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.QueueAgentUpdate(ctx, "operator", p.id, AgentUpdateTarget{Version: "1.2.3"}); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("other host's approval covered this host: %v", err)
	}
	a, err := c.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: AgentUpdate,
		Objects: []approval.Ref{{Type: "worker_host", ID: p.id}, release}})
	if err != nil {
		t.Fatal(err)
	}
	u, err := c.QueueAgentUpdate(ctx, "operator", p.id, AgentUpdateTarget{Version: "1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	var state, usedBy string
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT state,used_by FROM approvals WHERE id=?`, a.ID).Scan(&state, &usedBy); err != nil || state != "used" || usedBy != u.ID {
		t.Fatalf("approval not spent on the update: %s %s %v", state, usedBy, err)
	}
	l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
	if err != nil || l.ID != u.ID {
		t.Fatalf("approved production update not offered, got %q: %v", l.ID, err)
	}
	if err := closed(c.AgentBinary(ctx, p, "1.2.3", l.Lease)); err != nil {
		t.Fatalf("approved download: %v", err)
	}
	if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_agent_updates SET sha256=? WHERE id=?`, strings.Repeat("f", 64), u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.agentBinary(ctx, p, "1.2.3", l.Lease, func(agentrelease.Artifact) (*agentrelease.File, error) {
		t.Fatal("an approval spent on different bytes allowed reading the release")
		return nil, nil
	}); !errors.Is(err, ErrLease) {
		t.Fatalf("download with changed digest: %v", err)
	}
	if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_agent_updates SET state='rolled_back' WHERE id=?`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.QueueAgentUpdate(ctx, "operator", p.id, AgentUpdateTarget{Version: "1.2.3"}); !errors.Is(err, approval.ErrRequired) {
		t.Fatalf("spent approval reused: %v", err)
	}
}

func TestProductionManualPolicyRefusesAutomaticOfferAndDownload(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"queued", "leased"} {
		t.Run(stage, func(t *testing.T) {
			c, clk, p := newTestChannel(t)
			digest := installAgentFixture(t, c)
			ctx := t.Context()
			if _, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true}); err != nil {
				t.Fatal(err)
			}
			if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment='production',production_agent_update_override='manual' WHERE id=?`, p.id); err != nil {
				t.Fatal(err)
			}
			if err := c.SetAutomaticAgentUpdates(ctx, "admin", true); err != nil {
				t.Fatal(err)
			}
			// Even a spent approval for the exact bytes cannot authorize a
			// production update marked automatic.
			a, err := c.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: AgentUpdate,
				Objects: []approval.Ref{{Type: "worker_host", ID: p.id}, {Type: approval.AgentReleaseType, ID: "1.2.3 sha256:" + digest}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE approvals SET state='used',used_ms=?,used_by='wau_auto' WHERE id=?`, store.Ms(clk.Now()), a.ID); err != nil {
				t.Fatal(err)
			}
			lease, deadline := "", int64(0)
			if stage == "leased" {
				lease, deadline = "wls_preexisting", store.Ms(clk.Now().Add(AgentUpdateLeaseDuration))
			}
			if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,approval_id,state,created_ms,updated_ms,lease,deadline_ms)
				VALUES('wau_auto',?,'1.2.3','1.2.3',?,'1.2.2',1,?,?,0,0,?,?)`, p.id, digest, a.ID, stage, lease, deadline); err != nil {
				t.Fatal(err)
			}
			if stage == "leased" {
				if _, _, err := c.AgentBinary(ctx, p, "1.2.3", lease); !errors.Is(err, ErrLease) {
					t.Fatalf("production automatic download: %v", err)
				}
				return
			}
			l, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true})
			if err != nil || l.ID != "" {
				t.Fatalf("production automatic poll returned update %q: %v", l.ID, err)
			}
			if st, _, cause := agentUpdateState(t, c, "wau_auto"); st != "cancelled" || cause != updatePermissionChanged {
				t.Fatalf("production automatic row: %s %q", st, cause)
			}
		})
	}
}

func TestLabAndStagingOfferAutomaticAgentUpdates(t *testing.T) {
	t.Parallel()
	for _, env := range []string{"lab", "staging"} {
		t.Run(env, func(t *testing.T) {
			c, _, p := newTestChannel(t)
			installAgentFixture(t, c)
			ctx := t.Context()
			if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET environment=? WHERE id=?`, env, p.id); err != nil {
				t.Fatal(err)
			}
			if err := c.SetAgentUpdatePolicy(ctx, "admin", p.id, "automatic"); err != nil {
				t.Fatal(err)
			}
			if err := c.SetAutomaticAgentUpdates(ctx, "admin", true); err != nil {
				t.Fatal(err)
			}
			poll := AgentPoll{Supported: true, LocalKeys: true, WindowsPayloadVersion: localKeysPayload}
			// A computer able to make keys still receives newer releases, never
			// the same advertised release when it already runs a later version.
			if old, err := c.PollBinary(ctx, p, "1.3.0", "", poll); err != nil || old.Operation.AgentUpdate != nil {
				t.Fatalf("%s offered an automatic downgrade: %v", env, err)
			}
			l, err := c.PollBinary(ctx, p, "1.2.2", "", poll)
			if err != nil || l.ID == "" || l.Operation.AgentUpdate == nil {
				t.Fatalf("%s automatic not offered, got %q: %v", env, l.ID, err)
			}
		})
	}
}

func queueApprovedAgentFixture(t *testing.T, c *Channel, actor, host string) (AgentUpdateView, error) {
	t.Helper()
	a, err := c.AgentReleases.Latest()
	if err != nil {
		t.Fatal(err)
	}
	scope := approval.AgentRelease{Version: a.Version, SHA256: a.SHA256}
	if _, err := c.Approvals.Create(t.Context(), actor, approval.CreateInput{Kind: approval.SingleUse, Action: AgentUpdate,
		Objects: []approval.Ref{{Type: "worker_host", ID: host}, scope.Ref()}}); err != nil {
		t.Fatal(err)
	}
	return c.QueueAgentUpdate(t.Context(), actor, host, AgentUpdateTarget{Version: a.Version, SHA256: a.SHA256})
}
