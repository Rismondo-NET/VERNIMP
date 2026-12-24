package workerchan

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestProductionUnknownKeepsSlotAfterPlainPoll(t *testing.T) {
	t.Parallel()
	c, clk, original := newTestChannel(t)
	installAgentFixture(t, c)
	first := addProductionRolloutHost(t, c, 2, original)
	second := addProductionRolloutHost(t, c, 3, original)
	lease := rolloutPoll(t, c, first)
	rolloutDownload(t, c, first, lease)
	clk.Advance(agentUpdateWindow + time.Second)
	rolloutPoll(t, c, first)
	clk.Advance(time.Second)
	rolloutPoll(t, c, first)
	if offer := rolloutPoll(t, c, second); offer.ID != "" {
		t.Fatalf("plain poll released unknown slot: %s", offer.ID)
	}
	trial, err := c.PollBinary(t.Context(), first, "1.2.3", "", AgentPoll{Supported: true, UpdateID: lease.ID})
	if err != nil || trial.AgentAck != "" {
		t.Fatalf("an expired trial was treated as committed: %+v %v", trial, err)
	}
	ack, err := c.PollBinary(t.Context(), first, "1.2.3", "", AgentPoll{Supported: true, UpdateID: lease.ID, Committed: true})
	if err != nil || ack.AgentAck != lease.ID {
		t.Fatalf("late commit did not settle unknown slot: %+v %v", ack, err)
	}
	rolloutDownload(t, c, second, rolloutPoll(t, c, second))
}

func TestProductionManualOfferMustTakeSlot(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	digest := installAgentFixture(t, c)
	first := addProductionRolloutHost(t, c, 2, original)
	manual := addProductionRolloutHost(t, c, 3, original)
	rolloutDownload(t, c, first, rolloutPoll(t, c, first))
	ctx := t.Context()
	if err := c.SetAgentUpdatePolicy(ctx, "admin", manual.id, "manual"); err != nil {
		t.Fatal(err)
	}
	rolloutPoll(t, c, manual)
	release := approval.AgentRelease{Version: "1.2.3", SHA256: digest}
	if _, err := c.Approvals.Create(ctx, "admin", approval.CreateInput{Kind: approval.SingleUse, Action: AgentUpdate,
		Objects: []approval.Ref{{Type: "worker_host", ID: manual.id}, release.Ref()}}); err != nil {
		t.Fatal(err)
	}
	queued, err := c.QueueAgentUpdate(ctx, "admin", manual.id, AgentUpdateTarget{Version: release.Version, SHA256: digest})
	if err != nil || queued.ID == "" {
		t.Fatalf("queue approved update: %+v %v", queued, err)
	}
	if offer := rolloutPoll(t, c, manual); offer.ID != "" {
		t.Fatalf("approved manual update bypassed the slot limit: %s", offer.ID)
	}
}

func TestProductionLimitCanFallBelowInFlight(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	installAgentFixture(t, c)
	p1 := addProductionRolloutHost(t, c, 2, original)
	p2 := addProductionRolloutHost(t, c, 3, original)
	p3 := addProductionRolloutHost(t, c, 4, original)
	ctx := t.Context()
	if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: "automatic", ParallelLimit: 2}); err != nil {
		t.Fatal(err)
	}
	l1, l2 := rolloutPoll(t, c, p1), rolloutPoll(t, c, p2)
	rolloutDownload(t, c, p1, l1)
	if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: "automatic", ParallelLimit: 1}); err != nil {
		t.Fatalf("could not lower admission limit during trials: %v", err)
	}
	rolloutDownload(t, c, p2, l2)
	for _, item := range []struct {
		p Peer
		l Lease
	}{{p1, l1}, {p2, l2}} {
		if l := rolloutPoll(t, c, p3); l.ID != "" {
			t.Fatalf("host offered a new slot with active count at or above the limit: %s", l.ID)
		}
		if ack, err := c.PollBinary(ctx, item.p, "1.2.3", "", AgentPoll{Supported: true, UpdateID: item.l.ID}); err != nil || ack.AgentAck != item.l.ID {
			t.Fatalf("existing trial could not settle: %+v %v", ack, err)
		}
	}
	rolloutDownload(t, c, p3, rolloutPoll(t, c, p3))
}

func TestProductionHaltRefusesAlreadyLeasedDownload(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	digest := installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, original)
	l := rolloutPoll(t, c, p)
	if l.ID == "" {
		t.Fatal("expected an offered update")
	}
	if _, err := c.DB.SQL().ExecContext(t.Context(), `INSERT INTO production_agent_release_halts(version,sha256,host_id,update_id,halted_ms)
		VALUES('1.2.3',?,?,?,0)`, digest, p.id, l.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.AgentBinary(t.Context(), p, "1.2.3", l.Lease); !errors.Is(err, ErrLease) {
		t.Fatalf("halt did not independently block download: %v", err)
	}
}

func TestProductionHaltPreservesLabLeaseAndAuditsEachTransition(t *testing.T) {
	t.Parallel()
	c, _, lab := newTestChannel(t)
	digest := installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, lab)
	ctx := t.Context()
	if err := c.SetAutomaticAgentUpdates(ctx, "admin", true); err != nil {
		t.Fatal(err)
	}
	if err := c.SetAgentUpdatePolicy(ctx, "admin", lab.id, "automatic"); err != nil {
		t.Fatal(err)
	}
	labLease, prodLease := rolloutPoll(t, c, lab), rolloutPoll(t, c, p)
	rolloutDownload(t, c, p, prodLease)
	if ack, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true, UpdateID: prodLease.ID, RolledBack: true}); err != nil || ack.AgentAck != prodLease.ID {
		t.Fatalf("rollback: %+v %v", ack, err)
	}
	rolloutDownload(t, c, lab, labLease)
	if err := c.ClearProductionAgentReleaseHalt(ctx, "admin", AgentUpdateTarget{Version: "1.2.3", SHA256: digest}); err != nil {
		t.Fatal(err)
	}
	for action, actor := range map[string]string{"worker.agent_release_halted": p.id, "worker.agent_release_halt_cleared": "admin"} {
		var n int
		err := c.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action=? AND actor=? AND object_type='agent_release'
			AND json_extract(detail,'$.version')='1.2.3' AND json_extract(detail,'$.sha256')=?`, action, actor, digest).Scan(&n)
		if err != nil || n != 1 {
			t.Errorf("%s: expected one event, got %d: %v", action, n, err)
		}
	}
}

func TestClearMissingProductionHaltDoesNotAudit(t *testing.T) {
	t.Parallel()
	c, _, _ := newTestChannel(t)
	err := c.ClearProductionAgentReleaseHalt(t.Context(), "admin", AgentUpdateTarget{Version: "1.2.3", SHA256: strings.Repeat("a", 64)})
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("clearing an absent halt: %v", err)
	}
	var n int
	err = c.DB.SQL().QueryRowContext(t.Context(), `SELECT COUNT(*) FROM audit_log WHERE action='worker.agent_release_halt_cleared'`).Scan(&n)
	if err != nil || n != 0 {
		t.Fatalf("missing halt produced an audit event: %d %v", n, err)
	}
}

func TestProductionAutomaticOffersRetryBeforeAnyDownload(t *testing.T) {
	t.Parallel()
	for _, refused := range []bool{false, true} {
		name, expected := "expired", "agent_update_lease_expired"
		if refused {
			name, expected = "refused", "agent_update_download_refused"
		}
		t.Run(name, func(t *testing.T) {
			c, clk, original := newTestChannel(t)
			installAgentFixture(t, c)
			original.expires = clk.Now().Add(4 * time.Hour)
			p := addProductionRolloutHost(t, c, 2, original)
			lease := rolloutPoll(t, c, p)
			for i := 1; i <= 4; i++ {
				if lease.ID == "" {
					t.Fatalf("retry offer %d missing", i)
				}
				if refused {
					_, _, err := c.agentBinary(t.Context(), p, "1.2.3", lease.Lease, func(_ agentrelease.Artifact) (*agentrelease.File, error) {
						return nil, errors.New("fixture unavailable")
					})
					if !errors.Is(err, ErrUnavailable) {
						t.Fatalf("fixture refused download: %v", err)
					}
				} else {
					clk.Advance(AgentUpdateLeaseDuration)
				}
				if x := rolloutPoll(t, c, p); x.ID != "" {
					t.Fatalf("offered a retry without backoff: %s", x.ID)
				}
				if state, _, code := agentUpdateState(t, c, lease.ID); state != "cancelled" || code != expected {
					t.Errorf("failure kind %s: %s %s", name, state, code)
				}
				if i < 4 {
					base := [...]time.Duration{5 * time.Minute, 15 * time.Minute, 45 * time.Minute}[i-1]
					clk.Advance(base*4/5 - time.Millisecond)
					if x := rolloutPoll(t, c, p); x.ID != "" {
						t.Fatalf("retry offer %d preceded minimum backoff: %s", i+1, x.ID)
					}
					clk.Advance(base*2/5 + time.Millisecond)
				}
				lease = rolloutPoll(t, c, p)
			}
			if lease.ID != "" {
				t.Fatalf("exhausted retry budget offered another update: %s", lease.ID)
			}
			var n int
			var detail sql.NullString
			err := c.DB.SQL().QueryRowContext(t.Context(), `SELECT COUNT(*),MAX(message) FROM alerts
				WHERE object_id=? AND condition='agent_update_retries_exhausted' AND state='open'`, p.id).Scan(&n, &detail)
			if err != nil || n != 1 || !strings.Contains(detail.String, updateCauseSentences[expected]) {
				t.Fatalf("retry exhaustion did not open one alert with its cause: %d %q %v", n, detail.String, err)
			}
		})
	}
}

func TestProductionSlotsShowWaitingAndAuditReleaseAfterUnknown(t *testing.T) {
	t.Parallel()
	c, clk, original := newTestChannel(t)
	installAgentFixture(t, c)
	holder := addProductionRolloutHost(t, c, 2, original)
	original.expires = clk.Now().Add(2 * time.Hour)
	waiter := addProductionRolloutHost(t, c, 3, original)
	ctx := t.Context()
	since := store.T(store.Ms(clk.Now()))
	l := rolloutPoll(t, c, holder)
	rolloutDownload(t, c, holder, l)
	rolloutPoll(t, c, waiter)
	waiting, err := c.AgentUpdateStatus(ctx, waiter.id)
	if err != nil || !waiting.WaitingForSlot || waiting.PolicyCause == nil || waiting.PolicyCause.Code != updateSlotWaiting {
		t.Fatalf("waiting host status: %+v %v", waiting, err)
	}
	if err := c.ReleaseProductionAgentSlot(ctx, "admin", l.ID, "Checked host"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("active trial slot could be released: %v", err)
	}
	clk.Advance(agentUpdateWindow)
	if err := c.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	settings, err := c.ProductionAgentUpdateSettings(ctx)
	if err != nil || len(settings.Slots) != 1 {
		t.Fatalf("slot list: %+v %v", settings, err)
	}
	slot := settings.Slots[0]
	if slot.HostID != holder.id || slot.UpdateID != l.ID || slot.Version != "1.2.3" || slot.State != "unknown" || !slot.Since.Equal(since) {
		t.Fatalf("unknown trial slot: %+v", slot)
	}
	checkAlerts := func(want int) {
		t.Helper()
		var n int
		err := c.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE object_id=? AND condition=? AND state='open'`, holder.id, "agent_update_slot_stalled").Scan(&n)
		if err != nil || n != want {
			t.Fatalf("stalled slot alert count %d want %d: %v", n, want, err)
		}
	}
	clk.Advance(time.Hour - agentUpdateWindow - time.Second)
	if err := c.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	checkAlerts(0)
	clk.Advance(time.Second)
	for range 2 {
		if err := c.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	checkAlerts(1)
	if err := c.ReleaseProductionAgentSlot(ctx, "admin", l.ID, "   "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("blank release reason: %v", err)
	}
	reason := strings.Repeat("🟢", 512)
	if err := c.ReleaseProductionAgentSlot(ctx, "admin", l.ID, reason+"x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted more than 512 characters: %v", err)
	}
	if err := c.ReleaseProductionAgentSlot(ctx, "admin", l.ID, reason); err != nil {
		t.Fatal(err)
	}
	if state, _, code := agentUpdateState(t, c, l.ID); state != "unknown" || code != updateSlotReleased {
		t.Fatalf("release misstated the result: %s %s", state, code)
	}
	checkAlerts(0)
	released, err := c.ProductionAgentUpdateSettings(ctx)
	if err != nil || len(released.Slots) != 0 {
		t.Fatalf("released unknown slot is still held: %+v %v", released.Slots, err)
	}
	var auditReason, outcome string
	if err := c.DB.SQL().QueryRowContext(ctx, `SELECT json_extract(detail,'$.reason'),json_extract(detail,'$.outcome')
		FROM audit_log WHERE actor='admin' AND action='worker.agent_update_slot_released' AND object_id=?`, holder.id).
		Scan(&auditReason, &outcome); err != nil || auditReason != reason || outcome != "unresolved" {
		t.Fatalf("release audit: %q %q %v", auditReason, outcome, err)
	}
	rolloutDownload(t, c, waiter, rolloutPoll(t, c, waiter))
}

func TestProductionSettingsIdentifyMostRecentRestore(t *testing.T) {
	t.Parallel()
	c, _, _ := newTestChannel(t)
	ctx := t.Context()
	if err := c.Audit.Append(ctx, audit.Event{Actor: "system:restore", Action: "worker.production_agent_update_policy_set", ObjectType: "system", ObjectID: "settings"}); err != nil {
		t.Fatal(err)
	}
	settings, err := c.ProductionAgentUpdateSettings(ctx)
	if err != nil || settings.LastChange == nil || settings.LastChange.Source != "restore" {
		t.Fatalf("a recorded restore policy change was not shown: %+v %v", settings.LastChange, err)
	}
	if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: "manual", ParallelLimit: 1}); err != nil {
		t.Fatal(err)
	}
	if err := c.Audit.Append(ctx, audit.Event{Actor: "system:restore", Action: "backup.restored", ObjectType: "instance", ObjectID: "test"}); err != nil {
		t.Fatal(err)
	}
	settings, err = c.ProductionAgentUpdateSettings(ctx)
	if err != nil || settings.LastChange == nil || settings.LastChange.Source != "console" {
		t.Fatalf("a restore with no policy change superseded a console change: %+v %v", settings.LastChange, err)
	}
}

func TestProductionDefaultOffBlocksWaitingOfferAndRemainsVisible(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	digest := installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, original)
	ctx := t.Context()
	if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: "off", ParallelLimit: 1}); err != nil {
		t.Fatalf("set Off: %v", err)
	}
	if offer := rolloutPoll(t, c, p); offer.ID != "" || offer.AgentPolicy != "off" {
		t.Fatalf("Off host received work or the wrong policy: %s %s", offer.ID, offer.AgentPolicy)
	}
	status, err := c.AgentUpdateStatus(ctx, p.id)
	if err != nil || !status.UpdateAvailable || status.WaitingForSlot {
		t.Fatalf("Off host version or wait status: %+v %v", status, err)
	}
	// Isolate the admission guard from the normal eager cancellation by
	// inserting a stale queued record that predates the policy check.
	const queued = "wau_stale"
	if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO worker_agent_updates(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
		VALUES(?,?,'1.2.3','1.2.3',?,'1.2.2',1,'queued',0,0)`, queued, p.id, digest); err != nil {
		t.Fatal(err)
	}
	if offer := rolloutPoll(t, c, p); offer.ID != "" {
		t.Fatalf("Off host received a stale queued offer: %s", offer.ID)
	}
	if state, _, _ := agentUpdateState(t, c, queued); state != "queued" {
		t.Fatalf("Off host entered the offer path for a stale queued update: %s", state)
	}
}

func TestAgentDownloadRechecksOffWithoutRelyingOnCancellation(t *testing.T) {
	t.Parallel()
	c, _, p := newTestChannel(t)
	digest := installAgentFixture(t, c)
	ctx := t.Context()
	rolloutPoll(t, c, p)
	if _, err := c.Approvals.Create(ctx, "operator", approval.CreateInput{Kind: approval.SingleUse, Action: AgentUpdate,
		Objects: []approval.Ref{{Type: "worker_host", ID: p.id}, (approval.AgentRelease{Version: "1.2.3", SHA256: digest}).Ref()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.QueueAgentUpdate(ctx, "operator", p.id, AgentUpdateTarget{Version: "1.2.3", SHA256: digest}); err != nil {
		t.Fatal(err)
	}
	l := rolloutPoll(t, c, p)
	var opened *agentrelease.File
	data, _, err := c.agentBinary(ctx, p, "1.2.3", l.Lease, func(a agentrelease.Artifact) (*agentrelease.File, error) {
		// Isolate the download recheck from eager cancellation.
		if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_hosts SET agent_update_policy='off' WHERE id=?`, p.id); err != nil {
			t.Fatal(err)
		}
		var err error
		opened, err = c.AgentReleases.Open(a)
		return opened, err
	})
	if !errors.Is(err, ErrLease) || data != nil {
		t.Fatalf("download continued after switching Off: %v", err)
	}
	if err := opened.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("the refused download kept its file open: %v", err)
	}
}

func TestDownloadRequestedBeforeDeadlineKeepsRefusalCause(t *testing.T) {
	t.Parallel()
	c, clk, original := newTestChannel(t)
	installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, original)
	l := rolloutPoll(t, c, p)
	data, _, err := c.agentBinary(t.Context(), p, "1.2.3", l.Lease, func(agentrelease.Artifact) (*agentrelease.File, error) {
		clk.Advance(AgentUpdateLeaseDuration)
		if err := c.Sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
		return nil, errors.New("fixture stalled")
	})
	if !errors.Is(err, ErrLease) || data != nil {
		t.Fatalf("expired download returned bytes: %v", err)
	}
	if state, _, code := agentUpdateState(t, c, l.ID); state != "cancelled" || code != updateDownloadRefused {
		t.Fatalf("server lost the record of a requested download: %s %s", state, code)
	}
}

func TestDownloadCutOffIsOfferedAgain(t *testing.T) {
	t.Parallel()
	c, clk, original := newTestChannel(t)
	installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, original)
	cutOff := func(lease string) {
		t.Helper()
		if err := c.AgentDownloadCutOff(t.Context(), lease); err != nil {
			t.Fatal(err)
		}
	}
	l := rolloutPoll(t, c, p)
	cutOff(l.Lease) // nothing was sent yet
	if state, _, _ := agentUpdateState(t, c, l.ID); state != "leased" {
		t.Fatalf("state %s", state)
	}
	if err := closed(c.AgentBinary(t.Context(), p, "1.2.3", l.Lease)); err != nil {
		t.Fatal(err)
	}
	cutOff(l.Lease)
	if state, _, code := agentUpdateState(t, c, l.ID); state != "cancelled" || code != updateDownloadRefused {
		t.Fatalf("a cut off download is %s %s", state, code)
	}
	if _, _, err := c.AgentBinary(t.Context(), p, "1.2.3", l.Lease); !errors.Is(err, ErrLease) {
		t.Fatalf("the ended lease is still usable: %v", err)
	}
	if early := rolloutPoll(t, c, p); early.ID != "" {
		t.Fatal("offered again without a wait")
	}
	clk.Advance(agentOfferBackoff[0] * 2)
	again := rolloutPoll(t, c, p)
	if again.ID == "" || again.ID == l.ID {
		t.Fatalf("not offered again: %+v", again)
	}
	// Two downloads with one lease: the other one may have arrived whole.
	for range 2 {
		if err := closed(c.AgentBinary(t.Context(), p, "1.2.3", again.Lease)); err != nil {
			t.Fatal(err)
		}
	}
	cutOff(again.Lease)
	if state, _, _ := agentUpdateState(t, c, again.ID); state != "downloaded" {
		t.Fatalf("a download that may have arrived is %s", state)
	}
	clk.Advance(agentUpdateWindow)
	if err := c.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	cutOff(again.Lease)
	if state, _, _ := agentUpdateState(t, c, again.ID); state != "unknown" {
		t.Fatalf("an unknown outcome became %s", state)
	}
}

func TestProductionDefaultOffCancelsAutomaticAndManualOffersAndAudits(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	installAgentFixture(t, c)
	first := addProductionRolloutHost(t, c, 2, original)
	manual := addProductionRolloutHost(t, c, 3, original)
	ctx := t.Context()
	auto := rolloutPoll(t, c, first)
	rolloutPoll(t, c, manual)
	if auto.ID == "" {
		t.Fatal("automatic offer was missing")
	}
	update, err := queueApprovedAgentFixture(t, c, "admin", manual.id)
	if err != nil || update.Automatic {
		t.Fatalf("manual offer: %+v %v", update, err)
	}
	if err := c.SetProductionAgentUpdatePolicy(ctx, "off-admin", ProductionAgentUpdatePolicy{Default: "off", ParallelLimit: 1}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{auto.ID, update.ID} {
		if state, _, code := agentUpdateState(t, c, id); state != "cancelled" || code != updatePolicyChanged {
			t.Fatalf("switching Off left an offer in %s with cause %s", state, code)
		}
	}
	var before, after string
	err = c.DB.SQL().QueryRowContext(ctx, `SELECT json_extract(detail,'$.before.default'),json_extract(detail,'$.after.default')
		FROM audit_log WHERE actor='off-admin' AND action='worker.production_agent_update_policy_set'`).Scan(&before, &after)
	if err != nil || before != "automatic" || after != "off" {
		t.Fatalf("Off transition audit: %q %q %v", before, after, err)
	}
}

func TestProductionSlotsCountHostsWithMultipleLegacyUnknownUpdates(t *testing.T) {
	t.Parallel()
	c, _, original := newTestChannel(t)
	digest := installAgentFixture(t, c)
	holder := addProductionRolloutHost(t, c, 2, original)
	next := addProductionRolloutHost(t, c, 3, original)
	ctx := t.Context()
	for _, version := range []string{"1.0.1", "1.0.2"} {
		if _, err := c.DB.SQL().ExecContext(ctx, `INSERT INTO worker_agent_updates
			(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
			VALUES(?,?,?,?,?,'1.0.0',0,'unknown',0,0)`, "wau_"+version, holder.id, version, version, digest); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: "automatic", ParallelLimit: 2}); err != nil {
		t.Fatal(err)
	}
	if offer := rolloutPoll(t, c, next); offer.ID == "" {
		t.Fatal("two historical updates on one host consumed two slots")
	}
}
