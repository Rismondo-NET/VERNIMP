package workerchan

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestFinishedAgentUpdateClosesStalledSlotAlert(t *testing.T) {
	t.Parallel()
	for _, rollback := range []bool{false, true} {
		name, version := "committed", "1.2.3"
		if rollback {
			name, version = "rolled_back", "1.2.2"
		}
		t.Run(name, func(t *testing.T) {
			c, clk, template := newTestChannel(t)
			installAgentFixture(t, c)
			template.expires = clk.Now().Add(4 * time.Hour)
			p := addProductionRolloutHost(t, c, 2, template)
			l := rolloutPoll(t, c, p)
			rolloutDownload(t, c, p, l)
			clk.Advance(time.Hour)
			if err := c.Sweep(t.Context()); err != nil {
				t.Fatal(err)
			}
			requireAgentAlert(t, c, p.id, cause.AgentUpdateSlotStalled, true)
			ack, err := c.PollBinary(t.Context(), p, version, "", AgentPoll{
				Supported: true, UpdateID: l.ID, Committed: !rollback, RolledBack: rollback,
			})
			if err != nil || ack.AgentAck != l.ID {
				t.Fatalf("settling the slot: %+v %v", ack, err)
			}
			requireAgentAlert(t, c, p.id, cause.AgentUpdateSlotStalled, false)
		})
	}
}

func TestSuccessfulAgentDownloadClosesExhaustedRetryAlert(t *testing.T) {
	t.Parallel()
	c, _, template := newTestChannel(t)
	installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, template)
	l := rolloutPoll(t, c, p)
	raiseAgentRetryAlert(t, c, p.id)
	rolloutDownload(t, c, p, l)
	requireAgentAlert(t, c, p.id, cause.AgentUpdateRetriesExhausted, false)
}

func TestAgentOfferRetryDelayUsesBoundedJitter(t *testing.T) {
	t.Parallel()
	for i, base := range []time.Duration{5 * time.Minute, 15 * time.Minute, 45 * time.Minute} {
		below, above := false, false
		for _, id := range []string{"wau_a", "wau_b", "wau_c", "wau_d", "wau_e", "wau_f", "wau_g", "wau_h"} {
			delay := agentOfferRetryDelay(i+1, id)
			if delay < base*4/5 || delay > base*6/5 {
				t.Fatalf("retry %d: %s is outside ±20%% of %s", i+1, delay, base)
			}
			below, above = below || delay < base, above || delay > base
		}
		if !below || !above {
			t.Fatalf("retry %d did not use jitter on both sides of %s", i+1, base)
		}
	}
}

func TestChangingAgentPolicyClosesExhaustedRetryAlertWithReason(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"manual", "off"} {
		t.Run(mode, func(t *testing.T) {
			c, _, template := newTestChannel(t)
			installAgentFixture(t, c)
			inherited := addProductionRolloutHost(t, c, 2, template)
			override := addProductionRolloutHost(t, c, 3, template)
			ctx := t.Context()
			if err := c.SetAgentUpdatePolicy(ctx, "admin", override.id, "automatic"); err != nil {
				t.Fatal(err)
			}
			raiseAgentRetryAlert(t, c, inherited.id)
			raiseAgentRetryAlert(t, c, override.id)
			if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: mode, ParallelLimit: 1}); err != nil {
				t.Fatal(err)
			}
			requireAgentAlert(t, c, inherited.id, cause.AgentUpdateRetriesExhausted, false)
			requireAgentAlert(t, c, override.id, cause.AgentUpdateRetriesExhausted, true)
			if err := c.SetAgentUpdatePolicy(ctx, "admin", override.id, mode); err != nil {
				t.Fatal(err)
			}
			requireAgentAlert(t, c, override.id, cause.AgentUpdateRetriesExhausted, false)
			for _, host := range []string{inherited.id, override.id} {
				var reason string
				err := c.DB.SQL().QueryRowContext(ctx, `SELECT json_extract(detail,'$.reason') FROM audit_log
					WHERE action='alert.closed' AND object_id=? AND json_extract(detail,'$.condition')=?`,
					host, cause.AgentUpdateRetriesExhausted).Scan(&reason)
				if err != nil || !strings.Contains(reason, "changed to "+mode) {
					t.Fatalf("audit closure reason = %q: %v", reason, err)
				}
			}
		})
	}
}

func TestAgentRollbackRefusalPreventsRetries(t *testing.T) {
	t.Parallel()
	for _, before := range []bool{false, true} {
		name := "after_sweep"
		if before {
			name = "during_lease"
		}
		t.Run(name, func(t *testing.T) {
			c, clk, template := newTestChannel(t)
			hash := installAgentFixture(t, c)
			template.expires = clk.Now().Add(4 * time.Hour)
			p := addProductionRolloutHost(t, c, 2, template)
			l := rolloutPoll(t, c, p)
			ctx := t.Context()
			if !before {
				clk.Advance(AgentUpdateLeaseDuration)
				if err := c.Sweep(ctx); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				result, err := c.PollBinary(ctx, p, "1.2.2", "", AgentPoll{Supported: true, UpdateID: l.ID, RollbackRefused: true})
				if err != nil || result.AgentAck != l.ID {
					t.Fatalf("refusal was not acknowledged: %+v %v", result, err)
				}
			}
			if state, _, code := agentUpdateState(t, c, l.ID); state != "cancelled" || code != cause.AgentUpdateRollbackRefused {
				t.Fatalf("rollback refusal classified as %s %s", state, code)
			}
			failures, err := readAgentOfferFailures(ctx, c.DB.SQL(), p.id, AgentUpdateTarget{Version: "1.2.3", SHA256: hash})
			if err != nil || failures != 0 {
				t.Fatalf("rollback refusal counted as a download failure: %d %v", failures, err)
			}
			var events int
			err = c.DB.SQL().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log WHERE action='worker.agent_update_refused'
				AND object_id=? AND json_extract(detail,'$.cause_code')=?`, p.id, cause.AgentUpdateRollbackRefused).Scan(&events)
			if err != nil || events != 1 {
				t.Fatalf("expected one refusal event, got %d: %v", events, err)
			}
			clk.Advance(time.Hour)
			if offer := rolloutPoll(t, c, p); offer.ID != "" {
				t.Fatalf("an automatic retry followed the local rollback refusal: %s", offer.ID)
			}
		})
	}
}

func TestAgentRollbackRefusalAppliesOnlyToOfferingHostAndBeforeDownloadRequest(t *testing.T) {
	t.Parallel()
	c, _, other := newTestChannel(t)
	installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, other)
	l := rolloutPoll(t, c, p)
	ctx := t.Context()
	report := AgentPoll{Supported: true, UpdateID: l.ID, RollbackRefused: true}
	if _, err := c.PollBinary(ctx, other, "1.2.2", "", report); err != nil {
		t.Fatal(err)
	}
	if state, _, _ := agentUpdateState(t, c, l.ID); state != "leased" {
		t.Fatalf("another host changed the update state to %s", state)
	}
	err := closed(c.agentBinary(ctx, p, "1.2.3", l.Lease, func(a agentrelease.Artifact) (*agentrelease.File, error) {
		// The server recorded that bytes were requested before opening the
		// artifact. A contradictory report must preserve that intent.
		if _, err := c.PollBinary(ctx, p, "1.2.2", "", report); err != nil {
			return nil, err
		}
		return c.AgentReleases.Open(a)
	}))
	if err != nil {
		t.Fatalf("rollback refusal changed an update after download was requested: %v", err)
	}
	if state, _, code := agentUpdateState(t, c, l.ID); state != "downloaded" || code != "" {
		t.Fatalf("download intent was lost: %s %s", state, code)
	}
}

func TestMigratedUnknownTrialAlertsOnNextSweep(t *testing.T) {
	t.Parallel()
	c, clk, template := newTestChannel(t)
	p := addProductionRolloutHost(t, c, 2, template)
	addPriorUnknownTrial(t, c, p.id, clk.Now())
	ctx := t.Context()
	if _, err := c.DB.SQL().ExecContext(ctx, `UPDATE worker_agent_updates SET slot_stall_on_upgrade=1 WHERE host_id=?`, p.id); err != nil {
		t.Fatal(err)
	}
	if err := c.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	requireAgentAlert(t, c, p.id, cause.AgentUpdateSlotStalled, true)
}

func TestProductionHostUnknownBlocksItsOwnNewOffer(t *testing.T) {
	t.Parallel()
	c, clk, template := newTestChannel(t)
	installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, template)
	// Use a different release and leave a fleet slot free. Only the host's
	// own unresolved trial should prevent this offer.
	addPriorUnknownTrial(t, c, p.id, clk.Now())
	ctx := t.Context()
	if err := c.SetProductionAgentUpdatePolicy(ctx, "admin", ProductionAgentUpdatePolicy{Default: "automatic", ParallelLimit: 2}); err != nil {
		t.Fatal(err)
	}
	if offer := rolloutPoll(t, c, p); offer.ID != "" {
		t.Fatalf("the host's unresolved trial did not block a new offer: %s", offer.ID)
	}
}

func TestProductionUnknownBlocksApprovedManualQueue(t *testing.T) {
	t.Parallel()
	c, clk, template := newTestChannel(t)
	installAgentFixture(t, c)
	p := addProductionRolloutHost(t, c, 2, template)
	if err := c.SetAgentUpdatePolicy(t.Context(), "admin", p.id, "manual"); err != nil {
		t.Fatal(err)
	}
	addPriorUnknownTrial(t, c, p.id, clk.Now().Add(-time.Minute))
	rolloutPoll(t, c, p)
	if queued, err := queueApprovedAgentFixture(t, c, "admin", p.id); !errors.Is(err, ErrConflict) || queued.ID != "" {
		t.Fatalf("production unknown allowed an approved manual queue: %+v %v", queued, err)
	}
}

func addPriorUnknownTrial(t *testing.T, c *Channel, host string, at time.Time) {
	t.Helper()
	_, err := c.DB.SQL().ExecContext(t.Context(), `INSERT INTO worker_agent_updates
		(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms,slot_acquired_ms)
		VALUES('wau_unknown',?,'1.2.1','1.2.1','old','1.2.0',1,'unknown',?,?,?)`,
		host, store.Ms(at), store.Ms(at), store.Ms(at))
	if err != nil {
		t.Fatal(err)
	}
}

func raiseAgentRetryAlert(t *testing.T, c *Channel, host string) {
	t.Helper()
	if err := c.Audit.RaiseAlert(t.Context(), c.DB.SQL(), "worker_host", host, cause.AgentUpdateRetriesExhausted, "fixture retry alert"); err != nil {
		t.Fatal(err)
	}
}

func requireAgentAlert(t *testing.T, c *Channel, host, condition string, open bool) {
	t.Helper()
	var got bool
	err := c.DB.SQL().QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM alerts
		WHERE object_type='worker_host' AND object_id=? AND condition=? AND state='open')`, host, condition).Scan(&got)
	if err != nil || got != open {
		t.Fatalf("alert %s open=%t, want %t: %v", condition, got, open, err)
	}
}
