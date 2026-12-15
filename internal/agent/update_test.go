package agent

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestUpdateResumesEachInterruptedTransition(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	old, next := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, rollback := range []bool{false, true} {
		for crash := 0; crash <= 12; crash++ {
			plan := updatePlan{Phase: updatePrepared, OldSHA256: old, NewSHA256: next}
			images := map[updateSlot]string{updateActive: old, updateNext: next}
			running := true
			acked := false
			sequence := 0
			crashed := false
			simulate := func() error {
				sequence++
				if sequence == crash && !crashed {
					crashed = true
					return errors.New("power interruption after durable effect")
				}
				return nil
			}
			machine := updateMachine{
				save:   func(p updatePlan) error { plan = p; return simulate() },
				digest: func(slot updateSlot) (string, error) { return images[slot], nil },
				move: func(from, to updateSlot) error {
					if images[to] != "" || images[from] == "" || running {
						t.Fatalf("unsafe move %v → %v, images %+v, running %t", from, to, images, running)
					}
					images[to] = images[from]
					delete(images, from)
					return simulate()
				},
				stop: func() error {
					if !running {
						return nil
					}
					running = false
					return simulate()
				},
				start: func() error {
					if running {
						return nil
					}
					running = true
					return simulate()
				},
				acknowledged: func() (bool, error) { return acked, nil },
			}
			for i := 0; i < 30 && plan.Phase != updateCommitted && plan.Phase != updateRolledBack; i++ {
				_, err := machine.advance(plan, now)
				if err != nil {
					if !crashed {
						t.Fatal(err)
					}
					continue
				}
				if plan.Phase == updateTrial && running && images[updateActive] == next {
					acked = !rollback
					if rollback {
						now = plan.Deadline
					}
				}
			}
			want := updateCommitted
			image := next
			if rollback {
				want, image = updateRolledBack, old
			}
			if plan.Phase != want || images[updateActive] != image || !running {
				t.Fatalf("interruption %d rollback=%t: phase %s, images %+v, running %t", crash, rollback, plan.Phase, images, running)
			}
		}
	}
}

func TestUpdateLeavesUnexpectedExecutableAlone(t *testing.T) {
	t.Parallel()
	images := map[updateSlot]string{updateActive: "foreign", updateNext: "new"}
	before := map[updateSlot]string{updateActive: "foreign", updateNext: "new"}
	machine := updateMachine{
		digest: func(slot updateSlot) (string, error) { return images[slot], nil },
		move:   func(from, to updateSlot) error { images[to] = images[from]; delete(images, from); return nil },
	}
	p := updatePlan{Phase: updateRollback, OldSHA256: "old", NewSHA256: "new"}
	if _, err := machine.advance(p, time.Unix(100, 0)); err == nil || !reflect.DeepEqual(images, before) {
		t.Fatalf("unexpected executable was changed: %+v, %v", images, err)
	}
}

func TestWatchdogNeverInstallsAnImageWithWrongDigest(t *testing.T) {
	t.Parallel()
	m := updateMachine{
		digest: func(slot updateSlot) (string, error) {
			if slot == updateActive {
				return "old", nil
			}
			return "tampered", nil
		},
		move:  func(updateSlot, updateSlot) error { t.Error("watchdog moved an unverified image"); return nil },
		stop:  func() error { t.Error("watchdog stopped the service for an unverified image"); return nil },
		start: func() error { return nil },
	}
	if err := m.selectImage("new", "old", updateNext, updatePrevious, false); err == nil {
		t.Fatal("watchdog accepted different staged bytes")
	}
}

type testUpdater struct {
	pending updatePoll
	staged  updateTarget
	acked   string
}

func (u *testUpdater) poll() (updatePoll, error) { return u.pending, nil }
func (u *testUpdater) stage(t updateTarget, _ time.Time) error {
	u.staged = t
	return nil
}
func (u *testUpdater) acknowledge(p updatePoll) error {
	u.acked = p.ID
	return nil
}

func TestUpdateLeaseUsesPolicySeparatelyFromCertificateMode(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	target := updateTarget{ID: "wau_test", Version: "1.2.3", SHA256: strings.Repeat("a", 64)}
	for _, tt := range []struct {
		policy string
		stage  bool
	}{{"manual", true}, {"automatic", true}, {"off", false}, {"", false}} {
		var actions []string
		u := &testUpdater{}
		exchange := func(r Request, _ time.Duration) (Reply, error) {
			actions = append(actions, r.Action)
			if r.Action == "poll" {
				if !r.AgentUpdates {
					t.Fatal("capability missing")
				}
				return Reply{Status: http.StatusOK, LeaseSeconds: 120, Mode: "inspect", UpdatePolicy: tt.policy, Update: &target}, nil
			}
			return Reply{}, nil
		}
		loop := NewLoop(clock.NewFake(now), exchange, "1.2.2", Reply{Expiry: now.Add(30 * 24 * time.Hour)})
		loop.updater = u
		var updateLog []string
		loop.updateLog = func(event string) { updateLog = append(updateLog, event) }
		if _, err := loop.cycle(context.Background()); err != nil {
			t.Fatal(err)
		}
		if (u.staged == target) != tt.stage || !reflect.DeepEqual(actions, []string{"poll", "finish"}) {
			t.Fatalf("policy %q: staged %+v, actions %v", tt.policy, u.staged, actions)
		}
		if s := loop.Status(); s.Mode != "inspect" || s.UpdatePolicy != tt.policy {
			t.Fatalf("status mixed mode and policy: %+v", s)
		}
		wantEvent := "update_policy_refused"
		if tt.stage {
			wantEvent = "update_watchdog_requested"
		}
		if !reflect.DeepEqual(updateLog, []string{wantEvent}) {
			t.Fatalf("policy %q: update events %v, want %s", tt.policy, updateLog, wantEvent)
		}
	}
}

func TestUpdateTrialPollIgnoresUnmatchedAcknowledgement(t *testing.T) {
	t.Parallel()
	now := time.Unix(100, 0)
	u := &testUpdater{pending: updatePoll{ID: "wau_test"}}
	acks := []string{"wau_other", "wau_test"}
	loop := NewLoop(clock.NewFake(now), func(r Request, _ time.Duration) (Reply, error) {
		if r.Action != "poll" || r.UpdateID != u.pending.ID || r.Version != "1.2.3" {
			t.Fatalf("unexpected trial request: %+v", r)
		}
		ack := acks[0]
		acks = acks[1:]
		return Reply{Status: http.StatusNoContent, Mode: "inspect", UpdatePolicy: "manual", UpdateAck: ack}, nil
	}, "1.2.3", Reply{Expiry: now.Add(30 * 24 * time.Hour)})
	loop.updater = u
	for _, want := range []string{"", u.pending.ID} {
		if _, err := loop.cycle(t.Context()); err != nil || u.acked != want {
			t.Fatalf("trial acknowledgement = %q, want %q; error %v", u.acked, want, err)
		}
	}
}
