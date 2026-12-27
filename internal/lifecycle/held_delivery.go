package lifecycle

import (
	"context"
	"errors"
	"maps"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// How long a held delivery waits before the server asks the host again. The wait
// doubles with every attempt.
const (
	heldWait    = 15 * time.Minute
	heldMaximum = 4 * time.Hour
)

// OutsideDeliveryWindow is the one rule for work that VERNIMP starts or continues
// by itself. It says when the next delivery to a consumer may start, if its
// maintenance window is closed or a blackout period runs, now or before a host
// has to end a change that it takes now. The time is zero when the window cannot
// be read, or when it is short: saved before there was a minimum, and never long
// enough for a host.
func OutsideDeliveryWindow(s Schedule, at time.Time) (opens time.Time, short, closed bool) {
	opens, _, short, closed = nextDelivery(s, at)
	return opens, short, closed
}

// outsideWindow is the part of the rule that the maintenance window decides.
func outsideWindow(c store.Consumer, at time.Time) (opens time.Time, short, closed bool) {
	w := ConsumerDeliveryWindow(c, at)
	if w == nil {
		return time.Time{}, false, false
	}
	if w.State != "invalid" && w.length() <= workerchan.LeaseDuration {
		return time.Time{}, true, true
	}
	if w.State == "open" {
		if !at.Add(workerchan.LeaseDuration).After(*w.ClosesAt) {
			return time.Time{}, false, false
		}
		w = ConsumerDeliveryWindow(c, *w.ClosesAt)
	}
	if w.OpensAt != nil {
		opens = *w.OpensAt
	}
	return opens, false, true
}

// WindowEvidence adds to the cause of a held delivery why VERNIMP does not ask
// the host again by itself now. An open window adds nothing.
func WindowEvidence(s Schedule, evidence map[string]any, at time.Time) map[string]any {
	opens, short, closed := OutsideDeliveryWindow(s, at)
	if !closed || opens.IsZero() && !short {
		return evidence
	}
	out := map[string]any{}
	maps.Copy(out, evidence)
	if short {
		out["windowTooShort"] = true
	} else {
		out["opensAt"] = opens.UTC().Format(time.RFC3339)
	}
	if p := s.c.BlackoutAt(at, workerchan.LeaseDuration); p != nil {
		out["blackout"] = p.Name
	}
	return out
}

// HeldDelivery is a delivery that a service on its host holds. Next is when
// VERNIMP asks the host again by itself, zero when it does not.
type HeldDelivery struct {
	JobID, CertificateID, ConsumerID string
	Next                             time.Time
}

// HeldDeliveries lists the held deliveries that VERNIMP continues by itself. Only
// the newest delivery of a binding is among them.
func (s *Service) HeldDeliveries(ctx context.Context) ([]HeldDelivery, error) {
	policy, err := s.Policy(ctx)
	if err != nil || !policy.ContinueHeld {
		return nil, err
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT DISTINCT d.job_id,d.certificate_id,c.id FROM bindings b
		JOIN active_consumers c ON c.id=b.consumer_id AND c.paused=0
		JOIN certificates cert ON cert.id=b.certificate_id AND cert.paused=0 AND cert.archived=0
		JOIN deployments d ON d.id=(`+store.LatestBindingAttemptSQL+`)
		JOIN jobs j ON j.id=d.job_id AND j.kind=? AND j.state='needs_attention'
		WHERE d.state='needs_attention' AND d.mode<>? AND d.rollback_job_id='' AND d.superseded_by=''
			AND j.cause_code IN (SELECT value FROM json_each(?))`,
		deploy.ModeImport, deploy.Kind, deploy.ModeImport, store.JSONString(cause.HeldServices()))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held []HeldDelivery
	for rows.Next() {
		var x HeldDelivery
		if err := rows.Scan(&x.JobID, &x.CertificateID, &x.ConsumerID); err != nil {
			return nil, err
		}
		held = append(held, x)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(held) == 0 {
		return nil, nil
	}
	scheduleOf, err := Schedules(ctx, s.DB.SQL())
	if err != nil {
		return nil, err
	}
	for i := range held {
		x := &held[i]
		j, err := s.Engine.Job(ctx, x.JobID)
		if err != nil {
			return nil, err
		}
		c, err := store.GetConsumer(ctx, s.DB.SQL(), x.ConsumerID)
		if err != nil {
			return nil, err
		}
		x.Next = j.Updated.Add(min(heldMaximum, heldWait<<min(j.Attempt, 5)))
		rule := scheduleOf(c, x.CertificateID)
		// Whoever started it, the window decides when it goes on.
		if opens, _, closed := OutsideDeliveryWindow(rule, later(x.Next, s.Clock.Now())); closed {
			x.Next = opens
		}
	}
	return held, nil
}

// continueHeld asks the hosts again about deliveries that a service held. The
// delivery reads first and writes only when the service is free, exactly as after
// Check again.
func (s *Service) continueHeld(ctx context.Context) error {
	held, err := s.HeldDeliveries(ctx)
	if err != nil {
		return err
	}
	for _, x := range held {
		if x.Next.IsZero() || s.Clock.Now().Before(x.Next) {
			continue
		}
		// One delivery never stops the others, nor the pass.
		if err := s.continueOne(ctx, x.JobID); err != nil && ctx.Err() == nil {
			s.Log.Error("a held delivery could not continue", "job", x.JobID, "error", err.Error())
		}
	}
	return ctx.Err()
}

func (s *Service) continueOne(ctx context.Context, job string) error {
	j, err := s.Engine.Job(ctx, job)
	if err != nil {
		return err
	}
	if _, err = s.retry(ctx, "system", j, nil); err == nil || errors.Is(err, ErrConflict) || errors.Is(err, engine.ErrNotRetryable) {
		return nil
	}
	var need *approval.RequiredError
	if errors.As(err, &need) {
		return s.Deployer.StopForApproval(ctx, j, need)
	}
	// A person has to let the host deliver again. The delivery keeps saying why
	// it stopped.
	var parked *engine.Parked
	if errors.As(err, &parked) {
		return nil
	}
	return err
}
