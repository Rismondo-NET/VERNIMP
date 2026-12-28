package scep

import (
	"context"
	"errors"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/serverstop"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// AnswerWait is how long the first answer to a device can wait for an AD CS CA.
// A ready agent has the request within about a second, the CA needs up to three,
// and recording the certificate and telling Intune up to four more. It counts
// from the arrival of the request, so a slow check at Intune shortens it.
const AnswerWait = 12 * time.Second

const (
	// maxWaiting limits the devices of one tenant that wait at a time. They hold
	// a connection and read the database four times a second.
	maxWaiting = 32
	waitStep   = 250 * time.Millisecond
	// reportLeast is the least time worth starting a report to Intune with.
	reportLeast = time.Second
)

// awaitOrder gives an AD CS CA a moment to issue before the device gets first,
// which is PENDING. Windows starts a second enrollment when it has to come back,
// and the CA then issues two certificates. What the device gets instead is what
// its CertPoll would get at that moment, from the same code.
func (s *Server) awaitOrder(ctx context.Context, p Profile, m *message, first reply, arrived time.Time) (reply, error) {
	if s.opts.AnswerWait <= 0 || p.Issuer != issuerADCS {
		return first, nil
	}
	row, created, err := s.asked(ctx, p, m)
	// A repetition under another transaction ID cannot be polled for, and a
	// request that waits for a person or for its report has no order to wait for.
	if errors.Is(err, store.ErrNotFound) || err == nil && row.state != stateIssuing {
		return first, nil
	}
	if err != nil {
		return reply{}, err
	}
	if created.Before(arrived) {
		arrived = created
	}
	until := arrived.Add(s.opts.AnswerWait)
	if !s.now().Before(until) {
		return first, nil
	}
	select {
	case s.held <- struct{}{}:
		defer func() { <-s.held }()
	default:
		return first, nil
	}
	var ended bool
	if err := m.turn.outside(ctx, func() (err error) { ended, err = s.orderEnds(ctx, row.id, until); return err }); err != nil {
		return reply{}, goneOr(ctx, err)
	}
	if !ended {
		return first, nil
	}
	r, err := s.pollOrder(ctx, p.ID, m, until)
	var no *refusal
	if errors.As(err, &no) { // the history has it with the request
		known := *no
		known.recorded = true
		return reply{}, &known
	}
	if err != nil {
		return reply{}, goneOr(ctx, err)
	}
	if r.status == wire.PENDING {
		return first, nil
	}
	return r, nil
}

// goneOr is errGone if the client has closed the connection.
func goneOr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return errGone
	}
	return err
}

// orderEnds waits until the order of a request has ended or stopped. It is false
// when the time is over, the CA leaves the decision to its manager, or this
// server stops or is about to be updated.
func (s *Server) orderEnds(ctx context.Context, request string, until time.Time) (bool, error) {
	for {
		var open, manager bool
		if err := s.db().QueryRowContext(ctx, `SELECT q.state='issuing' AND j.state IN ('queued','running'),
			EXISTS(SELECT 1 FROM adcs_requests a WHERE a.job_id=j.id AND a.state='pending')
			FROM scep_requests q JOIN jobs j ON j.id=q.job_id WHERE q.id=?`, request).Scan(&open, &manager); err != nil {
			return false, err
		}
		if !open {
			return true, nil
		}
		if manager || !s.now().Before(until) || serverstop.Stopping(ctx) {
			return false, nil
		}
		if err := s.requireWork(ctx, s.db()); errors.Is(err, errHeld) {
			return false, nil
		} else if err != nil {
			return false, err
		}
		if err := s.ca.Clock.Sleep(ctx, min(waitStep, until.Sub(s.now()))); err != nil {
			return false, err
		}
	}
}

// pollOrder does what a CertPoll does that arrives now, the report to Intune
// included. A profile can have been turned off while the device waited.
func (s *Server) pollOrder(ctx context.Context, profile string, m *message, until time.Time) (reply, error) {
	for reported := false; ; {
		p, err := s.profile(ctx, s.db(), profile)
		if errors.Is(err, store.ErrNotFound) || err == nil && !p.Enabled {
			return reply{}, errMissing
		}
		if err != nil {
			return reply{}, err
		}
		if err := s.settle(ctx, profile); err != nil {
			return reply{}, err
		}
		r, err := s.poll(ctx, p, m)
		left := until.Sub(s.now())
		if err != nil || r.status != wire.PENDING || p.Authorization != AuthIntune || reported || left < reportLeast || serverstop.Stopping(ctx) {
			return r, err
		}
		if err := m.turn.outside(ctx, func() error {
			limited, cancel := clock.WithTimeout(ctx, left)
			defer cancel()
			var busy bool
			if _, busy = s.reportFor(limited, p, m.transaction); busy { // with the report of another device
				return s.ca.Clock.Sleep(ctx, waitStep)
			}
			reported = true
			return nil
		}); err != nil {
			return reply{}, err
		}
	}
}
