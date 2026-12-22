package lifecycle

import (
	"context"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	nameCheckFirst = 10 * time.Minute
	nameCheckEvery = 6 * time.Hour
	nameCheckAgain = time.Minute
)

// NameChecks returns the unattended check of the names that a CA validates
// through a listener of this server. A name that stops leading here is an alert
// on its certificate long before the renewal needs it. One failure is asked
// again after a minute, so a short interruption alerts nobody.
//
// The first call comes with the start of the service, before the listeners are
// open and the network is up. It asks nobody: it finds the names this server
// refuses to answer for, because a listener was switched off for example, and
// leaves the certificates with an open alert to the second look.
func (s *Service) NameChecks() func(context.Context) time.Duration {
	failed := map[string]bool{}
	started, complete := false, false
	return func(ctx context.Context) time.Duration {
		certs, open, err := s.namesToCheck(ctx)
		again, look, starting, second := false, s.Issuer.ReachNames, !started, len(failed) > 0
		started, complete = true, complete || !starting && !second
		if starting {
			look = s.Issuer.ReadyNames
		}
		for _, c := range certs {
			if ctx.Err() != nil {
				return nameCheckEvery
			}
			if second && !failed[c.ID] {
				continue // the second look is at the failures of the first
			}
			unreachable := look(ctx, c.ID)
			why := cause.Of(unreachable)
			e, _ := remote.As(unreachable)
			switch {
			case unreachable == nil && starting:
				if open[c.ID] != "" {
					failed[c.ID], again = true, true
				}
			case unreachable == nil:
				if open[c.ID] != "" {
					err = errors.Join(err, s.Audit.CloseAlert(ctx, s.DB.SQL(), "certificate", c.ID, cause.NameUnreachable))
				}
			case e == nil || why.Code != cause.NameUnreachable:
				// An order holds the name, or DNS did not answer: no judgement.
			case failed[c.ID] || open[c.ID] != "" || e.Kind == remote.Terminal:
				if e.Msg == open[c.ID] {
					continue
				}
				err = errors.Join(err, s.Audit.RaiseAlertWithEvidence(ctx, s.DB.SQL(), "certificate", c.ID, cause.NameUnreachable, e.Msg, why.Evidence))
			default:
				failed[c.ID], again = true, true
			}
		}
		if err != nil && ctx.Err() == nil {
			s.Log.Error("the check of validated names failed", "error", err.Error())
		}
		if again {
			return nameCheckAgain
		}
		clear(failed)
		if !complete {
			return nameCheckFirst // for every name, once the server has settled
		}
		return nameCheckEvery
	}
}

// namesToCheck returns the certificates in use and the messages of the open
// alerts. The alert of a certificate that nobody renews any more is closed here.
func (s *Service) namesToCheck(ctx context.Context) ([]store.Certificate, map[string]string, error) {
	if held, err := s.UpdatePending(); err != nil || held {
		return nil, nil, err
	}
	if held, err := backup.Quarantined(ctx, s.DB.SQL()); err != nil || held {
		return nil, nil, err
	}
	alerts, err := store.ListAlertsByState(ctx, s.DB.SQL(), "open")
	if err != nil {
		return nil, nil, err
	}
	open := map[string]string{}
	for _, a := range alerts {
		if a.Condition == cause.NameUnreachable {
			open[a.ObjectID] = a.Message
		}
	}
	all, err := store.ListCertificates(ctx, s.DB.SQL())
	if err != nil {
		return nil, nil, err
	}
	var certs []store.Certificate
	for _, c := range all {
		_, issued := store.LatestVersion(ctx, s.DB.SQL(), c.ID)
		inUse := !c.Archived && !c.Paused
		switch {
		case inUse && issued == nil:
			certs = append(certs, c)
		case inUse && !errors.Is(issued, store.ErrNotFound):
			err = errors.Join(err, issued) // says nothing about the alert
		case open[c.ID] != "":
			err = errors.Join(err, s.Audit.CloseAlert(ctx, s.DB.SQL(), "certificate", c.ID, cause.NameUnreachable))
		}
	}
	return certs, open, err
}
