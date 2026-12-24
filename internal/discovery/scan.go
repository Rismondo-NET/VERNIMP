package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	scanTimeout        = 8 * time.Second
	outcomeObserved    = "observed"
	outcomeUnknown     = "unknown"
	outcomeRefused     = "refused"
	outcomeUnavailable = "unavailable"
	outcomeNoAnswer    = "no_answer"
)

func (s *Service) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "scan", Do: s.run, Reconcile: s.reconcile}}
}

func (s *Service) Gate(ctx context.Context, job engine.Job, _ string) error {
	return checkScanJob(ctx, s.DB.SQL(), job)
}

func checkScanJob(ctx context.Context, q store.Querier, job engine.Job) error {
	x, err := scanJob(ctx, q, job.SubjectID)
	if err != nil {
		return err
	}
	if x.Paused || strconv.Itoa(x.revision) != job.Params["revision"] {
		return stopped()
	}
	return nil
}

func (*Service) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (s *Service) Retrying(ctx context.Context, tx *sql.Tx, job engine.Job) ([]string, error) {
	return nil, checkScanJob(ctx, tx, job)
}

func (s *Service) Finished(ctx context.Context, job engine.Job, _ string, err error) error {
	defer s.scanned.Store(true)
	db := s.DB.SQL()
	if err == nil {
		return s.Audit.CloseAlert(ctx, db, scanObject, job.SubjectID, cause.DiscoveryScanFailed)
	}
	if err := s.recoverAttempts(ctx, job.ID); err != nil {
		return err
	}
	why := cause.Of(err)
	if why.Code == cause.DiscoveryScanStopped {
		return nil
	}
	return s.Audit.RaiseAlertWithEvidence(ctx, db, scanObject, job.SubjectID, cause.DiscoveryScanFailed,
		cause.Sentence(why, false), map[string]any{"job": job.ID, "cause": why.Code})
}

func scanPlan(job engine.Job) (ScanInput, []scanEndpoint, error) {
	var in ScanInput
	if err := json.Unmarshal([]byte(job.Params["settings"]), &in); err != nil {
		return in, nil, err
	}
	eps, err := in.endpoints()
	return in, eps, err
}

// remaining reads back observations committed in the same transaction as the
// endpoint outcome. An open intent became unknown after interruption. A new
// read is safe because a scan never changes the peer. An endpoint on which
// VERNIMP itself failed comes last, so it is asked once more and holds up no
// other.
func (s *Service) remaining(ctx context.Context, job engine.Job, endpoints []scanEndpoint) ([]scanEndpoint, time.Time, error) {
	if err := s.recoverAttempts(ctx, job.ID); err != nil {
		return nil, time.Time{}, err
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT host,port,protocol,intent_ms,outcome,cause_code FROM discovery_scan_attempts WHERE job_id=?`, job.ID)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer rows.Close()
	done, failed := map[scanEndpoint]bool{}, map[scanEndpoint]bool{}
	var last time.Time
	for rows.Next() {
		var e scanEndpoint
		var at int64
		var outcome, code string
		if err := rows.Scan(&e.Host, &e.Port, &e.Protocol, &at, &outcome, &code); err != nil {
			return nil, last, err
		}
		if t := store.T(at); t.After(last) {
			last = t
		}
		if outcome != outcomeUnknown {
			done[e] = true
		}
		if code == cause.DiscoveryScanInternal {
			failed[e] = true
		}
	}
	var pending, again []scanEndpoint
	for _, e := range endpoints {
		switch {
		case done[e]:
		case failed[e]:
			again = append(again, e)
		default:
			pending = append(pending, e)
		}
	}
	return append(pending, again...), last, rows.Err()
}

func (s *Service) recoverAttempts(ctx context.Context, jobID string) error {
	_, err := s.DB.SQL().ExecContext(ctx, `UPDATE discovery_scan_attempts SET outcome='unknown',outcome_ms=?,cause_code=?
		WHERE job_id=? AND outcome='intended'`, store.Ms(s.Clock.Now()), cause.DiscoveryScanUnknown, jobID)
	return err
}

func (s *Service) reconcile(ctx context.Context, job engine.Job) (bool, error) {
	_, endpoints, err := scanPlan(job)
	if err != nil {
		return false, err
	}
	pending, _, err := s.remaining(ctx, job, endpoints)
	return len(pending) == 0, err
}

func (s *Service) beginAttempt(ctx context.Context, job engine.Job, ep scanEndpoint, at time.Time, policyVersion int64) (int64, error) {
	var id int64
	// Serialize the policy check with recording intent. No further work
	// may be admitted under the old permissions once an edit commits.
	err := s.DB.SQL().QueryRowContext(ctx, `INSERT INTO discovery_scan_attempts(job_id,host,port,protocol,intent_ms,outcome)
		SELECT ?,?,?,?,?,'intended' FROM discovery_scan_jobs WHERE id=? AND paused=0 AND revision=?
		AND (SELECT version FROM discovery_network_policy WHERE singleton=1)=?
		RETURNING id`, job.ID, ep.Host, ep.Port, ep.Protocol, store.Ms(at), job.SubjectID, job.Params["revision"], policyVersion).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, stopped()
	}
	return id, err
}

func (s *Service) run(ctx context.Context, job engine.Job) error {
	in, endpoints, err := scanPlan(job)
	if err != nil {
		return err
	}
	pending, last, err := s.remaining(ctx, job, endpoints)
	if err != nil || len(pending) == 0 {
		return err
	}
	t, err := s.trust(ctx)
	if err != nil {
		return err
	}
	policy, err := s.NetworkPolicy(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	dialer := s.Guard.ScanDialer(policy.Allowed, s.TenantNetworks)
	spacing := time.Duration((1000+in.RatePerSecond-1)/in.RatePerSecond) * time.Millisecond
	slots := make(chan struct{}, in.Concurrency)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var workers sync.WaitGroup
	var internal atomic.Int32
	var once sync.Once
	var failure error
	fail := func(err error) {
		once.Do(func() {
			failure = err
			cancel()
		})
	}
	began, more := s.Clock.Now(), false
dispatch:
	for _, ep := range pending {
		if s.Clock.Now().Sub(began) >= scanPass {
			more = true
			break
		}
		select {
		case <-runCtx.Done():
			break dispatch
		case slots <- struct{}{}:
		}
		if err := s.Clock.Sleep(runCtx, last.Add(spacing).Sub(s.Clock.Now())); err != nil {
			break
		}
		at := s.Clock.Now()
		id, err := s.beginAttempt(runCtx, job, ep, at, policy.version)
		if err != nil {
			// A pause, job edit or policy edit stops dispatching. Commit the
			// observations already underway before parking its old run.
			if cause.Of(err).Code == cause.DiscoveryScanStopped {
				workers.Wait()
			}
			fail(err)
			break
		}
		last = at
		workers.Go(func() {
			defer func() { <-slots }()
			var broken error
			defer func() {
				if broken != nil {
					fail(broken)
				}
			}()
			defer processwork.Contain(runCtx, &broken)
			got := s.containedProbe(runCtx, dialer, ep, t)
			if runCtx.Err() != nil {
				return // Leave the open intent for recovery.
			}
			if got.code == cause.DiscoveryScanInternal {
				internal.Add(1)
			}
			if err := s.saveAttempt(runCtx, id, ep.place(), got); err != nil {
				fail(err)
			}
		})
	}
	workers.Wait()
	if failure != nil {
		return failure
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if more {
		// What was looked at is recorded. The next pass goes on behind it.
		return &engine.Wait{After: time.Second, Free: true, Reason: "the scan gives way to others and goes on in a moment"}
	}
	if n := internal.Load(); n > 0 {
		// Everything else is recorded, but the scan is not complete.
		return cause.With(remote.Errorf(remote.Terminal, "%d of %d endpoints were not checked because of an internal error of VERNIMP", n, len(endpoints)),
			cause.DiscoveryScanInternal, map[string]any{"endpoints": n})
	}
	return nil
}

// scanPass is how long one pass of a scan dispatches. A scan can take hours.
const scanPass = time.Minute

type result struct {
	outcome, code string
	sighting      *Sighting
}

// containedProbe ends a probe that panics alone, so that one server cannot end
// the scan of all others. That says nothing about the server.
func (s *Service) containedProbe(ctx context.Context, dialer *netguard.Dialer, ep scanEndpoint, t trust) (got result) {
	var failed error
	defer func() {
		if failed != nil {
			got = result{outcome: outcomeUnknown, code: cause.DiscoveryScanInternal}
		}
	}()
	defer processwork.Contain(ctx, &failed)
	return s.probe(ctx, dialer, ep, t)
}

func (s *Service) probe(ctx context.Context, dialer *netguard.Dialer, ep scanEndpoint, t trust) result {
	return s.probeWithName(ctx, dialer, ep, t, ep.Host)
}

func (s *Service) probeWithName(ctx context.Context, dialer *netguard.Dialer, ep scanEndpoint, t trust, name string) result {
	ioCtx, cancel := clock.WithTimeout(ctx, scanTimeout)
	defer cancel()
	failed := func(err error, code string) result {
		if errors.Is(err, netguard.ErrRefused) {
			return result{outcome: outcomeRefused, code: cause.DiscoveryScanRefused}
		}
		if errors.Is(err, errLDAPEncoding) {
			return result{outcome: outcomeUnavailable, code: cause.DiscoveryLDAPEncoding}
		}
		if code == cause.DiscoveryScanDNSFailed {
			return result{outcome: outcomeUnavailable, code: code}
		}
		var netErr net.Error
		if errors.Is(ioCtx.Err(), context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return result{outcome: outcomeNoAnswer, code: cause.DiscoveryScanNoAnswer}
		}
		return result{outcome: outcomeUnavailable, code: code}
	}
	if err := dialer.Pin(ioCtx, ep.Host); err != nil {
		return failed(err, cause.DiscoveryScanDNSFailed)
	}
	raw, err := dialer.DialContext(ioCtx, "tcp", net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)))
	if err != nil {
		return failed(err, cause.DiscoveryScanUnreachable)
	}
	defer raw.Close()
	stop := context.AfterFunc(ioCtx, func() { _ = raw.Close() })
	defer stop()
	if err := negotiateForName(raw, ep.Protocol, name); err != nil {
		return failed(err, cause.DiscoveryScanProtocol)
	}
	got, err := netguard.ObserveTLS(ioCtx, raw, name, s.Clock.Now)
	if err != nil {
		return failed(err, cause.DiscoveryScanProtocol)
	}
	in := Observation{SourceID: NetworkSource, Place: ep.place(), Host: name, Protocol: ep.Protocol,
		Port: ep.Port, Certificates: got.Certificates, Served: true}
	x, err := observe(in, s.Clock.Now(), t)
	if err != nil {
		return failed(err, cause.DiscoveryScanProtocol)
	}
	x.TLSVersion, x.TLSCipherSuite, x.TLSWeak = got.Version, got.CipherSuite, got.Weak
	x.Host = ep.Host
	return result{outcome: outcomeObserved, sighting: &x}
}

func (s *Service) saveAttempt(ctx context.Context, id int64, place string, got result) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var sighting any
		if got.sighting != nil {
			if err := recordSighting(ctx, tx, got.sighting); err != nil {
				return err
			}
			sighting = got.sighting.ID
		} else if got.outcome == outcomeNoAnswer || got.outcome == outcomeUnavailable {
			if err := notServing(ctx, tx, place, ""); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `UPDATE discovery_scan_attempts SET outcome_ms=?,outcome=?,cause_code=?,sighting_id=? WHERE id=?`,
			store.Ms(s.Clock.Now()), got.outcome, got.code, sighting, id)
		return err
	})
}
