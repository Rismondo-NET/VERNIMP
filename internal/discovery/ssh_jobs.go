package discovery

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/sshfiles"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"golang.org/x/crypto/ssh"
)

func (s *Service) scheduleSSH(ctx context.Context) error {
	ids, err := s.sshIDs(ctx, true)
	if err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		if _, err := s.submitSSH(ctx, "system", id, "", true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Service) RunSSH(ctx context.Context, actor, id, key string) (engine.Job, error) {
	if key == "" {
		key = store.NewID("request")
	}
	return s.submitSSH(ctx, actor, id, "manual:"+key, false)
}

func (s *Service) submitSSH(ctx context.Context, actor, id, key string, scheduled bool) (engine.Job, error) {
	var jobID string
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := sshHost(ctx, tx, id)
		if scheduled && errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		if scheduled {
			if h.NextRun == nil || h.NextRun.After(now) || h.Paused {
				return nil
			}
			key = "scheduled:" + strconv.FormatInt(store.Ms(*h.NextRun), 10)
		}
		lock := SSHKind + ":" + id
		token := lock + ":" + key
		err = tx.QueryRowContext(ctx, "SELECT id FROM jobs WHERE idempotency_key=?", token).Scan(&jobID)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var active bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE kind=? AND subject_id=? AND state IN ('queued','running'))`, SSHKind, id).Scan(&active); err != nil {
			return err
		}
		if active || h.Paused {
			if scheduled {
				return nil
			}
			if h.Paused {
				return fmt.Errorf("%w: this SSH host is paused", store.ErrConflict)
			}
			return fmt.Errorf("%w: an SSH check is already active", store.ErrConflict)
		}
		job, _, err := s.Engine.SubmitTx(ctx, tx, engine.JobSpec{Kind: SSHKind, Actor: actor, SubjectType: sshObject, SubjectID: id, LockKey: lock, IdempotencyKey: token, Params: map[string]string{"revision": strconv.Itoa(h.Revision)}})
		if err != nil {
			return err
		}
		jobID = job.ID
		// A parked schedule resumes only after a completed check.
		if h.NextRun == nil {
			return nil
		}
		_, err = tx.ExecContext(ctx, "UPDATE discovery_ssh_hosts SET next_run_ms=? WHERE id=?", h.next(now), id)
		return err
	})
	if err != nil || jobID == "" {
		return engine.Job{}, err
	}
	return s.Engine.Job(ctx, jobID)
}

// SSHJobs uses the observer lane. The engine journals intent before read.
// The last completed job marker and all observations commit together.
type SSHJobs struct{ *Service }

func (j SSHJobs) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "read", Do: j.read, Reconcile: j.done}}
}

func (j SSHJobs) done(ctx context.Context, job engine.Job) (bool, error) {
	var last string
	err := j.DB.SQL().QueryRowContext(ctx, "SELECT last_job FROM discovery_ssh_hosts WHERE id=?", job.SubjectID).Scan(&last)
	return last == job.ID, err
}

func (j SSHJobs) current(ctx context.Context, q store.Querier, job engine.Job) (SSHHost, error) {
	h, err := sshHost(ctx, q, job.SubjectID)
	if errors.Is(err, store.ErrNotFound) || err == nil && (h.Paused || strconv.Itoa(h.Revision) != job.Params["revision"]) {
		return h, &engine.Parked{Reason: "The SSH host was paused, changed or deleted. This check stopped."}
	}
	return h, err
}

func (j SSHJobs) Gate(ctx context.Context, job engine.Job, _ string) error {
	_, err := j.current(ctx, j.DB.SQL(), job)
	return err
}

func (j SSHJobs) Retrying(ctx context.Context, tx *sql.Tx, job engine.Job) ([]string, error) {
	_, err := j.current(ctx, tx, job)
	return nil, err
}

func (j SSHJobs) Finished(ctx context.Context, job engine.Job, _ string, cause error) error {
	if cause == nil {
		return nil
	}
	return j.DB.Tx(ctx, func(tx *sql.Tx) error {
		h, err := j.current(ctx, tx, job)
		var stopped *engine.Parked
		if errors.As(err, &stopped) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE discovery_ssh_hosts SET next_run_ms=NULL WHERE id=?", h.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE discovery_ssh_files SET checked_ms=?,outcome='check_failed' WHERE host_id=?", store.Ms(j.Clock.Now()), h.ID); err != nil {
			return err
		}
		return j.Audit.RaiseAlertWithEvidence(ctx, tx, sshObject, h.ID, sshFailed, "The SSH check for "+h.Name+" could not run. Review the job, then check again.", map[string]any{"job": job.ID})
	})
}

func (j SSHJobs) check(ctx context.Context, h SSHHost) ([]sshfiles.Result, sshfiles.HostKey, error) {
	ctx, cancel := clock.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	fail := func(code string) ([]sshfiles.Result, sshfiles.HostKey, error) {
		results := make([]sshfiles.Result, len(h.Paths))
		for i := range results {
			results[i].Outcome = code
		}
		return results, sshfiles.HostKey{}, nil
	}
	policy, err := j.NetworkPolicy(ctx, j.DB.SQL())
	if err != nil {
		return nil, sshfiles.HostKey{}, err
	}
	if reason := policy.stops(); reason != "" {
		return fail(reason)
	}
	material, err := j.Keys.Get(ctx, j.DB.SQL(), h.secret, h.ID, sshPurpose)
	if err != nil {
		return nil, sshfiles.HostKey{}, err
	}
	defer material.Zero()
	if material.Len() != ed25519.SeedSize {
		return nil, sshfiles.HostKey{}, errors.New("invalid SSH inventory key")
	}
	private := ed25519.NewKeyFromSeed(material.Reveal())
	defer clear(private)
	key, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return nil, sshfiles.HostKey{}, err
	}
	dial := j.Guard.MonitorDialer(h.Host, policy.Allowed, j.TenantNetworks)
	results, presented, err := sshfiles.Read(ctx, func(ctx context.Context) (net.Conn, error) {
		return dial.DialContext(ctx, "tcp", net.JoinHostPort(h.Host, strconv.Itoa(h.Port)))
	}, h.Username, sshfiles.HostKey{Fingerprint: h.HostKey, Kind: h.HostKeyKind}, key, h.Paths)
	if errors.Is(err, netguard.ErrRefused) {
		return fail("refused")
	}
	if err != nil {
		return fail("unavailable")
	}
	return results, presented, nil
}

func (j SSHJobs) read(ctx context.Context, job engine.Job) error {
	h, err := j.current(ctx, j.DB.SQL(), job)
	if err != nil {
		return err
	}
	results, presented, err := j.check(ctx, h)
	if err != nil {
		return err
	}
	return j.save(ctx, job, h, results, presented)
}

func (j SSHJobs) save(ctx context.Context, job engine.Job, h SSHHost, results []sshfiles.Result, seen sshfiles.HostKey) error {
	now := j.Clock.Now()
	observations := make([]Sighting, len(results))
	for i, r := range results {
		if r.Outcome != "observed" {
			continue
		}
		var err error
		observations[i], err = observe(Observation{SourceID: SSHSource, Place: "ssh-file://" + h.ID + h.Paths[i], Protocol: "ssh-file", Certificates: r.Chain}, now, trust{})
		observations[i].Host = h.Host
		if err != nil {
			return err
		}
	}
	return j.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := j.current(ctx, tx, job); err != nil {
			return err
		}
		for i, r := range results {
			x := &observations[i]
			if x.ID != "" {
				if err := recordSighting(ctx, tx, x); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE discovery_ssh_files SET checked_ms=?1,outcome=?2,
 success_ms=CASE WHEN ?3<>'' THEN ?1 ELSE success_ms END,sighting_id=coalesce(nullif(?3,''),sighting_id)
 WHERE host_id=?4 AND path=?5`, store.Ms(now), r.Outcome, x.ID, h.ID, h.Paths[i]); err != nil {
				return err
			}
		}
		presented := seen.Fingerprint
		if _, err := tx.ExecContext(ctx, `UPDATE discovery_ssh_hosts SET
 presented=CASE WHEN ?1=?2 THEN '' WHEN ?1='' THEN presented ELSE ?1 END,
 host_key_kind=CASE WHEN ?1=?2 THEN ?3 ELSE host_key_kind END,
 last_job=?4,next_run_ms=coalesce(next_run_ms,?5) WHERE id=?6`, presented, h.HostKey, seen.Kind, job.ID, h.next(now), h.ID); err != nil {
			return err
		}
		if err := j.Audit.CloseAlert(ctx, tx, sshObject, h.ID, sshFailed); err != nil {
			return err
		}
		if presented != "" && presented != h.HostKey {
			evidence := map[string]any{"presented": presented}
			if err := j.Audit.RaiseAlertWithEvidence(ctx, tx, sshObject, h.ID, sshChanged, "The SSH host key for "+h.Host+" changed. Sign-in stopped. Verify the fingerprint on the host before changing the saved key.", evidence); err != nil {
				return err
			}
			return store.SetAlertEvidence(ctx, tx, sshObject, h.ID, sshChanged, evidence)
		}
		if presented == h.HostKey {
			return j.Audit.CloseAlert(ctx, tx, sshObject, h.ID, sshChanged)
		}
		return nil
	})
}
