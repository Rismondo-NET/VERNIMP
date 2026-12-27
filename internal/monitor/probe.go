package monitor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var findingCodes = []string{
	cause.DiscoveryExpired, cause.DiscoveryExpiring, cause.DiscoveryWeakKey, cause.DiscoveryWeakSignature,
	cause.DiscoveryNameMismatch, cause.DiscoveryChainIncomplete, cause.DiscoveryChainUntrusted, cause.DiscoverySelfSigned,
	cause.DeviceUnreachable, cause.MonitorAddressRefused, cause.DiscoveryScanRefused, cause.EndpointNotObservable, cause.MonitorFingerprintAlternating,
}

const recentSamples = 8

// One reading of each week stays, so that a report about a past month still
// knows what was seen in it. A report can cover a year and is written after it.
const weeklyFor = 400 * 24 * time.Hour
const fingerprintHistoryLimit = 50

type Finding struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (s *Service) Findings(ctx context.Context, id string) ([]Finding, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT condition,message FROM alerts WHERE object_type=? AND object_id=? AND state='open' ORDER BY condition`,
		ObjectType, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		var f Finding
		if err := rows.Scan(&f.Code, &f.Message); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Service) clearFindings(ctx context.Context, tx *sql.Tx, id string) error {
	return s.syncFindings(ctx, tx, id, nil)
}

func (s *Service) syncFindings(ctx context.Context, tx *sql.Tx, id string, findings map[string]cause.Cause) error {
	for _, code := range findingCodes {
		if f, ok := findings[code]; ok {
			message := cause.Sentence(f, false)
			if days, ok := f.Evidence["expiringDays"].(int); ok {
				message = fmt.Sprintf("The served certificate expires within %d days.", days)
			}
			if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, ObjectType, id, code, message, f.Evidence); err != nil {
				return err
			}
			continue
		}
		reason := ""
		if _, ended := findings[cause.DiscoveryExpired]; ended && code == cause.DiscoveryExpiring {
			reason = audit.AlertReplaced
		}
		if err := s.Audit.CloseAlertWithReason(ctx, tx, ObjectType, id, code, reason); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) Queue(ctx context.Context, actor, id string) (engine.Job, error) {
	return s.queue(ctx, actor, id, false)
}

func (s *Service) queue(ctx context.Context, actor, id string, automatic bool) (engine.Job, error) {
	var out engine.Job
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		e, err := getEndpoint(ctx, tx, id)
		if err != nil {
			return err
		}
		if e.Paused {
			if automatic {
				return nil
			}
			return invalid("resume the endpoint before probing it")
		}
		if automatic && e.next > store.Ms(s.Clock.Now()) {
			return nil
		}
		key := store.NewID("probe")
		if automatic {
			key = fmt.Sprintf("due:%d:%d", e.revision, e.next)
		}
		rev := strconv.Itoa(e.revision)
		var activeID string
		err = tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE kind=? AND subject_id=? AND state IN ('queued','running')
 AND json_extract(params,'$.revision')=? LIMIT 1`, Kind, id, rev).Scan(&activeID)
		if err == nil {
			out, err = engine.JobIn(ctx, tx, activeID)
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		out, _, err = s.Engine.SubmitTx(ctx, tx, engine.JobSpec{
			Kind: Kind, SubjectType: ObjectType, SubjectID: id, LockKey: Kind + ":" + id,
			IdempotencyKey: Kind + ":" + id + ":" + key, Actor: actor, Params: map[string]string{"revision": rev},
		})
		return err
	})
	return out, err
}

func (s *Service) scheduleProbes(ctx context.Context) error {
	// When a certificate ends, its alert must no longer say "soon". The next look
	// can be planned for later: the interval varies by a tenth, and older versions
	// did not plan for the end. A pass with nothing to do writes nothing: a write
	// expires the restore point of an idle tenant.
	const ended = ` FROM monitored_endpoints AS e WHERE paused=0 AND next_probe_ms>?1
 AND id IN (SELECT object_id FROM alerts WHERE object_type=?2 AND condition=?3 AND state='open')
 AND (SELECT unixepoch(json_extract(facts,'$.notAfter')) FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision AND status='observed'
  ORDER BY observation_id DESC LIMIT 1)*1000<=?1`
	args := []any{store.Ms(s.Clock.Now()), ObjectType, cause.DiscoveryExpiring}
	var late bool
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1`+ended+`)`, args...).Scan(&late)
	if err == nil && late {
		_, err = s.DB.SQL().ExecContext(ctx, `UPDATE monitored_endpoints SET next_probe_ms=?1 WHERE id IN (SELECT id`+ended+`)`, args...)
	}
	if err != nil {
		return err
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT e.id FROM monitored_endpoints e
 WHERE e.paused=0 AND e.next_probe_ms<=? AND NOT EXISTS (
  SELECT 1 FROM jobs j WHERE j.kind=? AND j.subject_id=e.id AND j.state IN ('queued','running')
 )
 ORDER BY e.next_probe_ms,e.id LIMIT 50`, store.Ms(s.Clock.Now()), Kind)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var errs []error
	for _, id := range ids {
		_, err := s.queue(ctx, "system", id, true)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *Service) Schedule(ctx context.Context) error {
	return errors.Join(s.scheduleProbes(ctx), s.scheduleRequests(ctx))
}

func (s *Service) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "observe_tls", Do: s.probe, Reconcile: s.reconcile}}
}

func checkCurrent(e Endpoint, j engine.Job) error {
	if e.Paused || strconv.Itoa(e.revision) != j.Params["revision"] {
		return &engine.Parked{Reason: "The monitored endpoint was paused or its connection settings changed."}
	}
	return nil
}

func (s *Service) Gate(ctx context.Context, j engine.Job, _ string) error {
	e, err := getEndpoint(ctx, s.DB.SQL(), j.SubjectID)
	if err != nil {
		return err
	}
	return checkCurrent(e, j)
}

func (*Service) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }

func (s *Service) Retrying(ctx context.Context, tx *sql.Tx, j engine.Job) ([]string, error) {
	e, err := getEndpoint(ctx, tx, j.SubjectID)
	if err != nil {
		return nil, err
	}
	return nil, checkCurrent(e, j)
}

func (s *Service) Finished(ctx context.Context, j engine.Job, _ string, runErr error) error {
	if runErr == nil {
		return nil
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		e, err := getEndpoint(ctx, tx, j.SubjectID)
		if err != nil || checkCurrent(e, j) != nil {
			return err
		}
		return s.unreachable(ctx, tx, j, e, cause.EndpointNotObservable)
	})
}

func (s *Service) reconcile(ctx context.Context, j engine.Job) (bool, error) {
	var already bool
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM monitor_observations WHERE job_id=?)`, j.ID).Scan(&already)
	return already, err
}

func (s *Service) probe(ctx context.Context, j engine.Job) error {
	e, err := getEndpoint(ctx, s.DB.SQL(), j.SubjectID)
	if err != nil {
		return err
	}
	if err := checkCurrent(e, j); err != nil {
		return err
	}
	var expected any
	if e.CertificateID != "" {
		v, err := store.CurrentVersion(ctx, s.DB.SQL(), e.CertificateID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil {
			expected = v.ID
		}
	}
	got, code, err := s.Discovery.ProbeEndpoint(ctx, e.Host, e.Port, e.Protocol, e.SNI)
	if err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := getEndpoint(ctx, tx, e.ID)
		if err != nil {
			return err
		}
		if err := checkCurrent(current, j); err != nil {
			return err
		}
		if got == nil {
			// It was asked and showed no certificate, unless VERNIMP refused.
			if !refusedHere(code) {
				if err := s.Discovery.RecordNoAnswer(ctx, tx, current.Host, current.Port, current.Protocol, current.SNI); err != nil {
					return err
				}
			}
			return s.unreachable(ctx, tx, j, current, code)
		}
		if err := s.Discovery.RecordProbe(ctx, tx, *got, current.SNI); err != nil {
			return err
		}
		return s.observed(ctx, tx, j, current, expected, got.Fingerprint, got.ChainPEM, got.Facts)
	})
}

// refusedHere: a refusal by VERNIMP says nothing about the system. It is no failure
// of it, and store.MonitorStatus reads it as not checked.
func refusedHere(code string) bool {
	return code == cause.MonitorAddressRefused || code == cause.DiscoveryScanRefused
}

func jitter(wait time.Duration, id, sample string) time.Duration {
	sum := sha256.Sum256([]byte(id + "|" + sample))
	offset := float64(binary.BigEndian.Uint32(sum[:4])) / float64(1<<32)
	return wait + time.Duration(float64(wait)*0.1*offset)
}

func (s *Service) reschedule(ctx context.Context, tx *sql.Tx, e Endpoint, sample string, failures int, wait time.Duration) error {
	next := store.Ms(s.Clock.Now().Add(jitter(wait, e.ID, sample)))
	_, err := tx.ExecContext(ctx, `UPDATE monitored_endpoints SET next_probe_ms=?,failures=? WHERE id=?`, next, failures, e.ID)
	return err
}

func (s *Service) unreachable(ctx context.Context, tx *sql.Tx, j engine.Job, e Endpoint, code string) error {
	refused := refusedHere(code)
	failures := e.failures
	wait := time.Duration(e.IntervalSeconds) * time.Second
	status := "needs_attention"
	if !refused {
		failures = min(failures+1, 3)
		switch failures {
		case 1:
			wait, status = min(wait, 5*time.Minute), "unreachable"
		case 2:
			wait, status = min(wait, 20*time.Minute), "unreachable"
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO monitor_observations(endpoint_id,job_id,revision,checked_ms,status,cause_code)
 VALUES(?,?,?,?,?,?) ON CONFLICT(job_id) DO NOTHING`, e.ID, j.ID, e.revision, store.Ms(s.Clock.Now()), status, code)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM monitor_observations WHERE endpoint_id=? AND status<>'observed' AND job_id<>?`, e.ID, j.ID); err != nil {
		return err
	}
	// Only one of the three is open.
	condition, message := cause.DeviceUnreachable, cause.Sentence(cause.Cause{Code: code}, false)
	if refused {
		condition, status = code, store.MonitorNotChecked
	}
	if code == cause.DiscoveryScanRefused {
		why, err := s.Discovery.ChecksStopped(ctx, tx)
		if err != nil {
			return err
		}
		if why != "" {
			message = cause.Sentence(discovery.AddressRefused(e.Host, why), false)
		}
	}
	for _, other := range []string{cause.DeviceUnreachable, cause.MonitorAddressRefused, cause.DiscoveryScanRefused} {
		if other != condition {
			if err := s.Audit.CloseAlert(ctx, tx, ObjectType, e.ID, other); err != nil {
				return err
			}
		}
	}
	if err := s.Audit.RaiseAlertWithEvidence(ctx, tx, ObjectType, e.ID, condition, message, map[string]any{"endpoint": e.Address, "probeCause": code,
		"status": status, "certificate": e.CertificateID}); err != nil {
		return err
	}
	if err := s.endedUnseen(ctx, tx, e); err != nil {
		return err
	}
	return s.reschedule(ctx, tx, e, j.ID, failures, wait)
}

// endedUnseen corrects the alert that the certificate expires soon when it has
// ended while the service does not answer.
func (s *Service) endedUnseen(ctx context.Context, tx *sql.Tx, e Endpoint) error {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT o.facts FROM monitor_observations o JOIN alerts a ON a.object_type=? AND a.object_id=o.endpoint_id AND a.condition=? AND a.state='open'
		WHERE o.endpoint_id=? AND o.revision=? AND o.status='observed' ORDER BY o.observation_id DESC LIMIT 1`, ObjectType, cause.DiscoveryExpiring, e.ID, e.revision).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var facts discovery.Facts
	if err := json.Unmarshal([]byte(raw), &facts); err != nil || facts.NotAfter.After(s.Clock.Now()) {
		return err
	}
	if err := s.Audit.CloseAlertWithReason(ctx, tx, ObjectType, e.ID, cause.DiscoveryExpiring, audit.AlertReplaced); err != nil {
		return err
	}
	return s.Audit.RaiseAlertWithEvidence(ctx, tx, ObjectType, e.ID, cause.DiscoveryExpired, cause.Sentence(cause.Cause{Code: cause.DiscoveryExpired}, false),
		map[string]any{"notAfter": facts.NotAfter, "endpoint": e.Address, "certificate": e.CertificateID})
}

func (s *Service) observed(ctx context.Context, tx *sql.Tx, j engine.Job, e Endpoint, expected any, fp, chain string, facts discovery.Facts) error {
	now := s.Clock.Now()
	var previous string
	err := tx.QueryRowContext(ctx, `SELECT fingerprint FROM monitor_observations
 WHERE endpoint_id=? AND revision=? AND changed=1 ORDER BY observation_id DESC LIMIT 1`, e.ID, e.revision).Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO monitor_observations
 (endpoint_id,job_id,revision,checked_ms,status,fingerprint,expected_version_id,facts,chain_pem,changed)
 VALUES(?,?,?,?,'observed',?,?,?,?,?)`, e.ID, j.ID, e.revision, store.Ms(now), fp, expected, store.JSONString(facts), chain, previous != fp); err != nil {
		return err
	}
	alternating, err := alternatingFingerprints(ctx, tx, e)
	if err != nil {
		return err
	}
	if previous != "" && previous != fp && !alternating {
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "monitor.fingerprint.changed", ObjectType: ObjectType, ObjectID: e.ID,
			Detail: map[string]any{"previous": previous, "served": fp}}); err != nil {
			return err
		}
	}
	days := e.ExpiryDays
	if len(days) == 0 {
		days, err = s.Policy(ctx, tx)
		if err != nil {
			return err
		}
	}
	threshold := 0
	for _, day := range days {
		if facts.NotAfter.Sub(now) <= time.Duration(day)*24*time.Hour {
			threshold = day
		}
	}
	findings := map[string]cause.Cause{}
	for _, f := range facts.MonitorFindings(now, threshold) {
		f.Evidence["endpoint"], f.Evidence["certificate"] = e.Address, e.CertificateID
		findings[f.Code] = f
	}
	if alternating {
		findings[cause.MonitorFingerprintAlternating] = cause.Cause{Code: cause.MonitorFingerprintAlternating,
			Evidence: map[string]any{"endpoint": e.Address, "certificate": e.CertificateID}}
	}
	if err := s.syncFindings(ctx, tx, e.ID, findings); err != nil {
		return err
	}
	// Keep the evidence for the latest readings, the last one of each week and
	// up to 50 fingerprint changes. An older change is a reading like any other.
	// The cleanup of old records deletes the older probe jobs.
	if _, err := tx.ExecContext(ctx, `UPDATE monitor_observations SET changed=0 WHERE observation_id IN (
		SELECT observation_id FROM monitor_observations WHERE endpoint_id=? AND changed=1
		ORDER BY observation_id DESC LIMIT -1 OFFSET ?)`, e.ID, fingerprintHistoryLimit); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM monitor_observations WHERE endpoint_id=? AND changed=0
		AND (status<>'observed' OR observation_id NOT IN (SELECT observation_id FROM monitor_observations
		    WHERE endpoint_id=? AND status='observed' ORDER BY observation_id DESC LIMIT ?)
		  AND observation_id NOT IN (SELECT MAX(observation_id) FROM monitor_observations
		    WHERE endpoint_id=? AND status='observed' AND checked_ms>=? GROUP BY checked_ms/?))`,
		e.ID, e.ID, recentSamples, e.ID, store.Ms(now.Add(-weeklyFor)), (7 * 24 * time.Hour).Milliseconds()); err != nil {
		return err
	}
	wait := time.Duration(e.IntervalSeconds) * time.Second
	if left := facts.NotAfter.Sub(now); left > 0 {
		// Look again when it ends, so that no alert says "soon" from then on.
		wait = min(wait, left)
	}
	return s.reschedule(ctx, tx, e, j.ID, 0, wait)
}

func alternatingFingerprints(ctx context.Context, tx *sql.Tx, e Endpoint) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT fingerprint FROM monitor_observations
		WHERE endpoint_id=? AND revision=? AND status='observed' ORDER BY observation_id DESC LIMIT ?`,
		e.ID, e.revision, recentSamples)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var runs []string
	for rows.Next() {
		var fingerprint string
		if err := rows.Scan(&fingerprint); err != nil {
			return false, err
		}
		if len(runs) == 0 || runs[len(runs)-1] != fingerprint {
			runs = append(runs, fingerprint)
		}
	}
	return len(runs) >= 4 && runs[0] == runs[2] && runs[1] == runs[3], rows.Err()
}
