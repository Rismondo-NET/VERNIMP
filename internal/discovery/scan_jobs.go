package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	ScanKind         = "discovery_scan"
	scanObject       = "discovery_scan_job"
	maxScanEndpoints = 4096
)

var hostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

type ScanPort struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

type ScanInput struct {
	Revision        *string    `json:"revision,omitempty"`
	Name            string     `json:"name"`
	Targets         []string   `json:"targets"`
	Ports           []ScanPort `json:"ports"`
	IntervalSeconds int        `json:"intervalSeconds"`
	Concurrency     int        `json:"concurrency"`
	RatePerSecond   int        `json:"ratePerSecond"`
	Paused          bool       `json:"paused"`
}

type ScanJob struct {
	Revision     string     `json:"revision"`
	ID           string     `json:"id"`
	NextRun      *time.Time `json:"nextRun"`
	LastRunID    string     `json:"lastRunId,omitempty"`
	LastRunState string     `json:"lastRunState,omitempty"`
	ScanInput
	revision        int
	lastRunRevision string
}

type scanEndpoint struct {
	Host string `json:"host"`
	ScanPort
}

func (e scanEndpoint) place() string {
	return e.Protocol + "://" + net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
}

func validScanHost(host string) bool {
	if len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (in ScanInput) endpoints() ([]scanEndpoint, error) {
	bad := func(msg string) ([]scanEndpoint, error) {
		return nil, fmt.Errorf("%w: %s", ErrInvalid, msg)
	}
	if in.Name == "" || len(in.Name) > 80 || strings.ContainsFunc(in.Name, unicode.IsControl) {
		return bad("scan job name must contain 1 to 80 bytes of text")
	}
	if len(in.Targets) < 1 || len(in.Targets) > 128 || len(in.Ports) < 1 || len(in.Ports) > 32 {
		return bad("a scan needs 1 to 128 targets and 1 to 32 protocol and port pairs")
	}
	if in.Concurrency < 1 || in.Concurrency > 16 || in.RatePerSecond < 1 || in.RatePerSecond > 50 {
		return bad("concurrency must be 1 to 16 and the rate must be 1 to 50 endpoints per second")
	}
	if in.IntervalSeconds != 0 && (in.IntervalSeconds < 60 || in.IntervalSeconds > 30*24*60*60) {
		return bad("the interval must be zero for on-demand scans, or between 60 seconds and 30 days")
	}
	ports := map[ScanPort]bool{}
	for _, p := range in.Ports {
		if _, ok := negotiators[p.Protocol]; !ok || p.Port < 1 || p.Port > 65535 {
			return bad("each port needs a supported protocol and a port number between 1 and 65535")
		}
		if ports[p] {
			return bad("a scan cannot contain the same port and protocol twice")
		}
		ports[p] = true
	}
	seen := map[string]bool{}
	hosts := []string{}
	add := func(host string) bool {
		if !seen[host] {
			hosts = append(hosts, host)
			seen[host] = true
		}
		return len(hosts)*len(in.Ports) <= maxScanEndpoints
	}
	for _, raw := range in.Targets {
		target := strings.ToLower(strings.TrimSpace(raw))
		if p, err := netip.ParsePrefix(target); err == nil {
			p = p.Masked()
			a := p.Addr()
			if a.Is4In6() || a.BitLen()-p.Bits() > 13 {
				return bad("scan range is too large or uses an IPv4-mapped prefix")
			}
			// A conventional IPv4 subnet has network and broadcast
			// addresses. /31 and /32 have only usable host addresses.
			skipEdges := a.Is4() && p.Bits() < 31
			if skipEdges {
				a = a.Next()
			}
			for ; p.Contains(a); a = a.Next() {
				if skipEdges && !p.Contains(a.Next()) {
					break
				}
				if !add(a.String()) {
					return bad("a scan may include at most 4096 endpoints")
				}
			}
			continue
		}
		if ip, err := netip.ParseAddr(target); err == nil && ip.Zone() == "" {
			target = ip.Unmap().String()
		} else {
			target = strings.TrimSuffix(target, ".")
			if !validScanHost(target) {
				return bad("a scan target must be an IP address, CIDR range or DNS name")
			}
		}
		if !add(target) {
			return bad("a scan may include at most 4096 endpoints")
		}
	}
	out := make([]scanEndpoint, 0, len(hosts)*len(in.Ports))
	for _, h := range hosts {
		for _, p := range in.Ports {
			out = append(out, scanEndpoint{Host: h, ScanPort: p})
		}
	}
	return out, nil
}

const selectScanJob = `SELECT s.id,s.name,s.settings,s.paused,s.revision,s.next_run_ms,COALESCE(j.id,''),COALESCE(j.state,''),
	COALESCE(json_extract(j.params,'$.revision'),'')
	FROM discovery_scan_jobs s LEFT JOIN jobs j ON j.rowid=(
		SELECT max(rowid) FROM jobs WHERE subject_type='discovery_scan_job' AND subject_id=s.id AND kind='discovery_scan')`

func readScanJob(row interface{ Scan(...any) error }) (ScanJob, error) {
	var x ScanJob
	var settings, name string
	var paused bool
	var next sql.NullInt64
	if err := row.Scan(&x.ID, &name, &settings, &paused, &x.revision, &next, &x.LastRunID, &x.LastRunState, &x.lastRunRevision); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = store.ErrNotFound
		}
		return x, err
	}
	if err := json.Unmarshal([]byte(settings), &x.ScanInput); err != nil {
		return x, err
	}
	x.Name, x.Paused = name, paused
	x.Revision = strconv.Itoa(x.revision)
	if next.Valid {
		at := store.T(next.Int64)
		x.NextRun = &at
	}
	return x, nil
}

func scanJob(ctx context.Context, q store.Querier, id string) (ScanJob, error) {
	return readScanJob(q.QueryRowContext(ctx, selectScanJob+` WHERE s.id=?`, id))
}

func (s *Service) ScanJobs(ctx context.Context) ([]ScanJob, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, selectScanJob+` ORDER BY s.name,s.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ScanJob{}
	for rows.Next() {
		x, err := readScanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func scanNext(in ScanInput, now time.Time) any {
	if in.Paused || in.IntervalSeconds == 0 {
		return nil
	}
	return store.Ms(now.Add(time.Duration(in.IntervalSeconds) * time.Second))
}

func (s *Service) SaveScanJob(ctx context.Context, actor, id string, in ScanInput) (ScanJob, error) {
	in.Name = strings.TrimSpace(in.Name)
	if _, err := in.endpoints(); err != nil {
		return ScanJob{}, err
	}
	var out ScanJob
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		revision := in.Revision
		in.Revision = nil // Never persist the precondition as part of the scan settings.
		next, settings := scanNext(in, s.Clock.Now()), store.JSONString(in)
		action := "discovery.scan_job.created"
		if id == "" {
			id = store.NewID("scan")
			if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_scan_jobs(id,name,settings,paused,revision,next_run_ms) VALUES(?,?,?,?,1,?)`,
				id, in.Name, settings, in.Paused, next); err != nil {
				return err
			}
		} else {
			action = "discovery.scan_job.updated"
			if revision != nil {
				current, err := scanJob(ctx, tx, id)
				if err != nil {
					return err
				}
				if *revision != current.Revision {
					return store.ErrSettingsChanged
				}
			}
			res, err := tx.ExecContext(ctx, `UPDATE discovery_scan_jobs SET name=?,settings=?,paused=?,
				revision=revision+(settings<>?),next_run_ms=CASE WHEN settings<>? THEN ? ELSE next_run_ms END WHERE id=?`,
				in.Name, settings, in.Paused, settings, settings, next, id)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n == 0 {
				return errors.Join(err, store.ErrNotFound)
			}
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: scanObject, ObjectID: id}); err != nil {
			return err
		}
		var err error
		out, err = scanJob(ctx, tx, id)
		return err
	})
	return out, err
}

func (s *Service) RunScan(ctx context.Context, actor, id, key string) (engine.Job, error) {
	if key == "" {
		key = store.NewID("request")
	}
	return s.submitScan(ctx, actor, id, "manual:"+key, false)
}

func (s *Service) submitScan(ctx context.Context, actor, id, key string, scheduled bool) (engine.Job, error) {
	var jobID string
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		job, err := scanJob(ctx, tx, id)
		if scheduled && errors.Is(err, store.ErrNotFound) {
			return nil // Deleted after the scheduler listed due work.
		}
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		if scheduled {
			// Only a run-level failure can park a schedule. Endpoint
			// refusals and timeouts are recorded as results of a completed run.
			parked := job.LastRunState == engine.JobNeedsAttention && job.lastRunRevision == strconv.Itoa(job.revision)
			if job.Paused || job.NextRun == nil || job.NextRun.After(now) || parked {
				return nil
			}
			key = "scheduled:" + strconv.FormatInt(store.Ms(*job.NextRun), 10)
		}
		idempotent := ScanKind + ":" + id + ":" + key
		err = tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE idempotency_key=?`, idempotent).Scan(&jobID)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if job.Paused {
			return fmt.Errorf("%w: the scan job is paused", store.ErrConflict)
		}
		err = tx.QueryRowContext(ctx, `SELECT id FROM jobs WHERE kind=? AND subject_id=? AND state IN ('queued','running') LIMIT 1`, ScanKind, id).Scan(&jobID)
		if err == nil && !scheduled {
			return fmt.Errorf("%w: a run of this scan job is already active", store.ErrConflict)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		queued, _, err := s.Engine.SubmitTx(ctx, tx, engine.JobSpec{
			Kind: ScanKind, IdempotencyKey: idempotent, SubjectType: scanObject, SubjectID: id, LockKey: ScanKind + ":" + id,
			Params: map[string]string{"settings": store.JSONString(job.ScanInput), "revision": strconv.Itoa(job.revision)}, Actor: actor,
		})
		if err != nil {
			return err
		}
		jobID = queued.ID
		_, err = tx.ExecContext(ctx, `UPDATE discovery_scan_jobs SET next_run_ms=? WHERE id=?`, scanNext(job.ScanInput, now), id)
		return err
	})
	if err != nil || jobID == "" {
		return engine.Job{}, err
	}
	return s.Engine.Job(ctx, jobID)
}

// Schedule queues due jobs without contacting the network.
func (s *Service) Schedule(ctx context.Context) error {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT id FROM discovery_scan_jobs WHERE paused=0 AND next_run_ms<=? ORDER BY next_run_ms,id`,
		store.Ms(s.Clock.Now()))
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
	errs := []error{s.scheduleSSH(ctx)}
	for _, id := range ids {
		if _, err := s.submitScan(ctx, "system", id, "", true); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func stopped() error {
	return &engine.Parked{Reason: cause.Sentence(cause.Cause{Code: cause.DiscoveryScanStopped}, false), Code: cause.DiscoveryScanStopped}
}
