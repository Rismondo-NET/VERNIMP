package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// What an administrator wanted for a root on a computer.
const (
	RootTrusted = "trusted"
	RootRemoved = "removed"
)

// HostRoot is a root certificate of a CA on one computer. Seen is zero until the
// agent has answered; Trusted and Added are what it said.
type HostRoot struct {
	HostID, Fingerprint, CAProfileID, CertificatePEM string
	Wanted, JobID, RequestedBy                       string
	Requested, Seen                                  time.Time
	Trusted, Added                                   bool
	Source                                           string // the file of somebody else that brings it in, if known
	// The last job.
	JobState, CauseCode string
	JobUpdated          time.Time
}

// Recorded reports whether the root is still an affair of its CA: from the wish
// to trust it until a removal succeeded. A job that retention deleted is settled.
func (r HostRoot) Recorded() bool {
	return r.Wanted == RootTrusted || r.JobState != "" && r.JobState != "succeeded"
}

const hostRootSelect = `SELECT r.host_id,r.fingerprint,r.ca_profile_id,r.certificate,r.wanted,r.job_id,r.requested_by,r.requested_ms,
	COALESCE(r.trusted,0),COALESCE(r.added,0),r.seen_ms,COALESCE(j.state,''),COALESCE(j.cause_code,''),COALESCE(j.updated_ms,0),
	COALESCE((SELECT json_extract(o.result,'$.source') FROM worker_operations o WHERE o.job_id=r.job_id AND o.host_id=r.host_id AND o.state='reported' AND o.reported_status='ok'
		ORDER BY o.offered_ms DESC,o.rowid DESC LIMIT 1),'')
	FROM host_roots r LEFT JOIN jobs j ON j.id=r.job_id `

func scanHostRoot(row interface{ Scan(...any) error }) (HostRoot, error) {
	var r HostRoot
	var requested, updated int64
	var seen sql.NullInt64
	err := row.Scan(&r.HostID, &r.Fingerprint, &r.CAProfileID, &r.CertificatePEM, &r.Wanted, &r.JobID, &r.RequestedBy, &requested,
		&r.Trusted, &r.Added, &seen, &r.JobState, &r.CauseCode, &updated, &r.Source)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	r.Requested, r.Seen, r.JobUpdated = T(requested), FromNullMs(seen), T(updated)
	return r, err
}

func GetHostRoot(ctx context.Context, q Querier, hostID, fingerprint string) (HostRoot, error) {
	return scanHostRoot(q.QueryRowContext(ctx, hostRootSelect+`WHERE r.host_id=? AND r.fingerprint=?`, hostID, fingerprint))
}

func ListHostRoots(ctx context.Context, q Querier) ([]HostRoot, error) {
	rows, err := q.QueryContext(ctx, hostRootSelect+`ORDER BY r.host_id,r.fingerprint`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostRoot
	for rows.Next() {
		r, err := scanHostRoot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// WantHostRoot records what an administrator wants and the job that does it.
// What the agent saw last stays until it answers again.
func WantHostRoot(ctx context.Context, tx *sql.Tx, r HostRoot) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO host_roots(host_id,fingerprint,ca_profile_id,certificate,wanted,job_id,requested_by,requested_ms)
		VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(host_id,fingerprint) DO UPDATE SET ca_profile_id=excluded.ca_profile_id,wanted=excluded.wanted,
		job_id=excluded.job_id,requested_by=excluded.requested_by,requested_ms=excluded.requested_ms`,
		r.HostID, r.Fingerprint, r.CAProfileID, r.CertificatePEM, r.Wanted, r.JobID, r.RequestedBy, Ms(r.Requested))
	return err
}

// SeeHostRoot records what the agent answered to the job.
func SeeHostRoot(ctx context.Context, tx *sql.Tx, hostID, fingerprint, jobID string, trusted, added bool, at time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE host_roots SET trusted=?,added=?,seen_ms=? WHERE host_id=? AND fingerprint=? AND job_id=?`,
		trusted, added, Ms(at), hostID, fingerprint, jobID)
	return err
}

// HostDeliveries counts the certificates of each CA that were delivered to each
// computer and have not expired, by computer and CA.
func HostDeliveries(ctx context.Context, q Querier, now time.Time) (map[string]map[string]int, error) {
	rows, err := q.QueryContext(ctx, `SELECT h.id,COALESCE(v.ca_profile_id,c.ca_profile_id),COUNT(DISTINCT d.certificate_id)
		FROM deployments d JOIN versions v ON v.id=d.version_id JOIN certificates c ON c.id=d.certificate_id
		JOIN consumers s ON s.id=d.consumer_id JOIN worker_hosts h ON h.connection_id=s.connection_profile_id
		WHERE d.stage IN ('imported','bound','verified') AND v.not_after_ms>? GROUP BY 1,2`, Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]int{}
	for rows.Next() {
		var host, ca string
		var n int
		if err := rows.Scan(&host, &ca, &n); err != nil {
			return nil, err
		}
		if out[host] == nil {
			out[host] = map[string]int{}
		}
		out[host][ca] = n
	}
	return out, rows.Err()
}

func DeleteHostRoot(ctx context.Context, tx *sql.Tx, hostID, fingerprint string) error {
	_, err := tx.ExecContext(ctx, `DELETE FROM host_roots WHERE host_id=? AND fingerprint=?`, hostID, fingerprint)
	return err
}
