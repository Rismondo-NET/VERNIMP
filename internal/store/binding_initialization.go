package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Reads for the first setup of a binding: which worker host manages a
// device, and what became of the worker operation of a preflight job. They
// change nothing.

// WorkerHostIDForConnection returns the worker host that manages the device of
// a connection profile. There is at most one (worker_hosts_connection).
func WorkerHostIDForConnection(ctx context.Context, q Querier, connectionID string) (string, error) {
	var id string
	if connectionID == "" {
		return "", ErrNotFound
	}
	err := q.QueryRowContext(ctx, `SELECT id FROM worker_hosts WHERE connection_id=?`, connectionID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// JobOperation is the newest worker operation a job offered, as stored: its
// state ('offered', 'leased', 'reported' or 'unknown'), the status the agent
// reported ('ok', 'failed' or "") and the stored result.
type JobOperation struct {
	ID     string
	HostID string
	State  string
	Status string
	Result string
}

// LatestJobOperation returns the newest worker operation of a job whose
// operation kind is kind, or ErrNotFound when the job has offered none yet.
func LatestJobOperation(ctx context.Context, q Querier, jobID, kind string) (JobOperation, error) {
	var o JobOperation
	err := q.QueryRowContext(ctx, `SELECT id,host_id,state,reported_status,result FROM worker_operations
		WHERE job_id=? AND json_extract(operation,'$.kind')=? ORDER BY rowid DESC LIMIT 1`, jobID, kind).
		Scan(&o.ID, &o.HostID, &o.State, &o.Status, &o.Result)
	if errors.Is(err, sql.ErrNoRows) {
		return o, ErrNotFound
	}
	return o, err
}

// VersionIDOfCertificate returns the version of a certificate with this
// fingerprint, or ErrNotFound. A certificate holds a fingerprint at most once
// in practice; the newest such version is returned.
func VersionIDOfCertificate(ctx context.Context, q Querier, certificateID, fingerprint string) (string, error) {
	var id string
	err := q.QueryRowContext(ctx, `SELECT id FROM versions WHERE certificate_id=? AND fingerprint=? ORDER BY created_ms DESC, rowid DESC LIMIT 1`,
		certificateID, fingerprint).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// LaterJob is a job submitted after another one: its ID, state and params.
type LaterJob struct {
	ID     string
	State  string
	Params map[string]string
}

// LaterJobsOfSubject lists the jobs of kind for one subject that were
// submitted after the job after, oldest first. A params value that cannot be
// decoded is returned as nil params, never skipped.
func LaterJobsOfSubject(ctx context.Context, q Querier, kind, subjectType, subjectID, after string) ([]LaterJob, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,state,params FROM jobs WHERE kind=? AND subject_type=? AND subject_id=?
		AND rowid>(SELECT rowid FROM jobs WHERE id=?) ORDER BY rowid`, kind, subjectType, subjectID, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LaterJob
	for rows.Next() {
		var j LaterJob
		var raw string
		if err := rows.Scan(&j.ID, &j.State, &raw); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &j.Params) != nil {
			j.Params = nil
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
