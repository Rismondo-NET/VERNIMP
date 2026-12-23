package store

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
)

// SearchRecent bounds how far back a search reads tables that only grow: jobs,
// approvals and certificate requests. The job list has the same limit.
const SearchRecent = 500

// VersionMark is what a search has to know of an issued version. The rows
// themselves hold the certificate and its chain, so they are not read again for
// every search.
type VersionMark struct{ ID, CertificateID, Fingerprint, Serial string }

// VersionIndex keeps the fingerprint and serial of every issued version. A
// version is never changed in these and never removed, so each call reads only
// the rows added since the last one, by rowid.
type VersionIndex struct {
	mu    sync.Mutex
	last  int64
	marks []VersionMark
}

// Find returns the versions whose fingerprint or serial starts with digits, in
// the order they were issued. A prefix needs at least minPrefix digits; for a
// serial they are counted without its leading zeros. A serial is also found by
// all of its digits when they are too few for a prefix. The caller decides
// which certificates may be seen.
func (x *VersionIndex) Find(ctx context.Context, q Querier, digits string, minPrefix int) ([]VersionMark, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	rows, err := q.QueryContext(ctx, `SELECT rowid,id,certificate_id,lower(fingerprint),lower(serial) FROM versions WHERE rowid>? ORDER BY rowid`, x.last)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var row int64
		var m VersionMark
		if err := rows.Scan(&row, &m.ID, &m.CertificateID, &m.Fingerprint, &m.Serial); err != nil {
			return nil, err
		}
		x.last, x.marks = row, append(x.marks, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// A serial is stored without leading zeros, and shown with them elsewhere.
	serial := strings.TrimLeft(digits, "0")
	fingerprintPrefix, serialPrefix := len(digits) >= minPrefix, serial != "" && len(serial) >= minPrefix
	var out []VersionMark
	for _, m := range x.marks {
		if fingerprintPrefix && strings.HasPrefix(m.Fingerprint, digits) || serialPrefix && strings.HasPrefix(m.Serial, serial) || serial != "" && m.Serial == serial {
			out = append(out, m)
		}
	}
	return out, nil
}

// VersionNumber counts from the certificate's first version, deleted ones
// included, as the console does.
func VersionNumber(ctx context.Context, q Querier, m VersionMark) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*)+COALESCE(max(w.deleted_before),0) FROM versions v, versions w
		WHERE w.id=?1 AND v.certificate_id=?2 AND (v.created_ms,v.rowid)<=(w.created_ms,w.rowid)`, m.ID, m.CertificateID).Scan(&n)
	return n, err
}

// EndpointBindings returns the bindings that name at least one endpoint.
func EndpointBindings(ctx context.Context, q Querier) ([]Binding, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+bindCols+` FROM bindings WHERE endpoints<>'[]' ORDER BY consumer_id,kind,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Binding
	for rows.Next() {
		b, err := scanBinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// WatchedEndpoint is a monitored endpoint without its observations.
type WatchedEndpoint struct {
	ID, Name, Host, SNI string
	Port                int
}

// WatchedEndpoints returns every monitored endpoint by name.
func WatchedEndpoints(ctx context.Context, q Querier) ([]WatchedEndpoint, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,name,host,sni,port FROM monitored_endpoints ORDER BY name,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WatchedEndpoint
	for rows.Next() {
		var e WatchedEndpoint
		if err := rows.Scan(&e.ID, &e.Name, &e.Host, &e.SNI, &e.Port); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RequestSummary is a certificate request without its CSR and progress.
type RequestSummary struct {
	ID, Kind, State, Environment, RequesterName string
	Input                                       RequestInput
}

// RecentCertificateRequests returns the newest of the requests that
// ListCertificateRequests returns for the same caller, at most SearchRecent.
func RecentCertificateRequests(ctx context.Context, q Querier, requester string, reviewTeams []string, globalAdmin bool) ([]RequestSummary, error) {
	const cols = `SELECT id,kind,state,environment,input,
		COALESCE((SELECT COALESCE(NULLIF(u.display_name,''),u.username) FROM users u WHERE u.id=certificate_requests.requester_id),'') FROM certificate_requests `
	// Without a filter the newest rows are read by rowid. Otherwise the indexes
	// on requester and team find them.
	query, args := cols+`ORDER BY rowid DESC LIMIT ?`, []any{SearchRecent}
	if !globalAdmin {
		query, args = cols+`WHERE `+requestVisible+` ORDER BY created_ms DESC,id DESC LIMIT ?`, []any{requester, jsonString(reviewTeams), SearchRecent}
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RequestSummary
	for rows.Next() {
		var r RequestSummary
		var input string
		if err := rows.Scan(&r.ID, &r.Kind, &r.State, &r.Environment, &input, &r.RequesterName); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(input), &r.Input); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
