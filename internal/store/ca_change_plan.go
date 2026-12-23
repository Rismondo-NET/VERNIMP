package store

import (
	"context"
	"database/sql"
	"time"
)

// CAPlanGeneration includes retired generations even after publication ends.
// No CA key references, signing requests or secret rows are needed for a plan.
type CAPlanGeneration struct {
	ID, ProfileID, Name, Kind, ChainPEM string
	Generation                          int
	Active                              bool
	DER                                 []byte
	CRLNext, ServeUntil                 time.Time
}

func CAPlanGenerations(ctx context.Context, q Querier) ([]CAPlanGeneration, error) {
	rows, err := q.QueryContext(ctx, `SELECT g.id,g.ca_profile_id,p.name,i.kind,g.generation,g.active,
 g.cert_der,g.chain_pem,g.crl_next_update_ms,g.serve_until_ms
 FROM issuing_ca_generations g JOIN ca_profiles p ON p.id=g.ca_profile_id
 JOIN issuing_ca_profiles i ON i.ca_profile_id=p.id ORDER BY p.name,g.generation DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CAPlanGeneration
	for rows.Next() {
		var g CAPlanGeneration
		var next int64
		var until sql.NullInt64
		if err := rows.Scan(&g.ID, &g.ProfileID, &g.Name, &g.Kind, &g.Generation, &g.Active, &g.DER, &g.ChainPEM, &next, &until); err != nil {
			return nil, err
		}
		g.CRLNext, g.ServeUntil = T(next), FromNullMs(until)
		out = append(out, g)
	}
	return out, rows.Err()
}

func CAPlanSigners(ctx context.Context, q Querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT version_id,generation_id FROM issuing_ca_versions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]string)
	for rows.Next() {
		var version, generation string
		if err := rows.Scan(&version, &generation); err != nil {
			return nil, err
		}
		out[version] = generation
	}
	return out, rows.Err()
}

// The last attempt at the current revision wins, including failed attempts.
type CAPlanMonitor struct {
	ID, Name, Host, SNI, CertificateID, Status, Fingerprint, ChainResult, Expiry string
	Port, IntervalSeconds                                                        int
	Checked                                                                      time.Time
	Paused                                                                       bool
	NameMatch                                                                    sql.NullBool
}

func CAPlanMonitors(ctx context.Context, q Querier) ([]CAPlanMonitor, error) {
	rows, err := q.QueryContext(ctx, `SELECT e.id,e.name,e.host,e.port,e.sni,e.interval_seconds,e.paused,
 COALESCE(e.certificate_id,''),o.checked_ms,COALESCE(`+MonitorStatus+`,''),COALESCE(o.fingerprint,''),
 COALESCE(json_extract(o.facts,'$.chainResult'),''),json_extract(o.facts,'$.nameMatches'),
 COALESCE(json_extract(o.facts,'$.notAfter'),'')
 FROM monitored_endpoints e LEFT JOIN monitor_observations o ON o.observation_id=(
 SELECT observation_id FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision
 ORDER BY observation_id DESC LIMIT 1) ORDER BY e.name,e.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CAPlanMonitor
	for rows.Next() {
		var m CAPlanMonitor
		var checked sql.NullInt64
		if err := rows.Scan(&m.ID, &m.Name, &m.Host, &m.Port, &m.SNI, &m.IntervalSeconds, &m.Paused, &m.CertificateID, &checked, &m.Status, &m.Fingerprint, &m.ChainResult, &m.NameMatch, &m.Expiry); err != nil {
			return nil, err
		}
		m.Checked = FromNullMs(checked)
		out = append(out, m)
	}
	return out, rows.Err()
}
