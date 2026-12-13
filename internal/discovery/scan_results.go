package discovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ScanCertificate is the immutable leaf identity behind a sighting. Do
// not attach later chain evaluations or a different run's latest result.
type ScanCertificate struct {
	Names       []string  `json:"names"`
	Issuer      string    `json:"issuer"`
	NotAfter    time.Time `json:"notAfter"`
	Fingerprint string    `json:"fingerprint"`
}

type EndpointResult struct {
	Certificate *ScanCertificate `json:"certificate,omitempty"`
	Host        string           `json:"host"`
	Port        int              `json:"port"`
	Protocol    string           `json:"protocol"`
	Intent      time.Time        `json:"intentAt"`
	Finished    *time.Time       `json:"outcomeAt"`
	Outcome     string           `json:"outcome"`
	SightingID  string           `json:"sightingId,omitempty"`
	Attempts    int              `json:"attempts"`
	Cause       cause.Cause      `json:"-"`
}

func (s *Service) ScanRun(ctx context.Context, id string) (engine.Job, []EndpointResult, error) {
	job, err := s.Engine.Job(ctx, id)
	if err != nil {
		return job, nil, err
	}
	if job.Kind != ScanKind {
		return job, nil, store.ErrNotFound
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT a.host,a.port,a.protocol,intent_ms,outcome_ms,outcome,cause_code,COALESCE(sighting_id,''),attempts,
		COALESCE(s.facts,''),COALESCE(s.fingerprint,'')
		FROM (
			SELECT *, ROW_NUMBER() OVER (PARTITION BY host,port,protocol ORDER BY id DESC) AS position,
				COUNT(*) OVER (PARTITION BY host,port,protocol) AS attempts
			FROM discovery_scan_attempts WHERE job_id=?
		) a LEFT JOIN discovery_sightings s ON s.id=a.sighting_id WHERE position=1 ORDER BY a.host,a.port,a.protocol`, id)
	if err != nil {
		return job, nil, err
	}
	defer rows.Close()
	out := []EndpointResult{}
	for rows.Next() {
		var x EndpointResult
		var facts, fingerprint string
		var intent int64
		var outcome sql.NullInt64
		if err := rows.Scan(&x.Host, &x.Port, &x.Protocol, &intent, &outcome, &x.Outcome, &x.Cause.Code, &x.SightingID, &x.Attempts, &facts, &fingerprint); err != nil {
			return job, nil, err
		}
		if x.Outcome == outcomeObserved && facts != "" {
			var cert ScanCertificate
			if err := json.Unmarshal([]byte(facts), &cert); err != nil {
				return job, nil, err
			}
			if cert.Names == nil {
				cert.Names = []string{}
			}
			cert.Fingerprint = fingerprint
			x.Certificate = &cert
		}
		x.Intent = store.T(intent)
		if outcome.Valid {
			at := store.T(outcome.Int64)
			x.Finished = &at
		}
		if x.Cause.Code != "" {
			x.Cause.Evidence = map[string]any{"endpoint": net.JoinHostPort(x.Host, strconv.Itoa(x.Port)), "protocol": x.Protocol}
			if x.Cause.Code == cause.DiscoveryScanRefused {
				x.Cause.Evidence["setting"] = "scan_allow_cidrs"
			}
		}
		out = append(out, x)
	}
	return job, out, rows.Err()
}
