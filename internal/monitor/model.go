// Package monitor manages read-only TLS endpoint observations and certificates
// whose requests are signed outside VERNIMP.
package monitor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	ObjectType      = "monitored_endpoint"
	Kind            = "monitor_probe"
	defaultInterval = 6 * 60 * 60
	historyPageSize = 50
)

var ErrInvalid = errors.New("invalid monitor request")

func invalid(message string) error { return fmt.Errorf("%w: %s", ErrInvalid, message) }

type Service struct {
	DB           *store.DB
	Clock        clock.Clock
	Audit        *audit.Writer
	Engine       *engine.Engine
	Discovery    *discovery.Service
	Keys         *keystore.Keystore
	Approvals    *approval.Service
	Environments authz.Environments
}

type EndpointInput struct {
	Revision        *string `json:"revision,omitempty"`
	Name            string  `json:"name"`
	Address         string  `json:"address"`
	SNI             string  `json:"sni"`
	Protocol        string  `json:"protocol"`
	IntervalSeconds int     `json:"intervalSeconds"`
	ExpiryDays      []int   `json:"expiryDays"`
	Paused          bool    `json:"paused"`
}

type Endpoint struct {
	Revision string `json:"revision"`
	EndpointInput
	ID          string     `json:"id"`
	Host        string     `json:"host"`
	Port        int        `json:"port"`
	NextProbeAt *time.Time `json:"nextProbeAt"`
	SightingID  string     `json:"sightingId,omitempty"`
	// ServedSightingID is the inventory record of the certificate that the
	// endpoint served last. Detail only.
	ServedSightingID string        `json:"servedSightingId,omitempty"`
	CertificateID    string        `json:"certificateId,omitempty"`
	Latest           *Observation  `json:"latest,omitempty"`
	LastServed       *Observation  `json:"lastServed,omitempty"`
	LastStatus       string        `json:"lastStatus,omitempty"`
	LastCause        string        `json:"lastCause,omitempty"`
	LastExpiry       string        `json:"lastExpiry,omitempty"`
	LastCheckedAt    *time.Time    `json:"lastCheckedAt,omitempty"`
	LastTrust        *TrustSummary `json:"lastTrust,omitempty"`
	revision         int
	next             int64
	failures         int
}

// TrustSummary is a projection of the latest successful live check only when
// it is also the latest attempt. It never includes a chain or verification flag.
type TrustSummary struct {
	Issuer      string   `json:"issuer"`
	ChainResult string   `json:"chainResult"`
	TrustRoots  []string `json:"trustRoots,omitempty"`
	NameMatches *bool    `json:"nameMatches"`
}

type Observation struct {
	ID           int64            `json:"id"`
	CheckedAt    time.Time        `json:"checkedAt"`
	Status       string           `json:"status"`
	Cause        string           `json:"cause,omitempty"`
	Fingerprint  string           `json:"fingerprint,omitempty"`
	VersionID    string           `json:"versionId,omitempty"`
	Verified     bool             `json:"verified"`
	Facts        *discovery.Facts `json:"facts,omitempty"`
	ChainPEM     string           `json:"chainPem,omitempty"`
	Completeness string           `json:"chainCompleteness,omitempty"`
}

func normalizeThresholds(days []int) ([]int, error) {
	if len(days) > 10 {
		return nil, invalid("choose at most ten expiry thresholds")
	}
	out := slices.Clone(days)
	slices.SortFunc(out, func(a, b int) int { return b - a })
	for i, day := range out {
		if day < 1 || day > 365 || (i > 0 && out[i-1] == day) {
			return nil, invalid("expiry thresholds must be distinct days between 1 and 365")
		}
	}
	return out, nil
}

func normalizeEndpoint(in EndpointInput) (Endpoint, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(in.Address))
	port, portErr := strconv.Atoi(portText)
	host, valid := discovery.ProbeHost(host)
	if err != nil || portErr != nil || !valid || port < 1 || port > 65535 {
		return Endpoint{}, invalid("enter a hostname or IP address and port, with brackets around IPv6")
	}
	in.Address = net.JoinHostPort(host, strconv.Itoa(port))
	in.SNI = strings.TrimSpace(in.SNI)
	if in.SNI != "" {
		in.SNI, valid = discovery.ProbeHost(in.SNI)
		if !valid {
			return Endpoint{}, invalid("enter a valid TLS server name")
		}
	}
	if in.Protocol == "" {
		in.Protocol = "tls"
	}
	if !discovery.ProbeProtocol(in.Protocol) {
		return Endpoint{}, invalid("choose a supported TLS protocol")
	}
	if in.IntervalSeconds == 0 {
		in.IntervalSeconds = defaultInterval
	}
	if in.IntervalSeconds < 60 || in.IntervalSeconds > 30*24*60*60 {
		return Endpoint{}, invalid("the probe interval must be between one minute and 30 days")
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = in.Address
	}
	if len(in.Name) > 300 || strings.ContainsFunc(in.Name, unicode.IsControl) {
		return Endpoint{}, invalid("enter a display name of at most 300 bytes")
	}
	in.ExpiryDays, err = normalizeThresholds(in.ExpiryDays)
	return Endpoint{EndpointInput: in, Host: host, Port: port}, err
}

const endpointCols = `id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,e.revision,next_probe_ms,
 failures,COALESCE(sighting_id,''),COALESCE(certificate_id,'')`

type scanner interface{ Scan(...any) error }

func readEndpoint(row scanner) (Endpoint, error) {
	return readEndpointSummary(row, false)
}

func readEndpointSummary(row scanner, summary bool) (Endpoint, error) {
	var e Endpoint
	var thresholds string
	fields := []any{&e.ID, &e.Name, &e.Host, &e.Port, &e.Protocol, &e.SNI, &e.IntervalSeconds, &thresholds,
		&e.Paused, &e.revision, &e.next, &e.failures, &e.SightingID, &e.CertificateID}
	var checked sql.NullInt64
	var facts string
	if summary {
		fields = append(fields, &e.LastStatus, &e.LastCause, &e.LastExpiry, &checked, &facts)
	}
	if err := row.Scan(fields...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = store.ErrNotFound
		}
		return e, err
	}
	if checked.Valid {
		at := store.T(checked.Int64)
		e.LastCheckedAt = &at
		if e.LastStatus == "observed" {
			if err := json.Unmarshal([]byte(facts), &e.LastTrust); err != nil {
				return e, err
			}
		}
	}
	if err := json.Unmarshal([]byte(thresholds), &e.ExpiryDays); err != nil {
		return e, err
	}
	e.Address = net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	// The probe revision only tracks address changes. Include all editable settings here.
	e.Revision = store.EditRevision(e.ID, e.EndpointInput)
	if !e.Paused {
		next := store.T(e.next)
		e.NextProbeAt = &next
	}
	return e, nil
}

func getEndpoint(ctx context.Context, q store.Querier, id string) (Endpoint, error) {
	return readEndpoint(q.QueryRowContext(ctx, `SELECT `+endpointCols+` FROM monitored_endpoints e WHERE id=?`, id))
}

func (s *Service) List(ctx context.Context) ([]Endpoint, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT `+endpointCols+`,
 COALESCE(`+store.MonitorStatus+`,''),COALESCE(cause_code,''),
 COALESCE((SELECT json_extract(facts,'$.notAfter') FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision AND status='observed'
  ORDER BY observation_id DESC LIMIT 1),''),
 o.checked_ms,COALESCE(o.facts,'{}')
 FROM monitored_endpoints e LEFT JOIN monitor_observations o ON o.observation_id=(
  SELECT observation_id FROM monitor_observations WHERE endpoint_id=e.id AND revision=e.revision
  ORDER BY observation_id DESC LIMIT 1)
 ORDER BY name,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Endpoint{}
	for rows.Next() {
		e, err := readEndpointSummary(rows, true)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Service) Detail(ctx context.Context, id string) (Endpoint, error) {
	db := s.DB.SQL()
	e, err := getEndpoint(ctx, db, id)
	if err != nil {
		return e, err
	}
	row := db.QueryRowContext(ctx, `SELECT `+observationCols+` FROM monitor_observations
 WHERE endpoint_id=? AND revision=? ORDER BY observation_id DESC LIMIT 1`, id, e.revision)
	o, err := readObservation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return e, nil
	}
	if err != nil {
		return e, err
	}
	if o.Status == "observed" && o.VersionID != "" && e.CertificateID != "" {
		v, err := store.CurrentVersion(ctx, db, e.CertificateID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return e, err
		}
		o.Verified = v.ID == o.VersionID && v.Fingerprint == o.Fingerprint
	}
	e.Latest = &o
	if o.Status != "observed" {
		prior, err := readObservation(db.QueryRowContext(ctx, `SELECT `+observationCols+` FROM monitor_observations
 WHERE endpoint_id=? AND revision=? AND status='observed' ORDER BY observation_id DESC LIMIT 1`, id, e.revision))
		if err == nil {
			e.LastServed = &prior
		} else if !errors.Is(err, sql.ErrNoRows) {
			return e, err
		}
	}
	for _, served := range []*Observation{e.Latest, e.LastServed} {
		if served != nil && served.Fingerprint != "" {
			e.ServedSightingID, err = discovery.SightingOfProbe(ctx, db, e.Host, e.Port, e.Protocol, e.SNI, served.Fingerprint)
			return e, err
		}
	}
	return e, nil
}

const observationCols = `observation_id,checked_ms,` + store.MonitorStatus + `,cause_code,fingerprint,COALESCE(expected_version_id,''),facts,chain_pem`

func readObservation(row scanner) (Observation, error) {
	var o Observation
	var at int64
	var facts string
	err := row.Scan(&o.ID, &at, &o.Status, &o.Cause, &o.Fingerprint, &o.VersionID, &facts, &o.ChainPEM)
	if err != nil {
		return o, err
	}
	o.CheckedAt = store.T(at)
	if o.Fingerprint != "" {
		o.Facts = &discovery.Facts{}
		if err := json.Unmarshal([]byte(facts), o.Facts); err != nil {
			return o, err
		}
		o.Completeness = "unknown"
		switch o.Facts.ChainResult {
		case tlsprobe.ChainOK:
			o.Completeness = "complete"
		case tlsprobe.ChainIncomplete:
			o.Completeness = "incomplete"
		}
		if o.Facts.SelfSigned && o.Completeness == "unknown" {
			o.Completeness = "complete"
		}
	}
	return o, nil
}

func (s *Service) History(ctx context.Context, id string, before int64) ([]Observation, error) {
	db := s.DB.SQL()
	if _, err := getEndpoint(ctx, db, id); err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT `+observationCols+` FROM monitor_observations
 WHERE endpoint_id=? AND changed=1 AND (?=0 OR observation_id<?)
 ORDER BY observation_id DESC LIMIT ?`, id, before, before, historyPageSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Observation{}
	for rows.Next() {
		o, err := readObservation(rows)
		if err != nil {
			return nil, err
		}
		o.ChainPEM = ""
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Service) Save(ctx context.Context, actor, id string, in EndpointInput, sightingID string) (Endpoint, error) {
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		var sighting any
		if sightingID != "" {
			x, err := discovery.MonitoredSighting(ctx, tx, sightingID)
			if err != nil {
				if errors.Is(err, discovery.ErrInvalid) {
					return invalid("choose a served endpoint from a network scan")
				}
				return err
			}
			in.Address, in.Protocol = net.JoinHostPort(x.Host, strconv.Itoa(x.Port)), x.Protocol
			sighting = x.ID
		}
		e, err := normalizeEndpoint(in)
		if err != nil {
			return err
		}
		now := store.Ms(s.Clock.Now())
		action, changed := "monitor.endpoint.created", false
		if id == "" {
			if err := s.checkAddress(ctx, tx, e.Host); err != nil {
				return err
			}
			id = store.NewID("mon")
			_, err = tx.ExecContext(ctx, `INSERT INTO monitored_endpoints
 (id,name,host,port,protocol,sni,interval_seconds,thresholds,paused,next_probe_ms,sighting_id)
 VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, e.Name, e.Host, e.Port, e.Protocol, e.SNI, e.IntervalSeconds, store.JSONString(e.ExpiryDays), e.Paused, now, sighting)
		} else {
			action = "monitor.endpoint.updated"
			old, err := getEndpoint(ctx, tx, id)
			if err != nil {
				return err
			}
			if in.Revision != nil && *in.Revision != old.Revision {
				return store.ErrSettingsChanged
			}
			changed = old.Address != e.Address || old.SNI != e.SNI || old.Protocol != e.Protocol
			if old.Host != e.Host {
				if err := s.checkAddress(ctx, tx, e.Host); err != nil {
					return err
				}
			}
			// Nothing checks a paused endpoint, so nothing would close them.
			if changed || e.Paused {
				if err := s.clearFindings(ctx, tx, id); err != nil {
					return err
				}
			}
			_, err = tx.ExecContext(ctx, `UPDATE monitored_endpoints
 SET name=?,host=?,port=?,protocol=?,sni=?,interval_seconds=?,thresholds=?,paused=?,next_probe_ms=?,
     revision=revision+?,failures=CASE WHEN ? THEN 0 ELSE failures END WHERE id=?`,
				e.Name, e.Host, e.Port, e.Protocol, e.SNI, e.IntervalSeconds, store.JSONString(e.ExpiryDays), e.Paused, now, changed, changed, id)
			if err != nil {
				if store.IsUnique(err) {
					return store.ErrConflict
				}
				return err
			}
		}
		if store.IsUnique(err) {
			return store.ErrConflict
		}
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: ObjectType, ObjectID: id,
			Detail: map[string]any{"address": e.Address, "protocol": e.Protocol, "sighting": sightingID, "connectionChanged": changed}})
	})
	if err != nil {
		return Endpoint{}, err
	}
	return s.Detail(ctx, id)
}

// checkAddress refuses an address that no check could ever reach, with the
// reason, before it is saved.
func (s *Service) checkAddress(ctx context.Context, q store.Querier, host string) error {
	reason, err := s.Discovery.CheckMonitorAddress(ctx, q, host)
	if err != nil || reason == "" {
		return err
	}
	why := discovery.AddressRefused(host, reason)
	return cause.With(fmt.Errorf("%w: %s", ErrInvalid, cause.Sentence(why, false)), why.Code, why.Evidence)
}

func (s *Service) Policy(ctx context.Context, q store.Querier) ([]int, error) {
	var raw string
	err := q.QueryRowContext(ctx, `SELECT expiry_days FROM monitor_policy WHERE id=1`).Scan(&raw)
	var days []int
	if err == nil {
		err = json.Unmarshal([]byte(raw), &days)
	}
	return days, err
}

func (s *Service) SetPolicy(ctx context.Context, actor string, days []int) error {
	days, err := normalizeThresholds(days)
	if err != nil {
		return err
	}
	if len(days) == 0 {
		return invalid("configure at least one global expiry threshold")
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE monitor_policy SET expiry_days=? WHERE id=1`, store.JSONString(days)); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "monitor.policy.updated", ObjectType: "settings", ObjectID: "monitor",
			Detail: map[string]any{"expiryDays": days}})
	})
}
