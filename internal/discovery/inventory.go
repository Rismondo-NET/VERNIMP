// Package discovery records where certificates were observed and assesses
// them separately from the lifecycle of the certificates VERNIMP manages.
package discovery

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	NetworkSource = "network_scan"
	maxChainBytes = 256 << 10
)

var ErrInvalid = errors.New("invalid discovery input")

type Service struct {
	Adapters  *adapters.Registry
	DB        *store.DB
	Clock     clock.Clock
	Audit     *audit.Writer
	Engine    *engine.Engine
	Guard     *netguard.Guard
	Keys      *keystore.Keystore
	Allowlist netguard.AddressList
	// TenantNetworks limits scans to the discovery ranges of the cell's
	// tenant. nil is the combined cell: the allowlist alone decides.
	TenantNetworks *netguard.TenantScope

	scanned atomic.Bool // a run ended since TakeScanned
}

// TakeScanned reports once that a run of a scan has ended.
func (s *Service) TakeScanned() bool { return s.scanned.Swap(false) }

type Source struct {
	ID              string          `json:"id"`
	Kind            string          `json:"kind"`
	Name            string          `json:"name"`
	Settings        json.RawMessage `json:"settings"`
	TLSRootStatus   string          `json:"tlsRootStatus,omitempty"`
	TokenConfigured bool            `json:"tokenConfigured,omitempty"`
}

func (s *Service) Sources(ctx context.Context) ([]Source, error) {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT id,kind,name,settings,ct_token_secret_id IS NOT NULL FROM discovery_sources ORDER BY name,id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Source{}
	for rows.Next() {
		var src Source
		var settings string
		if err := rows.Scan(&src.ID, &src.Kind, &src.Name, &settings, &src.TokenConfigured); err != nil {
			return nil, err
		}
		src.Settings = json.RawMessage(settings)
		if src.Kind == ctSourceKind {
			var ct CTSourceInput
			if err := json.Unmarshal(src.Settings, &ct); err != nil {
				return nil, err
			}
			if ct.TLSRootsPEM != "" {
				src.TLSRootStatus = "configured"
			} else if _, system := OfflineSystemRoots(); system {
				src.TLSRootStatus = "system"
			} else {
				src.TLSRootStatus = "missing"
			}
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

// Observation is the common input for an inventory source. A source may know
// the leaf without having observed a served chain, such as a CT search.
type Observation struct {
	SourceID, Place, Host, Protocol string
	Port                            int
	Certificates                    []*x509.Certificate // leaf first
	Served                          bool
}

// Recorder is the inventory interface for server-side producers.
type Recorder interface {
	Record(context.Context, Observation) (Sighting, error)
}

type Sighting struct {
	ID              string        `json:"id"`
	SourceID        string        `json:"sourceId"`
	Place           string        `json:"place"`
	Host            string        `json:"host,omitempty"`
	Port            int           `json:"port,omitempty"`
	Protocol        string        `json:"protocol,omitempty"`
	Fingerprint     string        `json:"fingerprint"`
	SPKIFingerprint string        `json:"spkiFingerprint"`
	FirstSeen       time.Time     `json:"firstSeen"`
	LastSeen        time.Time     `json:"lastSeen"`
	ChainPEM        string        `json:"chainPem,omitempty"`
	Findings        []cause.Cause `json:"findings"`
	Match           Match         `json:"match"`
	Claim           *Claim        `json:"claim,omitempty"`
	Facts
	FileState     string `json:"fileState,omitempty"`
	latestAtPlace bool
	ctTBS         string
	row           int64
}

type trust struct {
	roots         *x509.CertPool
	rootSets      []string
	intermediates []*x509.Certificate
}

func OfflineSystemRoots() (*x509.CertPool, bool) {
	// On Windows and Apple platforms a system pool would let the OS verifier
	// fetch issuer material from URLs in a peer's certificate. The Linux
	// system pool is local, so it can also inform discovery on the server.
	if runtime.GOOS == "linux" {
		if system, err := x509.SystemCertPool(); err == nil {
			return system, true
		}
	}
	return x509.NewCertPool(), false
}

func (s *Service) trust(ctx context.Context) (trust, error) {
	roots, system := OfflineSystemRoots()
	t := trust{roots: roots, rootSets: []string{}}
	if system {
		t.rootSets = append(t.rootSets, "linux_system_roots")
	}
	local, err := store.GetInternalCA(ctx, s.DB.SQL())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return trust{}, err
	}
	if err == nil {
		certs, err := pki.ParseCertificatesPEM([]byte(local.CertPEM))
		if err != nil {
			return trust{}, err
		}
		for _, cert := range certs {
			roots.AddCert(cert)
		}
		t.rootSets = append(t.rootSets, "installation_ca")
	}
	cas, err := store.ListCAProfiles(ctx, s.DB.SQL())
	if err != nil {
		return trust{}, err
	}
	configured := false
	for _, ca := range cas {
		if ca.IssuerRootsPEM == "" {
			continue
		}
		if !roots.AppendCertsFromPEM([]byte(ca.IssuerRootsPEM)) {
			return trust{}, errors.New("discovery: invalid configured issuer roots")
		}
		configured = true
	}
	if configured {
		t.rootSets = append(t.rootSets, "configured_issuer_roots")
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT DISTINCT chain_pem FROM versions WHERE chain_pem<>''`)
	if err != nil {
		return t, err
	}
	defer rows.Close()
	for rows.Next() {
		var pem string
		if err := rows.Scan(&pem); err != nil {
			return t, err
		}
		certs, err := pki.ParseCertificatesPEM([]byte(pem))
		if err != nil {
			return t, fmt.Errorf("discovery: invalid stored chain: %w", err)
		}
		t.intermediates = append(t.intermediates, certs...)
	}
	return t, rows.Err()
}

func observe(in Observation, now time.Time, t trust) (Sighting, error) {
	if in.SourceID == "" || in.Place == "" || len(in.Place) > 512 || len(in.Certificates) == 0 || len(in.Certificates) > 32 {
		return Sighting{}, fmt.Errorf("%w: a sighting needs a source, place and certificate chain", ErrInvalid)
	}
	size := 0
	for _, cert := range in.Certificates {
		if cert == nil || len(cert.Raw) == 0 {
			return Sighting{}, fmt.Errorf("%w: invalid certificate", ErrInvalid)
		}
		size += len(cert.Raw)
	}
	if size > maxChainBytes {
		return Sighting{}, fmt.Errorf("%w: certificate chain is too large", ErrInvalid)
	}
	facts := inspect(in.Certificates, in.Host, now, t.roots, t.intermediates)
	if !in.Served {
		facts.ChainResult, facts.Presented = chainNotObserved, 0
	} else {
		facts.TrustRoots = t.rootSets
	}
	leaf := in.Certificates[0]
	return Sighting{
		ID: store.NewID("sight"), SourceID: in.SourceID, Place: in.Place, Host: in.Host,
		Port: in.Port, Protocol: in.Protocol, Fingerprint: pki.Fingerprint(leaf), SPKIFingerprint: pki.SPKIFingerprint(leaf),
		FirstSeen: now, LastSeen: now, ChainPEM: string(pki.EncodeCertificatesPEM(in.Certificates...)), Facts: facts,
	}, nil
}

// Record saves a public-certificate observation and returns its stable ID.
func (s *Service) Record(ctx context.Context, in Observation) (Sighting, error) {
	t, err := s.trust(ctx)
	if err != nil {
		return Sighting{}, err
	}
	out, err := observe(in, s.Clock.Now(), t)
	if err != nil {
		return out, err
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error { return recordSighting(ctx, tx, &out) })
	return out, err
}

// recordSighting saves what a source saw. A certificate from the network is the
// answer of its place until the next one.
func recordSighting(ctx context.Context, q store.Querier, x *Sighting) error {
	serving := x.SourceID == NetworkSource
	if serving {
		if err := notServing(ctx, q, x.Place, x.Fingerprint); err != nil {
			return err
		}
	}
	var first, last int64
	err := q.QueryRowContext(ctx, `INSERT INTO discovery_sightings
		(id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,chain_pem,first_seen_ms,last_seen_ms,ct_tbs,serving)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(source_id,place,fingerprint) DO UPDATE SET serving=excluded.serving,
		first_seen_ms=MIN(first_seen_ms,excluded.first_seen_ms),
		host=CASE WHEN excluded.last_seen_ms>=last_seen_ms THEN excluded.host ELSE host END,
		port=CASE WHEN excluded.last_seen_ms>=last_seen_ms THEN excluded.port ELSE port END,
		protocol=CASE WHEN excluded.last_seen_ms>=last_seen_ms THEN excluded.protocol ELSE protocol END,
		facts=CASE WHEN excluded.last_seen_ms>=last_seen_ms THEN excluded.facts ELSE facts END,
		chain_pem=CASE WHEN excluded.last_seen_ms>=last_seen_ms THEN excluded.chain_pem ELSE chain_pem END,
		ct_tbs=CASE WHEN excluded.last_seen_ms>=last_seen_ms THEN excluded.ct_tbs ELSE ct_tbs END,
		last_seen_ms=MAX(last_seen_ms,excluded.last_seen_ms)
		RETURNING id,first_seen_ms,last_seen_ms`,
		x.ID, x.SourceID, x.Place, x.Host, x.Port, x.Protocol, x.Fingerprint, x.SPKIFingerprint, store.JSONString(x.Facts), x.ChainPEM,
		store.Ms(x.FirstSeen), store.Ms(x.LastSeen), x.ctTBS, serving).Scan(&x.ID, &first, &last)
	x.FirstSeen, x.LastSeen = store.T(first), store.T(last)
	return err
}

const sightingColumns = `id,source_id,place,host,port,protocol,fingerprint,spki_fingerprint,facts,first_seen_ms,last_seen_ms,ct_tbs,rowid,
 CASE WHEN s.source_id='ssh_files' THEN COALESCE((SELECT CASE WHEN outcome='observed' THEN 'current' ELSE 'stale' END FROM discovery_ssh_files WHERE sighting_id=s.id),'history') ELSE '' END`
const latestAtPlace = `NOT EXISTS(SELECT 1 FROM discovery_sightings newer WHERE newer.source_id=s.source_id AND newer.place=s.place
	AND (newer.last_seen_ms>s.last_seen_ms OR (newer.last_seen_ms=s.last_seen_ms AND newer.rowid>s.rowid)))`

func readSighting(r interface{ Scan(...any) error }) (Sighting, error) {
	var x Sighting
	var first, last int64
	var facts string
	err := r.Scan(&x.ID, &x.SourceID, &x.Place, &x.Host, &x.Port, &x.Protocol, &x.Fingerprint,
		&x.SPKIFingerprint, &facts, &first, &last, &x.ctTBS, &x.row, &x.FileState, &x.ChainPEM, &x.latestAtPlace)
	if errors.Is(err, sql.ErrNoRows) {
		return x, store.ErrNotFound
	}
	if err != nil {
		return x, err
	}
	x.FirstSeen, x.LastSeen = store.T(first), store.T(last)
	if err := json.Unmarshal([]byte(facts), &x.Facts); err != nil {
		return x, err
	}
	if x.Serial == "" && x.ChainPEM != "" {
		certs, err := pki.ParseCertificatesPEM([]byte(x.ChainPEM))
		if err != nil {
			return x, err
		}
		x.Serial = certs[0].SerialNumber.Text(16)
		x.Precertificate = IsPrecertificate(certs[0])
	}
	return x, nil
}

func (s *Service) Policy(ctx context.Context) (int, error) {
	var days int
	err := s.DB.SQL().QueryRowContext(ctx, `SELECT expiring_days FROM discovery_policy WHERE id=1`).Scan(&days)
	return days, err
}

func (s *Service) SetPolicy(ctx context.Context, actor string, days int) error {
	if days < 1 || days > 365 {
		return fmt.Errorf("%w: expiringDays must be between 1 and 365", ErrInvalid)
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE discovery_policy SET expiring_days=? WHERE id=1`, days); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "discovery.policy.updated",
			ObjectType: "discovery_policy", ObjectID: "1", Detail: map[string]any{"expiringDays": days}})
	})
}

// MatchExpired asks for certificates without a held version that a service still used after their end.
const MatchExpired = "expired"

type SightingFilter struct {
	Finding   string
	Match     string
	ExpiresBy time.Time
	Limit     int
	Offset    int
}

// Sightings lists a page without the large chain field. Finding and expiry
// filters apply before pagination.
func (s *Service) Sightings(ctx context.Context, f SightingFilter) ([]Sighting, bool, error) {
	limit := f.Limit
	if limit <= 0 || limit > 250 {
		limit = 250
	}
	out := []Sighting{}
	more := false
	offset := max(0, f.Offset)
	err := s.visitSightings(ctx, f, func(x Sighting) bool {
		if offset > 0 {
			offset--
			return true
		}
		if len(out) == limit {
			more = true
			return false
		}
		out = append(out, x)
		return true
	})
	return out, more, err
}

// Summary counts sightings without a held version, by current finding.
type Summary struct {
	Total     int            `json:"total"`
	ByFinding map[string]int `json:"byFinding"`
	// ExpiredInUse is 0 when no scan is active: what was seen once is no news.
	ExpiredInUse int `json:"expiredInUse"`
}

func (s *Service) Summary(ctx context.Context) (Summary, error) {
	out := Summary{ByFinding: map[string]int{}}
	var scans bool
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM discovery_scan_jobs WHERE paused=0)`).Scan(&scans); err != nil {
		return out, err
	}
	err := s.visitSightings(ctx, SightingFilter{Match: "outside"}, func(x Sighting) bool {
		out.Total++
		if scans && x.usedAfterEnd() {
			out.ExpiredInUse++
		}
		counted := make(map[string]bool, len(x.Findings))
		for _, finding := range x.Findings {
			if counted[finding.Code] {
				continue
			}
			counted[finding.Code] = true
			out.ByFinding[finding.Code]++
		}
		return true
	})
	return out, err
}

// usedAfterEnd leaves out replaced certificates and those only a public log knows. They expire too, and nobody has to act.
func (x *Sighting) usedAfterEnd() bool {
	return x.SourceID == NetworkSource && x.latestAtPlace && x.LastSeen.After(x.NotAfter)
}

func (s *Service) visitSightings(ctx context.Context, f SightingFilter, visit func(Sighting) bool) error {
	days, err := s.Policy(ctx)
	if err != nil {
		return err
	}
	matches, err := loadMatches(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	if err := s.addSightedKeys(ctx, matches.keys); err != nil {
		return err
	}
	watches, err := s.CTWatches(ctx)
	if err != nil {
		return err
	}
	delivered, err := s.deliveredPlaces(ctx)
	if err != nil {
		return err
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT `+sightingColumns+`,
		CASE WHEN json_extract(facts,'$.serial') IS NULL THEN chain_pem ELSE '' END,`+latestAtPlace+`
		FROM discovery_sightings s WHERE json_extract(facts,'$.ctProblem') IS NULL ORDER BY last_seen_ms DESC,id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	now := s.Clock.Now()
	for rows.Next() {
		x, err := readSighting(rows)
		if err != nil {
			return err
		}
		if !f.ExpiresBy.IsZero() && x.NotAfter.After(f.ExpiresBy) {
			continue
		}
		x.ChainPEM = ""
		x.Match = matches.match(x)
		switch f.Match {
		case "":
		case "outside", MatchExpired:
			if x.Match.Status == "matched" || f.Match == MatchExpired && !x.usedAfterEnd() {
				continue
			}
		default:
			if x.Match.Status != f.Match {
				continue
			}
		}
		x.assess(now, days, matches.keys)
		x.Findings = unexpectedIssuers(x.Findings, x.Facts, watches)
		x.assessDelivery(delivered)
		if f.Finding != "" && !slices.ContainsFunc(x.Findings, func(c cause.Cause) bool { return c.Code == f.Finding }) {
			continue
		}
		if !visit(x) {
			break
		}
	}
	return rows.Err()
}

func GetSighting(ctx context.Context, q store.Querier, id string) (Sighting, error) {
	return readSighting(q.QueryRowContext(ctx, `SELECT `+sightingColumns+`,chain_pem,`+latestAtPlace+`
		FROM discovery_sightings s WHERE id=? AND json_extract(facts,'$.ctProblem') IS NULL`, id))
}

func (s *Service) Sighting(ctx context.Context, id string) (Sighting, error) {
	x, err := GetSighting(ctx, s.DB.SQL(), id)
	if err != nil {
		return x, err
	}
	days, err := s.Policy(ctx)
	if err != nil {
		return x, err
	}
	matches, err := loadMatches(ctx, s.DB.SQL())
	if err != nil {
		return x, err
	}
	if err := s.addSightedKeys(ctx, matches.keys); err != nil {
		return x, err
	}
	x.Match = matches.match(x)
	x.Claim, err = GetClaim(ctx, s.DB.SQL(), id)
	if err != nil {
		return x, err
	}
	x.assess(s.Clock.Now(), days, matches.keys)
	watches, err := s.CTWatches(ctx)
	if err != nil {
		return x, err
	}
	x.Findings = unexpectedIssuers(x.Findings, x.Facts, watches)
	delivered, err := s.deliveredPlaces(ctx)
	if err != nil {
		return x, err
	}
	x.assessDelivery(delivered)
	return x, nil
}

type keyIndex map[string]map[string]bool

func (k keyIndex) add(key, fingerprint string) {
	if k[key] == nil {
		k[key] = map[string]bool{}
	}
	k[key][fingerprint] = true
}

func (k keyIndex) finding(key string) (cause.Cause, bool) {
	if n := len(k[key]); n > 1 {
		return cause.Cause{Code: cause.DiscoveryKeyReused, Evidence: map[string]any{"spkiFingerprint": key, "distinctCertificates": n}}, true
	}
	return cause.Cause{}, false
}

func (s *Service) keyUse(ctx context.Context) (keyIndex, error) {
	k := keyIndex{}
	if err := s.addSightedKeys(ctx, k); err != nil {
		return nil, err
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT DISTINCT fingerprint,leaf_pem FROM versions`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var fingerprint, pem string
		if err := rows.Scan(&fingerprint, &pem); err != nil {
			return nil, err
		}
		certs, err := pki.ParseCertificatesPEM([]byte(pem))
		if err != nil {
			return nil, fmt.Errorf("discovery: invalid stored leaf: %w", err)
		}
		k.add(pki.SPKIFingerprint(certs[0]), fingerprint)
	}
	return k, rows.Err()
}

func (s *Service) addSightedKeys(ctx context.Context, k keyIndex) error {
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT DISTINCT spki_fingerprint,fingerprint FROM discovery_sightings`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key, fingerprint string
		if err := rows.Scan(&key, &fingerprint); err != nil {
			return err
		}
		k.add(key, fingerprint)
	}
	return rows.Err()
}

func (x *Sighting) assess(now time.Time, days int, keys keyIndex) {
	x.Findings = x.findings(now, days)
	for i := range x.Findings {
		if x.Findings[i].Code == cause.DiscoveryNameMismatch {
			x.Findings[i].Evidence["endpoint"] = x.Place
		}
	}
	if finding, ok := keys.finding(x.SPKIFingerprint); ok {
		x.Findings = append(x.Findings, finding)
	}
}

type Managed struct {
	CertificateID string        `json:"certificateId"`
	Name          string        `json:"name"`
	VersionID     string        `json:"versionId"`
	Fingerprint   string        `json:"fingerprint"`
	Findings      []cause.Cause `json:"findings"`
	Facts
}

// Managed reports the findings for each certificate's current version.
func (s *Service) Managed(ctx context.Context) ([]Managed, error) {
	days, err := s.Policy(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.trust(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := s.keyUse(ctx)
	if err != nil {
		return nil, err
	}
	watches, err := s.CTWatches(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT v.certificate_id,c.name,v.id,v.fingerprint,v.leaf_pem,v.chain_pem
		FROM certificates c JOIN versions v ON v.id=`+store.CurrentVersionID+`
		WHERE c.archived=0 ORDER BY c.name,c.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := s.Clock.Now()
	out := []Managed{}
	for rows.Next() {
		var m Managed
		var leafPEM, chainPEM string
		if err := rows.Scan(&m.CertificateID, &m.Name, &m.VersionID, &m.Fingerprint, &leafPEM, &chainPEM); err != nil {
			return nil, err
		}
		certs, err := pki.ParseCertificatesPEM([]byte(leafPEM + "\n" + chainPEM))
		if err != nil {
			return nil, fmt.Errorf("discovery: invalid stored bundle: %w", err)
		}
		m.Facts = inspect(certs, "", now, t.roots, t.intermediates)
		m.Facts.TrustRoots = t.rootSets
		m.Findings = m.Facts.findings(now, days)
		m.Findings = unexpectedIssuers(m.Findings, m.Facts, watches)
		if finding, ok := keys.finding(pki.SPKIFingerprint(certs[0])); ok {
			m.Findings = append(m.Findings, finding)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
