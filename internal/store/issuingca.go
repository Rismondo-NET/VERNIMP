package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	CASourceACME       = "acme"
	CASourceVernimp    = "vernimp"
	CASourceManual     = "manual"
	IssuingRoot        = "root"
	IssuingSubordinate = "subordinate"
)

func CreateIssuingCAProfile(ctx context.Context, q Querier, id, kind, policy string) error {
	if _, err := q.ExecContext(ctx, `INSERT INTO issuing_ca_profiles(ca_profile_id,kind,policy) VALUES(?,?,?)`, id, kind, policy); err != nil {
		return mapUnique(err)
	}
	return addIssuingCAPolicy(ctx, q, id, policy, "", T(0))
}

func IssuingCAKind(ctx context.Context, q Querier, id string) (string, error) {
	var kind string
	err := q.QueryRowContext(ctx, `SELECT kind FROM issuing_ca_profiles WHERE ca_profile_id=?`, id).Scan(&kind)
	return kind, notFound(err)
}

type IssuingCARequest struct {
	Generation                     int
	CSR                            []byte
	KeySecretID, IssuerURL, CRLURL string
}

func SetIssuingCARequest(ctx context.Context, q Querier, id string, request IssuingCARequest) error {
	_, err := q.ExecContext(ctx, `INSERT INTO issuing_ca_requests(ca_profile_id,generation,csr_der,key_secret_id,issuer_url,crl_url)
		VALUES(?,?,?,?,?,?) ON CONFLICT(ca_profile_id) DO UPDATE SET generation=excluded.generation,csr_der=excluded.csr_der,
		key_secret_id=excluded.key_secret_id,issuer_url=excluded.issuer_url,crl_url=excluded.crl_url`,
		id, request.Generation, request.CSR, request.KeySecretID, request.IssuerURL, request.CRLURL)
	return mapUnique(err)
}

func GetIssuingCARequest(ctx context.Context, q Querier, id string) (IssuingCARequest, error) {
	var request IssuingCARequest
	err := q.QueryRowContext(ctx, `SELECT generation,csr_der,key_secret_id,issuer_url,crl_url FROM issuing_ca_requests WHERE ca_profile_id=?`, id).
		Scan(&request.Generation, &request.CSR, &request.KeySecretID, &request.IssuerURL, &request.CRLURL)
	return request, notFound(err)
}

// IssuingCARequestGeneration is zero for a CA without a request, for example
// after its renewal was discarded.
func IssuingCARequestGeneration(ctx context.Context, q Querier, id string) (int, error) {
	var generation int
	err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(generation),0) FROM issuing_ca_requests WHERE ca_profile_id=?`, id).Scan(&generation)
	return generation, err
}

func IssuingCAPolicy(ctx context.Context, q Querier, id string) (string, error) {
	var policy string
	err := q.QueryRowContext(ctx, `SELECT policy FROM issuing_ca_profiles WHERE ca_profile_id=?`, id).Scan(&policy)
	return policy, notFound(err)
}

// IssuingCAGeneration holds public artifacts and the reference to a sealed CA key.
type IssuingCAGeneration struct {
	ID, CAProfileID, KeySecretID string
	Generation                   int
	CertDER, CRLDER              []byte
	ChainPEM, IssuerURL, CRLURL  string
	NotAfter                     time.Time
	CRLNumber                    int64
	CRLThis, CRLNext, CRLRefresh time.Time
}

const issuingGenerationCols = `id,ca_profile_id,generation,key_secret_id,cert_der,chain_pem,issuer_url,crl_url,not_after_ms,
	crl_der,crl_number,crl_this_update_ms,crl_next_update_ms,crl_refresh_ms`

func CreateIssuingCAGeneration(ctx context.Context, q Querier, g IssuingCAGeneration) error {
	_, err := q.ExecContext(ctx, `INSERT INTO issuing_ca_generations(`+issuingGenerationCols+`,active) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)`,
		g.ID, g.CAProfileID, g.Generation, g.KeySecretID, g.CertDER, g.ChainPEM, g.IssuerURL, g.CRLURL, Ms(g.NotAfter),
		g.CRLDER, g.CRLNumber, Ms(g.CRLThis), Ms(g.CRLNext), Ms(g.CRLRefresh))
	return mapUnique(err)
}

func scanIssuingCAGeneration(row interface{ Scan(...any) error }) (IssuingCAGeneration, error) {
	var g IssuingCAGeneration
	var notAfter, thisUpdate, nextUpdate, refresh int64
	err := row.Scan(&g.ID, &g.CAProfileID, &g.Generation, &g.KeySecretID, &g.CertDER, &g.ChainPEM, &g.IssuerURL, &g.CRLURL,
		&notAfter, &g.CRLDER, &g.CRLNumber, &thisUpdate, &nextUpdate, &refresh)
	g.NotAfter, g.CRLThis, g.CRLNext, g.CRLRefresh = T(notAfter), T(thisUpdate), T(nextUpdate), T(refresh)
	return g, notFound(err)
}

func RetireIssuingCAGeneration(ctx context.Context, q Querier, caID string, now time.Time, retention time.Duration) error {
	_, err := q.ExecContext(ctx, `UPDATE issuing_ca_generations SET active=0,serve_until_ms=COALESCE(last_leaf_expiry_ms,?)+?
		WHERE ca_profile_id=? AND active=1`, Ms(now), retention.Milliseconds(), caID)
	return err
}

func HasIssuedCACertificate(ctx context.Context, q Querier, caID string, certDER []byte) (bool, error) {
	var exists bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_generations WHERE ca_profile_id=? AND cert_der=?)`,
		caID, certDER).Scan(&exists)
	return exists, err
}

// PublicationAddress is the form in which published HTTP addresses are
// compared. The case of the host and the default port make no difference, the
// case of the path does. Certificates keep the address as it was written.
func PublicationAddress(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	host := strings.TrimSuffix(strings.ToLower(u.Host), ":")
	if u.Scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	}
	return u.Scheme + "://" + host + u.EscapedPath()
}

// issuingAddress is where one CA certificate and its list are published.
type issuingAddress struct {
	id, caID             string
	generation           int
	issuerURL, crlURL    string
	active               bool
	notAfter, serveUntil time.Time
}

func (a issuingAddress) servedAt(now time.Time) bool { return a.active || a.serveUntil.After(now) }

func (a issuingAddress) sharesAddress(urls ...string) bool {
	return slices.ContainsFunc(urls, func(raw string) bool {
		at := PublicationAddress(raw)
		return at == PublicationAddress(a.issuerURL) || at == PublicationAddress(a.crlURL)
	})
}

func issuingAddresses(ctx context.Context, q Querier) ([]issuingAddress, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,ca_profile_id,generation,issuer_url,crl_url,active,not_after_ms,serve_until_ms FROM issuing_ca_generations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []issuingAddress
	for rows.Next() {
		var a issuingAddress
		var notAfter int64
		var serveUntil sql.NullInt64
		if err := rows.Scan(&a.id, &a.caID, &a.generation, &a.issuerURL, &a.crlURL, &a.active, &notAfter, &serveUntil); err != nil {
			return nil, err
		}
		a.notAfter, a.serveUntil = T(notAfter), FromNullMs(serveUntil)
		out = append(out, a)
	}
	return out, rows.Err()
}

func IssuingCAURLsInUse(ctx context.Context, q Querier, issuerURL, crlURL string, now time.Time) (bool, error) {
	used, err := issuingAddresses(ctx, q)
	return slices.ContainsFunc(used, func(a issuingAddress) bool {
		return a.servedAt(now) && a.sharesAddress(issuerURL, crlURL)
	}), err
}

type IssuingCAPublicationInfo struct {
	ID, IssuerURL, CRLURL      string
	Generation                 int
	Active                     bool
	CertDER                    []byte
	CRLNumber                  int64
	NotAfter, CRLThis, CRLNext time.Time
	LastLeafExpiry, ServeUntil time.Time
}

func IssuingCAPublications(ctx context.Context, q Querier, caID string, now time.Time) ([]IssuingCAPublicationInfo, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,generation,active,cert_der,issuer_url,crl_url,not_after_ms,
		crl_number,crl_this_update_ms,crl_next_update_ms,last_leaf_expiry_ms,serve_until_ms
		FROM issuing_ca_generations WHERE ca_profile_id=? AND (active=1 OR serve_until_ms>?) ORDER BY generation`, caID, Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuingCAPublicationInfo
	for rows.Next() {
		var p IssuingCAPublicationInfo
		var notAfter, thisUpdate, nextUpdate int64
		var leafExpiry, serveUntil sql.NullInt64
		if err := rows.Scan(&p.ID, &p.Generation, &p.Active, &p.CertDER, &p.IssuerURL, &p.CRLURL, &notAfter,
			&p.CRLNumber, &thisUpdate, &nextUpdate, &leafExpiry, &serveUntil); err != nil {
			return nil, err
		}
		p.NotAfter, p.CRLThis, p.CRLNext = T(notAfter), T(thisUpdate), T(nextUpdate)
		p.LastLeafExpiry, p.ServeUntil = FromNullMs(leafExpiry), FromNullMs(serveUntil)
		out = append(out, p)
	}
	return out, rows.Err()
}

func ActiveIssuingCAGeneration(ctx context.Context, q Querier, id string) (IssuingCAGeneration, error) {
	return scanIssuingCAGeneration(q.QueryRowContext(ctx, `SELECT `+issuingGenerationCols+` FROM issuing_ca_generations WHERE ca_profile_id=? AND active=1`, id))
}

func GetIssuingCAGeneration(ctx context.Context, q Querier, id string) (IssuingCAGeneration, error) {
	return scanIssuingCAGeneration(q.QueryRowContext(ctx, `SELECT `+issuingGenerationCols+` FROM issuing_ca_generations WHERE id=?`, id))
}

type IssuingCAExpiry struct {
	ID, GenerationID, Name, ChainPEM, Policy string
	NotAfter                                 time.Time
	RenewBeforeDays                          int
	Active                                   bool
}

// IssuingCAExpiries includes a CA whose last generation ended without a
// successor. A CA that a person retired needs no warning.
func IssuingCAExpiries(ctx context.Context, q Querier) ([]IssuingCAExpiry, error) {
	rows, err := q.QueryContext(ctx, `SELECT p.id,g.id,p.name,g.chain_pem,i.policy,g.not_after_ms,g.active,
		COALESCE((SELECT MAX(c.renew_before_days) FROM certificates c WHERE c.ca_profile_id=p.id),0)
		FROM issuing_ca_profiles i JOIN ca_profiles p ON p.id=i.ca_profile_id
		JOIN issuing_ca_generations g ON g.id=(SELECT id FROM issuing_ca_generations WHERE ca_profile_id=p.id
			ORDER BY active DESC,generation DESC LIMIT 1)
		WHERE p.retired_ms IS NULL ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []IssuingCAExpiry
	for rows.Next() {
		var expiry IssuingCAExpiry
		var millis int64
		if err := rows.Scan(&expiry.ID, &expiry.GenerationID, &expiry.Name, &expiry.ChainPEM, &expiry.Policy, &millis, &expiry.Active, &expiry.RenewBeforeDays); err != nil {
			return nil, err
		}
		expiry.NotAfter = T(millis)
		out = append(out, expiry)
	}
	return out, rows.Err()
}

func IssuingCAIsRetired(ctx context.Context, q Querier, caID string) (bool, error) {
	var retired bool
	err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(active)=0,0) FROM issuing_ca_generations WHERE ca_profile_id=?`, caID).Scan(&retired)
	return retired, err
}

func IssuingCACertificateIDs(ctx context.Context, q Querier, caID string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT id FROM certificates WHERE ca_profile_id=? AND archived=0 ORDER BY id`, caID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// IssuingCAPublication reads the public DER artifact and its cache bounds.
func IssuingCAPublication(ctx context.Context, q Querier, id string, crl bool, now time.Time) ([]byte, time.Time, time.Time, error) {
	col := "cert_der"
	if crl {
		col = "crl_der"
	}
	var der []byte
	var crlNext int64
	var serveUntil sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT `+col+`,crl_next_update_ms,serve_until_ms
		FROM issuing_ca_generations WHERE id=? AND (active=1 OR serve_until_ms>?)`,
		id, Ms(now)).Scan(&der, &crlNext, &serveUntil)
	return der, T(crlNext), FromNullMs(serveUntil), notFound(err)
}

func SetIssuingCARoots(ctx context.Context, q Querier, id, rootsPEM string) error {
	_, err := q.ExecContext(ctx, `UPDATE ca_profiles SET issuer_roots_pem=? WHERE id=? AND source=?`, rootsPEM, id, CASourceVernimp)
	return err
}

type DueIssuingCRL struct {
	KeyID, CAProfileID string
	NextUpdate         time.Time
}

func DueIssuingCRLs(ctx context.Context, q Querier, now time.Time) ([]DueIssuingCRL, error) {
	rows, err := q.QueryContext(ctx, `SELECT g.key_secret_id,g.ca_profile_id,MIN(g.crl_next_update_ms) FROM issuing_ca_generations AS g
		WHERE g.not_after_ms>?1 AND g.crl_this_update_ms<=?1 AND `+issuingCRLKept+` AND
		((g.crl_refresh_ms<=?1 AND g.crl_next_update_ms<g.not_after_ms) OR EXISTS (
			SELECT 1 FROM issuing_ca_versions AS i JOIN issuing_ca_revocations AS r ON r.version_id=i.version_id
			WHERE i.generation_id=g.id AND r.published_ms IS NULL))
		GROUP BY g.key_secret_id,g.ca_profile_id ORDER BY g.ca_profile_id,g.key_secret_id`, Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pending []DueIssuingCRL
	for rows.Next() {
		var due DueIssuingCRL
		var next int64
		if err := rows.Scan(&due.KeyID, &due.CAProfileID, &next); err != nil {
			return nil, err
		}
		due.NextUpdate = T(next)
		pending = append(pending, due)
	}
	return pending, rows.Err()
}

// IssuingCRLGenerations lists generations whose CRLs still have to be refreshed.
func IssuingCRLGenerations(ctx context.Context, q Querier, keyID string, now time.Time) ([]IssuingCAGeneration, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+issuingGenerationCols+` FROM issuing_ca_generations g
		WHERE g.not_after_ms>?1 AND g.key_secret_id=?2 AND `+issuingCRLKept+` ORDER BY generation`, Ms(now), keyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var gens []IssuingCAGeneration
	for rows.Next() {
		g, err := scanIssuingCAGeneration(rows)
		if err != nil {
			return nil, err
		}
		gens = append(gens, g)
	}
	return gens, rows.Err()
}

// IssuingCRLDeadlines gives for each CA with a list that is due the time at
// which the first of its lists ends.
func IssuingCRLDeadlines(ctx context.Context, q Querier, now time.Time) (map[string]time.Time, error) {
	rows, err := q.QueryContext(ctx, `SELECT g.ca_profile_id,MIN(g.crl_next_update_ms) FROM issuing_ca_generations g
		WHERE g.crl_refresh_ms<=?1 AND `+issuingCRLKept+` GROUP BY g.ca_profile_id`, Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var id string
		var next int64
		if err := rows.Scan(&id, &next); err != nil {
			return nil, err
		}
		out[id] = T(next)
	}
	return out, rows.Err()
}

func NextIssuingCRLNumber(ctx context.Context, q Querier, keyID string, thisUpdate time.Time) (int64, error) {
	var last int64
	var restored bool
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(crl_number),0),
		EXISTS(SELECT 1 FROM issuing_ca_crl_restore_margin WHERE key_secret_id=?)
		FROM issuing_ca_generations WHERE key_secret_id=?`, keyID, keyID).Scan(&last, &restored); err != nil {
		return 0, err
	}
	if last == math.MaxInt64 {
		return 0, errors.New("the CRL number sequence is exhausted")
	}
	// A positive int64 fits RFC 5280's limit. A restored key gets a one-time
	// margin to allow for a clock that trails the discarded publications.
	number := max(last+1, thisUpdate.Unix())
	const restoreMargin = 7 * 24 * 60 * 60
	if restored {
		if number > math.MaxInt64-restoreMargin {
			return 0, errors.New("the CRL number sequence has insufficient room for the restore margin")
		}
		number += restoreMargin
	}
	return number, nil
}

func MarkIssuingCRLRestoreMargin(ctx context.Context, tx *sql.Tx) error {
	// Restore also accepts backups with the schema from before issuing CAs.
	var supported bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='issuing_ca_crl_restore_margin')`).Scan(&supported)
	if err != nil || !supported {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO issuing_ca_crl_restore_margin(key_secret_id)
		SELECT DISTINCT key_secret_id FROM issuing_ca_generations`)
	return err
}

// CompleteIssuingCRLPublication runs in the transaction installing the signed
// DER. Rolling back that transaction preserves both the retry and the margin.
func CompleteIssuingCRLPublication(ctx context.Context, q Querier, keyID string) error {
	if err := ClearIssuingCRLFailure(ctx, q, keyID); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `DELETE FROM issuing_ca_crl_restore_margin WHERE key_secret_id=?`, keyID)
	return err
}

func UpdateIssuingCRL(ctx context.Context, q Querier, g IssuingCAGeneration) error {
	_, err := q.ExecContext(ctx, `UPDATE issuing_ca_generations SET crl_der=?,crl_number=?,crl_this_update_ms=?,crl_next_update_ms=?,crl_refresh_ms=? WHERE id=?`,
		g.CRLDER, g.CRLNumber, Ms(g.CRLThis), Ms(g.CRLNext), Ms(g.CRLRefresh), g.ID)
	return err
}

func RecordIssuingCAVersion(ctx context.Context, q Querier, g IssuingCAGeneration, v Version) error {
	if _, err := q.ExecContext(ctx, `INSERT INTO issuing_ca_versions(version_id,generation_id,key_secret_id,serial) VALUES(?,?,?,?)`,
		v.ID, g.ID, g.KeySecretID, v.Serial); err != nil {
		return mapUnique(err)
	}
	return KeepIssuingCRL(ctx, q, g.ID, v.NotAfter)
}

// KeepIssuingCRL keeps the revocation list of a generation alive until the
// certificate it has just signed ends.
func KeepIssuingCRL(ctx context.Context, q Querier, generationID string, until time.Time) error {
	_, err := q.ExecContext(ctx, `UPDATE issuing_ca_generations SET last_leaf_expiry_ms=MAX(COALESCE(last_leaf_expiry_ms,0),?) WHERE id=?`,
		Ms(until), generationID)
	return err
}
