package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ACMERevocation is safe to show alongside a public certificate version.
// Unknown includes a request that may still be in flight.
type ACMERevocation struct {
	State     string    `json:"state"`
	Reason    int       `json:"reasonCode"`
	Requested time.Time `json:"requestedAt"`
}

func ACMERevocations(ctx context.Context, q Querier) (map[string]ACMERevocation, error) {
	rows, err := q.QueryContext(ctx, "SELECT fingerprint,state,reason,requested_ms FROM acme_revocations")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]ACMERevocation{}
	for rows.Next() {
		var fp string
		var r ACMERevocation
		var ms int64
		if err := rows.Scan(&fp, &r.State, &r.Reason, &ms); err != nil {
			return nil, err
		}
		r.Requested = T(ms)
		result[fp] = r
	}
	return result, rows.Err()
}

// ACMERevocationState is what became of the request to revoke a certificate, or
// empty without one.
func ACMERevocationState(ctx context.Context, q Querier, fingerprint string) (string, error) {
	var state string
	err := q.QueryRowContext(ctx, `SELECT state FROM acme_revocations WHERE fingerprint=?`, fingerprint).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return state, err
}

// LeavesOrderedAt are the certificates that VERNIMP ordered from an ACME
// directory with any account.
func LeavesOrderedAt(ctx context.Context, q Querier, directoryURL string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT v.leaf_pem FROM acme_orders o JOIN versions v ON v.order_id=o.id WHERE o.state='valid' AND o.directory_url=?`, directoryURL)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var pem string
		if err := rows.Scan(&pem); err != nil {
			return nil, err
		}
		out = append(out, pem)
	}
	return out, rows.Err()
}

// An imported leaf, an order without its original account snapshot, or a
// changed directory/account must never be submitted under this profile. The CSR
// kept for a certificate explains why its versions have no key here.
const ownedACMEOrders = `SELECT v.id FROM versions v
 JOIN acme_orders o ON o.id=v.order_id AND o.certificate_id=v.certificate_id
 JOIN certificates c ON c.id=o.certificate_id AND COALESCE(v.ca_profile_id,c.ca_profile_id)=o.ca_profile_id
 JOIN ca_profiles ca ON ca.id=o.ca_profile_id
 WHERE o.state='valid' AND o.directory_url<>'' AND o.directory_url=ca.directory_url
 AND o.account_url<>'' AND o.account_url=ca.account_url AND ca.account_key_secret_id<>''
 AND o.key_secret_id=v.key_secret_id
 AND (v.key_secret_id<>'' OR EXISTS(SELECT 1 FROM certificate_public_csrs r WHERE r.certificate_id=c.id)) AND ca.source='acme' AND ca.status='ok'`

func OwnedACMEVersions(ctx context.Context, q Querier, certificateID string) (map[string]bool, error) {
	rows, err := q.QueryContext(ctx, ownedACMEOrders+" AND c.id=?", certificateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result[id] = true
	}
	return result, rows.Err()
}

func RecordACMEIntent(ctx context.Context, tx *sql.Tx, v Version, r ACMERevocation) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES(?,?,?,'unknown',?)`, v.ID, v.Fingerprint, r.Reason, Ms(r.Requested))
	return mapUnique(err)
}

// ACMERevocationUnderWay reports whether a call that began after since still
// uses the account of the CA profile. One that a stopped server left without an
// outcome began earlier.
func ACMERevocationUnderWay(ctx context.Context, q Querier, caProfileID string, since time.Time) (found bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM acme_revocations r JOIN versions v ON v.id=r.version_id
		JOIN acme_orders o ON o.id=v.order_id WHERE o.ca_profile_id=? AND r.finished_ms IS NULL AND r.requested_ms>?)`, caProfileID, Ms(since)).Scan(&found)
	return found, err
}

func FinishACMERevocation(ctx context.Context, tx *sql.Tx, version, state string, now time.Time) error {
	res, err := tx.ExecContext(ctx, `UPDATE acme_revocations SET state=?,finished_ms=? WHERE version_id=? AND finished_ms IS NULL`, state, Ms(now), version)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n != 1 {
		return ErrNotFound
	}
	return err
}

// VersionDeliveryBlocked is the one question before a version or its private key
// is handed out: to a service, to an agent or as a download. The answer follows
// the certificate and its key, so it is the same for a version of another entry.
func VersionDeliveryBlocked(ctx context.Context, q Querier, id string) (bool, error) {
	var fp string
	if err := q.QueryRowContext(ctx, `SELECT fingerprint FROM versions WHERE id=?`, id).Scan(&fp); err != nil {
		return false, notFound(err)
	}
	if revoked, err := FingerprintDeliveryBlocked(ctx, q, fp); err != nil || revoked {
		return revoked, err
	}
	return CertificateKeyLeaked(ctx, q, fp)
}

// FingerprintDeliveryBlocked asks only about a revocation. A rejected or
// ambiguous request still represents an operator decision to withdraw the leaf.
// A rollback asks this: it may put a leaked key back, see LeakedVersion.
func FingerprintDeliveryBlocked(ctx context.Context, q Querier, fp string) (bool, error) {
	var blocked bool
	// CROSS JOIN starts from the revocations: versions has no index on the
	// fingerprint, and the scheduler asks this for every certificate.
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_revocations r CROSS JOIN versions v ON v.id=r.version_id WHERE v.fingerprint=?)
 OR EXISTS(SELECT 1 FROM acme_revocations WHERE fingerprint=?)`, fp, fp).Scan(&blocked)
	return blocked, err
}
