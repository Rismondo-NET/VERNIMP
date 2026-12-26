package store

import (
	"context"
	"crypto"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// LeakedVersion is a version whose private key is known to be compromised. The
// mark is on the key of the certificate, so a version that gets the same key
// later has it as well. It is not delivered any more, see
// VersionDeliveryBlocked. A rollback may still restore it: the service used that
// key until now, and without a certificate it stops.
type LeakedVersion struct {
	VersionID, CertificateID string
	Reported                 time.Time
	ReportedBy               string // user ID
	// Name of the person who reported it, empty when the account is gone.
	Name string
	// Open is true until the version is revoked or expired.
	Open bool
}

// LeafKey is the fingerprint of the public key in a saved leaf.
func LeafKey(leafPEM string) (string, error) {
	leaf, err := pki.ParseCertificatesPEM([]byte(leafPEM))
	if err != nil || len(leaf) != 1 {
		return "", fmt.Errorf("the saved certificate cannot be read")
	}
	return pki.SPKIFingerprint(leaf[0]), nil
}

// KeyLeaked is the one question about a key: whether it is marked, at whichever
// entry. key is the SHA-256 of its public key, see pki.PublicKeyFingerprint. A
// marked key is not certified again and not handed out.
func KeyLeaked(ctx context.Context, q Querier, key string) (bool, error) {
	var leaked bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM leaked_keys WHERE key_sha256=?)`, key).Scan(&leaked)
	return leaked, err
}

// PublicKeyLeaked asks KeyLeaked about the key of a CSR.
func PublicKeyLeaked(ctx context.Context, q Querier, public crypto.PublicKey) (bool, error) {
	key, err := pki.PublicKeyFingerprint(public)
	if err != nil {
		return false, err
	}
	return KeyLeaked(ctx, q, key)
}

// CertificateKeyLeaked asks KeyLeaked about the certificate with this
// fingerprint. It is false for an unknown one.
func CertificateKeyLeaked(ctx context.Context, q Querier, fingerprint string) (bool, error) {
	var leaf string
	err := q.QueryRowContext(ctx, `SELECT leaf_pem FROM versions WHERE fingerprint=? AND EXISTS(SELECT 1 FROM leaked_keys) LIMIT 1`, fingerprint).Scan(&leaf)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	key, err := LeafKey(leaf)
	if err != nil {
		return false, err
	}
	return KeyLeaked(ctx, q, key)
}

// LeakedVersions lists the versions with a leaked key of one certificate, or
// with "" of all.
func LeakedVersions(ctx context.Context, q Querier, certificateID string, now time.Time) ([]LeakedVersion, error) {
	rows, err := q.QueryContext(ctx, `SELECT v.id,v.certificate_id,v.leaf_pem,l.key_sha256,l.reported_ms,l.reported_by,COALESCE(NULLIF(u.display_name,''),u.username,''),v.not_after_ms>?2 AND NOT (`+versionRevoked+`)
		FROM leaked_keys l JOIN versions v ON v.certificate_id=l.certificate_id LEFT JOIN users u ON u.id=l.reported_by
		WHERE ?1='' OR l.certificate_id=?1 ORDER BY v.certificate_id,v.id`, certificateID, Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LeakedVersion
	for rows.Next() {
		var l LeakedVersion
		var leaf, leaked string
		var reported int64
		if err := rows.Scan(&l.VersionID, &l.CertificateID, &leaf, &leaked, &reported, &l.ReportedBy, &l.Name, &l.Open); err != nil {
			return nil, err
		}
		if key, err := LeafKey(leaf); err != nil {
			return nil, fmt.Errorf("version %s: %w", l.VersionID, err)
		} else if key != leaked {
			continue
		}
		l.Reported = T(reported)
		out = append(out, l)
	}
	return out, rows.Err()
}

// MarkLeaked marks one key of a certificate. One that is marked keeps its first
// report.
func MarkLeaked(ctx context.Context, q Querier, certificateID, key, by string, at time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO leaked_keys(certificate_id,key_sha256,reported_ms,reported_by) VALUES(?,?,?,?) ON CONFLICT DO NOTHING`, certificateID, key, Ms(at), by)
	return err
}

// LeakedRequest asks KeyLeaked about the CSR of a certificate whose key is held
// by whoever sent it. Every order would certify that key again. A computer that
// makes the keys itself makes another one for each order.
func LeakedRequest(ctx context.Context, q Querier, certificateID string) (bool, error) {
	leaked, err := LeakedRequests(ctx, q, []string{certificateID})
	return leaked[certificateID], err
}

// LeakedRequests is LeakedRequest for several certificates, in two reads.
func LeakedRequests(ctx context.Context, q Querier, certificateIDs []string) (map[string]bool, error) {
	out := map[string]bool{}
	rows, err := q.QueryContext(ctx, `SELECT certificate_id,der FROM certificate_public_csrs
		WHERE EXISTS(SELECT 1 FROM leaked_keys) AND certificate_id NOT IN (SELECT certificate_id FROM certificate_local_keys)
		AND certificate_id IN (SELECT value FROM json_each(?))`, jsonString(certificateIDs))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	holders := map[string][]string{} // by key
	for rows.Next() {
		var id string
		var der []byte
		if err := rows.Scan(&id, &der); err != nil {
			return nil, err
		}
		public, err := pki.RequestedKey(der)
		if err != nil {
			return nil, err
		}
		key, err := pki.PublicKeyFingerprint(public)
		if err != nil {
			return nil, err
		}
		holders[key] = append(holders[key], id)
	}
	if err := rows.Err(); err != nil || len(holders) == 0 {
		return out, err
	}
	rows.Close()
	keys, err := q.QueryContext(ctx, `SELECT DISTINCT key_sha256 FROM leaked_keys WHERE key_sha256 IN (SELECT value FROM json_each(?))`, jsonString(slices.Collect(maps.Keys(holders))))
	if err != nil {
		return nil, err
	}
	defer keys.Close()
	for keys.Next() {
		var key string
		if err := keys.Scan(&key); err != nil {
			return nil, err
		}
		for _, id := range holders[key] {
			out[id] = true
		}
	}
	return out, keys.Err()
}

// UnmarkLeaked takes the marks of a certificate back and says how many it had.
func UnmarkLeaked(ctx context.Context, q Querier, certificateID string) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM leaked_keys WHERE certificate_id=?`, certificateID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
