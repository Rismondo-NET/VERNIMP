package store

import (
	"context"
	"errors"
	"time"
)

// ---- the instance ----

// GetInstance returns the instance id and when it was made.
func GetInstance(ctx context.Context, q Querier) (string, time.Time, error) {
	var id string
	var ms int64
	err := q.QueryRowContext(ctx, `SELECT instance_id,created_ms FROM instance WHERE id=1`).Scan(&id, &ms)
	return id, T(ms), notFound(err)
}

// CreateInstance stores the instance id. It never replaces one: ErrConflict.
func CreateInstance(ctx context.Context, q Querier, id string, now time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO instance(id,instance_id,created_ms) VALUES(1,?,?)`, id, Ms(now))
	return mapUnique(err)
}

// ---- the internal CA ----

// InternalCA is the stored certificate of the internal CA and the reference of
// its sealed key.
type InternalCA struct {
	CertPEM, Fingerprint, KeySecretID string
	NotBefore, NotAfter, Created      time.Time
}

// GetInternalCA reads it.
func GetInternalCA(ctx context.Context, q Querier) (InternalCA, error) {
	var c InternalCA
	var nb, na, cr int64
	err := q.QueryRowContext(ctx, `SELECT cert_pem,fingerprint,key_secret_id,not_before_ms,not_after_ms,created_ms FROM internal_ca WHERE id=1`).
		Scan(&c.CertPEM, &c.Fingerprint, &c.KeySecretID, &nb, &na, &cr)
	c.NotBefore, c.NotAfter, c.Created = T(nb), T(na), T(cr)
	return c, notFound(err)
}

// CreateInternalCA stores the CA. There is one per instance and it is never
// replaced: a second one is ErrConflict.
func CreateInternalCA(ctx context.Context, q Querier, c InternalCA) error {
	_, err := q.ExecContext(ctx, `INSERT INTO internal_ca(id,cert_pem,fingerprint,key_secret_id,not_before_ms,not_after_ms,created_ms) VALUES(1,?,?,?,?,?,?)`,
		c.CertPEM, c.Fingerprint, c.KeySecretID, Ms(c.NotBefore), Ms(c.NotAfter), Ms(c.Created))
	return mapUnique(err)
}

// ---- the console certificate ----

// ConsoleCertificate is the certificate the console serves.
type ConsoleCertificate struct {
	Hosts                         []string
	CertPEM, KeySecretID          string
	Serial, Fingerprint           string
	NotBefore, NotAfter, IssuedAt time.Time
}

// GetConsoleCertificate reads it.
func GetConsoleCertificate(ctx context.Context, q Querier) (ConsoleCertificate, error) {
	var c ConsoleCertificate
	var hosts string
	var nb, na, is int64
	err := q.QueryRowContext(ctx, `SELECT hosts,cert_pem,key_secret_id,serial,fingerprint,not_before_ms,not_after_ms,issued_ms FROM console_certificate WHERE id=1`).
		Scan(&hosts, &c.CertPEM, &c.KeySecretID, &c.Serial, &c.Fingerprint, &nb, &na, &is)
	decodeJSON(hosts, &c.Hosts)
	c.NotBefore, c.NotAfter, c.IssuedAt = T(nb), T(na), T(is)
	return c, notFound(err)
}

// PutConsoleCertificate replaces the console certificate and returns the id of
// the key secret it replaced ("" when there was none), so that the caller can
// delete that key in the same transaction.
func PutConsoleCertificate(ctx context.Context, q Querier, c ConsoleCertificate) (string, error) {
	var old string
	err := q.QueryRowContext(ctx, `SELECT key_secret_id FROM console_certificate WHERE id=1`).Scan(&old)
	if err := notFound(err); err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	_, err = q.ExecContext(ctx, `INSERT INTO console_certificate(id,hosts,cert_pem,key_secret_id,serial,fingerprint,not_before_ms,not_after_ms,issued_ms)
		VALUES(1,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET hosts=excluded.hosts, cert_pem=excluded.cert_pem, key_secret_id=excluded.key_secret_id,
		  serial=excluded.serial, fingerprint=excluded.fingerprint, not_before_ms=excluded.not_before_ms,
		  not_after_ms=excluded.not_after_ms, issued_ms=excluded.issued_ms`,
		jsonString(c.Hosts), c.CertPEM, c.KeySecretID, c.Serial, c.Fingerprint, Ms(c.NotBefore), Ms(c.NotAfter), Ms(c.IssuedAt))
	return old, err
}

// DeleteSecret removes a sealed secret that nothing refers to any more.
func DeleteSecret(ctx context.Context, q Querier, id string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM secrets WHERE id=?`, id)
	return err
}
