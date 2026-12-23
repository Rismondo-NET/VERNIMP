package scep

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"slices"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Order is one certificate to get from a public CA for a request.
type Order struct {
	Request, Profile, Grant, Actor string
	Certificate                    store.Certificate
}

// Orders runs orders at public CAs as ordinary issue jobs, with their DNS
// automation, reconciliation and history.
type Orders interface {
	// Place stores the job in the caller's transaction. The request ID is its
	// idempotency key.
	Place(ctx context.Context, tx *sql.Tx, o Order) (job string, err error)
	// Busy says whether an order for the certificate is open or may have been
	// issued without having been collected.
	Busy(ctx context.Context, q store.Querier, certificate string) (bool, error)
	// Result returns the version of a finished job. done without a version means
	// that no certificate was and none will be issued by this job.
	Result(ctx context.Context, tx *sql.Tx, job string) (version string, done bool, err error)
}

// order hands the request to the public CA. The device keeps its key, and its
// CSR goes to the CA unchanged. It gets PENDING until the job ends.
func (s *Server) order(ctx context.Context, tx *sql.Tx, p Profile, row *record, csr []byte, certificate, grant string) error {
	c, err := s.orderedCertificate(ctx, tx, p, *row, certificate)
	if err != nil {
		return err
	}
	if err := store.ReplaceCertificatePublicCSR(ctx, tx, c.ID, csr); err != nil {
		return err
	}
	job, err := s.opts.Orders.Place(ctx, tx, Order{Request: row.id, Profile: p.ID, Grant: grant, Actor: p.actor(), Certificate: c})
	if err != nil {
		return err
	}
	row.state, row.certificate, row.job = stateIssuing, c.ID, job
	// Only the report to Intune still needs the CSR here.
	if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='issuing',certificate_id=?,job_id=?,material=CASE WHEN ? THEN material END,updated_ms=? WHERE id=?",
		c.ID, job, p.Authorization == AuthIntune, store.Ms(s.now()), row.id); err != nil {
		return err
	}
	if grant != "" {
		return s.ca.Approvals.RecordSCEPEnrollment(ctx, tx, p.actor(), grant, p.ID, row.id, c.ID)
	}
	return nil
}

// orderedCertificate reuses the inventory entry of the device. An entry with an
// open order keeps its CSR, and one made for other DNS profiles stays outside
// the grant, so both get a new entry instead.
func (s *Server) orderedCertificate(ctx context.Context, tx *sql.Tx, p Profile, row record, certificate string) (store.Certificate, error) {
	c, found, err := s.existing(ctx, tx, p, row, certificate)
	if err != nil {
		return c, err
	}
	if found && slices.Equal(c.DNSProfileIDs, p.DNSProfileIDs) {
		busy, err := s.opts.Orders.Busy(ctx, tx, c.ID)
		if err != nil {
			return c, err
		}
		if !busy {
			return c, s.setKeyType(ctx, tx, &c, row)
		}
	}
	return s.newInventory(ctx, tx, p, row)
}

const (
	firstOrderWait = time.Hour
	maxOrderWait   = 24 * time.Hour
)

// failedOrder is the last order for a device after which the public CA issued
// nothing.
type failedOrder struct {
	id, key, challenge string
	next               time.Time // no other order before
}

// failedOrder returns nil if the last order for these names, or for the renewal
// of the version replaces, was not refused. The wait doubles with each refusal
// in a row, so that a device that keeps asking recovers by itself once the
// cause is corrected, without an order for each of its requests.
func (s *Server) failedOrder(ctx context.Context, q store.Querier, p Profile, who identity, replaces string) (*failedOrder, error) {
	if p.Issuer != issuerACME {
		return nil, nil
	}
	// Six refusals reach the longest wait.
	rows, err := q.QueryContext(ctx, `SELECT id,key_hash,COALESCE(challenge_id,''),state,updated_ms FROM scep_requests WHERE profile_id=?1 AND job_id<>''
		AND (identity=?2 OR (?3<>'' AND replaces=?3 AND message_type='17')) ORDER BY created_ms DESC,rowid DESC LIMIT 6`, p.ID, store.JSONString(who), replaces)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var last *failedOrder
	var ended time.Time
	wait := firstOrderWait / 2
	for rows.Next() {
		var o failedOrder
		var state string
		var updated int64
		if err := rows.Scan(&o.id, &o.key, &o.challenge, &state, &updated); err != nil {
			return nil, err
		}
		if state != stateRefused {
			break
		}
		if last == nil {
			last, ended = &o, store.T(updated)
		}
		wait = min(2*wait, maxOrderWait)
	}
	if last != nil {
		last.next = ended.Add(wait)
	}
	return last, rows.Err()
}

// resumeOrder moves the use of a challenge from a refused order to the next one.
// The same device with the same key, names and challenge has got nothing for it
// yet. It returns nothing if the request needs an authorization of its own.
func (s *Server) resumeOrder(ctx context.Context, tx *sql.Tx, o *failedOrder, r *request) (string, error) {
	if o == nil || o.key != r.key {
		return "", nil
	}
	digest := sha256.Sum256([]byte(r.secret))
	result, err := tx.ExecContext(ctx, `UPDATE scep_requests SET challenge_id=NULL WHERE id=? AND identity=? AND challenge_id IN (
		SELECT id FROM scep_challenges WHERE digest=? AND revoked_ms IS NULL AND expires_ms>?)`, o.id, store.JSONString(r.identity), digest[:], store.Ms(s.now().Add(-pendingLife)))
	if err != nil {
		return "", err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return "", err
	}
	return o.challenge, nil
}

// settle records the outcome of finished orders. It runs before a device is
// answered and on every sweep, and changes nothing while an order is open.
func (s *Server) settle(ctx context.Context, profile string) error {
	rows, err := s.db().QueryContext(ctx, `SELECT q.id FROM scep_requests q JOIN jobs j ON j.id=q.job_id
		WHERE q.state='issuing' AND (?1='' OR q.profile_id=?1) AND j.state IN ('succeeded','failed','cancelled') ORDER BY q.created_ms LIMIT 200`, profile)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error { return s.settleOne(ctx, tx, id) }); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) settleOne(ctx context.Context, tx *sql.Tx, id string) error {
	row, err := scanRecord(tx.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE id=?", id))
	if err != nil || row.state != stateIssuing {
		return err
	}
	p, err := s.profile(ctx, tx, row.profile)
	if err != nil {
		return err
	}
	version, done, err := s.opts.Orders.Result(ctx, tx, row.job)
	if err != nil || !done {
		return err
	}
	now := store.Ms(s.now())
	if version != "" {
		v, err := store.GetVersion(ctx, tx, version)
		if err != nil {
			return err
		}
		certs, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
		if err != nil {
			return err
		}
		if v.CertificateID == row.certificate && digestOf(certs[0].RawSubjectPublicKeyInfo) == row.key {
			if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='issued',version_id=?,report_state=CASE WHEN material IS NULL THEN '' ELSE 'pending' END,updated_ms=? WHERE id=?", v.ID, now, id); err != nil {
				return err
			}
			return s.event(ctx, tx, "system", p.Protocol+".request_issued", row.profile, map[string]any{"request": id, "certificate": row.certificate, "version": v.ID})
		}
		s.opts.Log.Error("an order for a device returned a certificate for another key", "request", id, "version", v.ID)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='refused',fail_info=?,cause=?,report_state=CASE WHEN material IS NULL THEN '' ELSE 'pending' END,updated_ms=? WHERE id=?",
		string(wire.BadRequest), causeOrder, now, id); err != nil {
		return err
	}
	return s.event(ctx, tx, "system", p.Protocol+".order_failed", row.profile, map[string]any{"request": id, "certificate": row.certificate, "job": row.job})
}
