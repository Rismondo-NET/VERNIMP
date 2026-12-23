package scep

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Order is one certificate to get from a public CA for a request.
type Order struct {
	Request, Profile, Grant string
	Certificate             store.Certificate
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
	job, err := s.opts.Orders.Place(ctx, tx, Order{Request: row.id, Profile: p.ID, Grant: grant, Certificate: c})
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
		return s.ca.Approvals.RecordSCEPEnrollment(ctx, tx, grant, p.ID, row.id, c.ID)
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
			return s.event(ctx, tx, "system", "scep.request_issued", row.profile, map[string]any{"request": id, "certificate": row.certificate, "version": v.ID})
		}
		s.opts.Log.Error("an order for a SCEP request returned a certificate for another key", "request", id, "version", v.ID)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='refused',fail_info=?,cause=?,report_state=CASE WHEN material IS NULL THEN '' ELSE 'pending' END,updated_ms=? WHERE id=?",
		string(wire.BadRequest), causeOrder, now, id); err != nil {
		return err
	}
	return s.event(ctx, tx, "system", "scep.order_failed", row.profile, map[string]any{"request": id, "certificate": row.certificate, "job": row.job})
}
