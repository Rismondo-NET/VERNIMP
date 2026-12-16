package lifecycle

import (
	"context"
	"database/sql"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The link is metadata only. The caller creates the certificate or binding
// through the usual approval path in the same transaction. No request can
// choose another host, replace an earlier choice or grant permission.
func (s *Service) linkRequest(ctx context.Context, tx *sql.Tx, actor, id, certificate, consumer, binding string, expected *int) error {
	if err := requireGlobalAdministrator(ctx, tx, actor); err != nil {
		return err
	}
	conflict := conflictf("the request or its destination changed. Reopen Requests to review the current selection")
	c, err := store.GetConsumer(ctx, tx, consumer)
	if err != nil {
		return err
	}
	var job, version string
	object := "device_request"
	if strings.HasPrefix(id, "drq_") {
		var ok bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM device_requests r
 JOIN worker_hosts h ON h.id=r.host_id WHERE r.id=? AND r.decision='approve'
 AND h.state='active' AND h.connection_id=?)`, id, c.ConnectionProfileID).Scan(&ok)
		if err != nil {
			return err
		}
		if !ok {
			return conflict
		}
	} else {
		object = "request"
		if binding == "" {
			return conflict
		}
		r, err := store.GetCertificateRequest(ctx, tx, id)
		if err != nil {
			return err
		}
		if r.Kind != store.RequestNew || r.State != store.RequestDone || r.JobID == "" || r.Input.CertificateID != certificate || r.Input.ConsumerID != consumer ||
			r.Input.ConnectionID != c.ConnectionProfileID || c.OwnerTeamID != r.TeamID || c.Environment != r.Environment {
			return conflict
		}
		cert, err := store.GetCertificate(ctx, tx, certificate)
		if err != nil {
			return err
		}
		if !samePortalCertificate(cert, r) {
			return conflict
		}
		v, err := store.PortalVersionByJob(ctx, tx, r.JobID)
		if err != nil {
			return err
		}
		if v.CertificateID != certificate || v.KeySecretID == "" || (r.ResultVersionID != "" && v.ID != r.ResultVersionID) {
			return conflict
		}
		job, version = r.JobID, v.ID
	}
	if binding != "" {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM versions WHERE certificate_id=?", certificate).Scan(&count); err != nil {
			return err
		}
		if expected == nil || *expected != count {
			return conflict
		}
		if count > 0 {
			v, err := store.LatestVersion(ctx, tx, certificate)
			if err != nil {
				return err
			}
			if version != "" && version != v.ID {
				return conflict
			}
			version = v.ID
		} else {
			// Don't adopt an issuance already in flight for an unrelated request.
			var other bool
			err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs j WHERE j.subject_type='certificate'
    AND j.subject_id=? AND j.kind=? AND j.state IN ('running','queued','needs_attention')
    AND NOT EXISTS(SELECT 1 FROM request_links l WHERE l.request_id=? AND l.issue_job_id=j.id))`, certificate, acme.Kind, id).Scan(&other)
			if err != nil {
				return err
			}
			if other {
				return conflict
			}
		}
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO request_links(request_id,certificate_id,consumer_id,connection_id,binding_id,issue_job_id,version_id)
 VALUES(?,?,?,?,?,?,?) ON CONFLICT(request_id) DO UPDATE SET binding_id=excluded.binding_id,version_id=excluded.version_id
 WHERE request_links.binding_id='' AND excluded.binding_id<>'' AND request_links.certificate_id=excluded.certificate_id
 AND request_links.consumer_id=excluded.consumer_id AND request_links.connection_id=excluded.connection_id
 AND (request_links.version_id='' OR request_links.version_id=excluded.version_id)`, id, certificate, consumer, c.ConnectionProfileID, binding, job, version)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return conflict
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: object + ".linked", ObjectType: object, ObjectID: id,
		Detail: map[string]any{"certificateId": certificate, "consumerId": consumer, "bindingId": binding, "versionId": version}})
}

type portalIssueKey struct{}

// Called only at admission, never on a replay. Commit the exact job with
// its approval. A restart cannot pick an unrelated job for the certificate.
func (s *Service) linkRequestIssue(ctx context.Context, tx *sql.Tx, certificate, job string) error {
	if req, ok := ctx.Value(portalIssueKey{}).(store.CertificateRequest); ok {
		if req.Input.CertificateID != certificate {
			return conflictf("the certificate request changed")
		}
		res, err := tx.ExecContext(ctx, `UPDATE certificate_requests SET job_id=?,updated_ms=? WHERE id=? AND state='running' AND job_id=''`, job, store.Ms(s.Clock.Now()), req.ID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return conflictf("the certificate request already has a job")
		}
		req.JobID = job
		return s.auditRequest(ctx, tx, req, "system", "job_linked")
	}
	// Device links explicitly select either an existing version or the
	// initial issuance of the chosen definition. Never follow renewals.
	_, err := tx.ExecContext(ctx, `UPDATE request_links SET issue_job_id=? WHERE certificate_id=? AND issue_job_id='' AND version_id=''
 AND NOT EXISTS(SELECT 1 FROM versions WHERE certificate_id=?)`, job, certificate, certificate)
	return err
}

// Only a new delivery admitted for the pinned version and exact binding
// can advance a request. Retries reuse it. Imports and unrelated renewals
// never replace it. The read projection checks the actual place separately.
func linkRequestDelivery(ctx context.Context, tx *sql.Tx, id string, v store.Version, consumer, connection string, bindings []string) error {
	_, err := tx.ExecContext(ctx, `UPDATE request_links SET deployment_id=?
 WHERE certificate_id=? AND consumer_id=? AND connection_id=? AND version_id=? AND binding_id<>''
 AND binding_id IN (SELECT value FROM json_each(?))
 AND EXISTS(SELECT 1 FROM bindings b WHERE b.id=request_links.binding_id AND b.connection_profile_id=request_links.connection_id
 AND b.certificate_id=request_links.certificate_id AND b.consumer_id=request_links.consumer_id)`,
		id, v.CertificateID, consumer, connection, v.ID, store.JSONString(bindings))
	return err
}
