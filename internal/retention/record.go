package retention

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// An ACME client is recognized by the order that issued the version its
// enrollment names. When that version goes, the next one the same client
// ordered takes its place.
const nextEnrolled = `SELECT n.id FROM versions n WHERE n.certificate_id=e.certificate_id AND n.id<>e.version_id
	AND (e.source='csr' OR EXISTS (SELECT 1 FROM acmes_orders later JOIN acmes_orders own ON own.version_id=e.version_id
		WHERE later.version_id=n.id AND later.account_id=own.account_id AND later.profile_id=own.profile_id))
	ORDER BY n.created_ms,n.rowid LIMIT 1`

// RecordHolds says why the record of a version cannot be deleted yet, by
// version ID. It covers what the record itself is needed for. What keeps the
// private key, ReadUses, keeps the record as well.
func RecordHolds(ctx context.Context, q store.Querier, registry *adapters.Registry, versions []string) (map[string]string, error) {
	out := map[string]string{}
	removable := []string{}
	for _, m := range registry.Manifests() {
		if a, err := registry.Get(m.Type); err == nil {
			if _, ok := a.(adapters.ImportRetirer); ok {
				removable = append(removable, m.Type)
			}
		}
	}
	for _, h := range []struct{ why, query string }{
		// RFC 5280, 3.3: an entry stays until a list issued after the expiry
		// of the certificate has carried it. Every list is made from the
		// records, so deleting one takes its entry out of the next list.
		{"It was revoked, and no revocation list issued after its expiry carries it yet.",
			`SELECT r.version_id FROM issuing_ca_revocations r JOIN issuing_ca_versions i ON i.version_id=r.version_id
				JOIN versions v ON v.id=r.version_id LEFT JOIN issuing_ca_generations g ON g.id=i.generation_id
				WHERE v.id IN (SELECT value FROM json_each(?1))
				AND (r.published_ms IS NULL OR g.id IS NULL OR g.crl_number<r.crl_number OR g.crl_this_update_ms<=v.not_after_ms)`},
		{"An ACME client is recognized by it.",
			`SELECT e.version_id FROM csr_enrollments e WHERE e.version_id IN (SELECT value FROM json_each(?1)) AND NOT EXISTS (` + nextEnrolled + `)`},
		{"It was revoked. The key of its SCEP device must not be certified again.",
			`SELECT q.version_id FROM scep_requests q JOIN versions v ON v.id=q.version_id WHERE v.id IN (SELECT value FROM json_each(?1))
				AND (EXISTS (SELECT 1 FROM issuing_ca_revocations WHERE version_id=v.id)
					OR EXISTS (SELECT 1 FROM acme_revocations WHERE state='revoked' AND fingerprint=v.fingerprint))`},
		{"An ACME validation for it is not finished.",
			`SELECT o.version_id FROM acmes_orders o JOIN acmes_authorizations a ON a.order_id=o.id JOIN acmes_challenges h ON h.authorization_id=a.id
				JOIN jobs j ON j.id=h.job_id WHERE o.version_id IN (SELECT value FROM json_each(?1)) AND j.state NOT IN ('succeeded','failed','cancelled')`},
		// Only this record lets VERNIMP remove the copy. Without a binding, or
		// where it cannot remove copies at all, it never will.
		{"A copy that VERNIMP imported is still on a target. Remove it under Consumers, Certificate retention.",
			`SELECT d.version_id FROM deployments d JOIN active_consumers c ON c.id=d.consumer_id
				WHERE d.version_id IN (SELECT value FROM json_each(?1)) AND d.import_origin='created' AND d.imported_ms IS NOT NULL
				AND c.adapter IN (SELECT value FROM json_each(?2))
				AND EXISTS (SELECT 1 FROM bindings b WHERE b.consumer_id=d.consumer_id AND b.certificate_id=d.certificate_id)
				AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.idempotency_key='retire_import:'||d.id AND j.state='succeeded')`},
		{"A delivery of it is not finished.",
			`SELECT d.version_id FROM deployments d WHERE d.version_id IN (SELECT value FROM json_each(?1)) AND (
				d.state NOT IN ('succeeded','failed','rolled_back','superseded')
				OR EXISTS (SELECT 1 FROM jobs j WHERE j.state NOT IN ('succeeded','failed','cancelled') AND (
					(j.subject_type='deployment' AND j.subject_id=d.id) OR j.id IN (d.job_id,d.rollback_job_id) OR j.idempotency_key='retire_import:'||d.id))
				OR EXISTS (SELECT 1 FROM deployment_bindings p WHERE p.deployment_id=d.id AND p.state IN ('binding','restoring')))`},
		{"The result of an agent operation for it was never confirmed.",
			`SELECT d.version_id FROM deployments d WHERE d.version_id IN (SELECT value FROM json_each(?1)) AND (
				EXISTS (SELECT 1 FROM worker_operations o WHERE (o.delivery_id=d.id OR o.job_id IN (d.job_id,d.rollback_job_id))
					AND (o.state NOT IN ('reported','unknown') OR (o.state='unknown' AND o.lease<>'')
						OR o.artifact_digest IS NOT NULL OR o.password_secret_id IS NOT NULL))
				OR EXISTS (SELECT 1 FROM service_apply_journal a WHERE a.job_id IN (d.job_id,d.rollback_job_id) AND a.state NOT IN ('confirmed','superseded')))`},
		{"The latest report of a host agent belongs to a delivery of it.",
			`SELECT d.version_id FROM deployments d JOIN worker_operations o ON o.delivery_id=d.id OR o.job_id IN (d.job_id,d.rollback_job_id)
				JOIN worker_observations w ON w.operation_id=o.id WHERE d.version_id IN (SELECT value FROM json_each(?1))
				AND w.rowid IN (SELECT max(rowid) FROM worker_observations GROUP BY host_id,kind,binding)`},
		{"A later delivery that is kept refers to it.",
			`SELECT d.version_id FROM deployments d WHERE d.version_id IN (SELECT value FROM json_each(?1)) AND (
				EXISTS (SELECT 1 FROM deployments o WHERE o.superseded_by=d.id AND o.version_id<>d.version_id)
				OR EXISTS (SELECT 1 FROM deployment_bindings p JOIN deployments o ON o.id=p.deployment_id WHERE p.superseded_by=d.id AND o.version_id<>d.version_id))`},
		{"An open alert is about a delivery of it.",
			`SELECT d.version_id FROM deployments d JOIN alerts a ON a.state='open' AND a.object_id IN (d.id,d.job_id,d.rollback_job_id)
				WHERE a.object_id<>'' AND d.version_id IN (SELECT value FROM json_each(?1))`},
		// The renewal compares the newest version with the one before it, and
		// waits when the CA gives no longer certificates.
		{"The newest version does not last longer than this one. The renewal needs both to notice it.",
			`SELECT v.id FROM versions v JOIN certificates c ON c.id=v.certificate_id AND c.archived=0
				WHERE v.id IN (SELECT value FROM json_each(?1)) AND v.not_after_ms>=(SELECT not_after_ms FROM versions
					WHERE certificate_id=v.certificate_id ORDER BY created_ms DESC,rowid DESC LIMIT 1)`},
	} {
		if err := hold(ctx, q, out, h.why, h.query, store.JSONString(versions), store.JSONString(removable)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func hold(ctx context.Context, q store.Querier, into map[string]string, why, query, ids, removable string) error {
	args := []any{ids}
	if strings.Contains(query, "?2") {
		args = append(args, removable)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if into[id] == "" {
			into[id] = why
		}
	}
	return rows.Err()
}

// RecordDeleted says what went with a record.
type RecordDeleted struct {
	Deliveries, Jobs int
	// Copies are the names of the copies that VERNIMP placed on targets and
	// does not know any more.
	Copies []string
}

// DeleteRecord deletes an expired version with its deliveries, its orders and
// their jobs. Its private key has to be erased before, and in the same
// transaction RecordHolds and ReadUses have to name nothing. Rows that others
// need are changed, not deleted. The foreign keys stay in force: a reference
// that is not listed here stops the deletion. ctIdentity finds the certificate
// in a transparency log and may be empty.
func DeleteRecord(ctx context.Context, tx *sql.Tx, v ExpiredVersion, ctIdentity string) (RecordDeleted, error) {
	var out RecordDeleted
	if v.SecretID != "" {
		return out, errors.New("the private key of the version is not erased")
	}
	deliveries, err := listIDs(ctx, tx, `SELECT id FROM deployments WHERE version_id=?`, v.ID)
	if err != nil {
		return out, err
	}
	if out.Copies, err = listIDs(ctx, tx, `SELECT DISTINCT c.name||': '||d.object_name FROM deployments d JOIN active_consumers c ON c.id=d.consumer_id
		WHERE d.version_id=? AND d.import_origin='created' AND d.imported_ms IS NOT NULL
		AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.idempotency_key='retire_import:'||d.id AND j.state='succeeded') ORDER BY 1`, v.ID); err != nil {
		return out, err
	}
	serverOrders, err := listIDs(ctx, tx, `SELECT id FROM acmes_orders WHERE version_id=?`, v.ID)
	if err != nil {
		return out, err
	}
	d, orders := store.JSONString(deliveries), store.JSONString(serverOrders)
	// A delivery's jobs are the delivery itself, its rollback, its retries and
	// the removal of the copy it imported.
	jobs, err := listIDs(ctx, tx, `SELECT id FROM jobs WHERE (subject_type='deployment' AND subject_id IN (SELECT value FROM json_each(?1)))
		OR id IN (SELECT job_id FROM deployments WHERE id IN (SELECT value FROM json_each(?1)))
		OR id IN (SELECT rollback_job_id FROM deployments WHERE id IN (SELECT value FROM json_each(?1)))
		OR idempotency_key IN (SELECT 'retire_import:'||value FROM json_each(?1))
		OR id IN (SELECT h.job_id FROM acmes_challenges h JOIN acmes_authorizations a ON a.id=h.authorization_id
			WHERE a.order_id IN (SELECT value FROM json_each(?2)))`, d, orders)
	if err != nil {
		return out, err
	}
	j := store.JSONString(jobs)
	operations, err := listIDs(ctx, tx, `SELECT id FROM worker_operations WHERE delivery_id IN (SELECT value FROM json_each(?1))
		OR job_id IN (SELECT value FROM json_each(?2))`, d, j)
	if err != nil {
		return out, err
	}
	o := store.JSONString(operations)
	for _, step := range []struct {
		statement string
		args      []any
	}{
		{`DELETE FROM worker_observations WHERE operation_id IN (SELECT value FROM json_each(?))`, []any{o}},
		{`DELETE FROM worker_operations WHERE id IN (SELECT value FROM json_each(?))`, []any{o}},
		{`DELETE FROM observations WHERE deployment_id IN (SELECT value FROM json_each(?))`, []any{d}},
		{`DELETE FROM deployment_binding_evidence WHERE deployment_id IN (SELECT value FROM json_each(?))`, []any{d}},
		{`DELETE FROM deployment_bindings WHERE deployment_id IN (SELECT value FROM json_each(?))`, []any{d}},
		{`DELETE FROM request_links WHERE version_id=? OR deployment_id IN (SELECT value FROM json_each(?))`, []any{v.ID, d}},
		{`DELETE FROM deployments WHERE id IN (SELECT value FROM json_each(?))`, []any{d}},

		// Before its order goes, an enrollment moves on to the next version.
		{`UPDATE csr_enrollments AS e SET version_id=(` + nextEnrolled + `) WHERE e.version_id=?`, []any{v.ID}},
		{`DELETE FROM acmes_challenges WHERE authorization_id IN (SELECT id FROM acmes_authorizations
			WHERE order_id IN (SELECT value FROM json_each(?)))`, []any{orders}},
		{`DELETE FROM acmes_authorizations WHERE order_id IN (SELECT value FROM json_each(?))`, []any{orders}},
		{`DELETE FROM acmes_orders WHERE id IN (SELECT value FROM json_each(?))`, []any{orders}},
		{`DELETE FROM csr_request_results WHERE version_id=?`, []any{v.ID}},
		// The request stays without its names, so that a repeated message of
		// the device is not taken for a new one.
		{`UPDATE scep_requests SET identity='{"subject":[]}',material=NULL,report_state='' WHERE version_id=?`, []any{v.ID}},

		{`DELETE FROM acmes_validation_failures WHERE job_id IN (SELECT value FROM json_each(?))`, []any{j}},
		{`DELETE FROM service_apply_journal WHERE job_id IN (SELECT value FROM json_each(?))`, []any{j}},
		{`DELETE FROM journal WHERE job_id IN (SELECT value FROM json_each(?))`, []any{j}},
		{`DELETE FROM steps WHERE job_id IN (SELECT value FROM json_each(?))`, []any{j}},
		{`DELETE FROM jobs WHERE id IN (SELECT value FROM json_each(?))`, []any{j}},

		{`DELETE FROM renewal_info WHERE version_id=?`, []any{v.ID}},
		{`DELETE FROM notification_renewals WHERE version_id=?`, []any{v.ID}},
		{`DELETE FROM manual_certificate_requests WHERE version_id=?`, []any{v.ID}},
		{`UPDATE manual_certificate_profiles SET renewal_csr_cancelled_for=NULL WHERE renewal_csr_cancelled_for=?`, []any{v.ID}},
		{`UPDATE monitor_observations SET expected_version_id=NULL WHERE expected_version_id=?`, []any{v.ID}},
		{`UPDATE certificate_requests SET result_version_id='' WHERE result_version_id=?`, []any{v.ID}},
		{`DELETE FROM acme_revocations WHERE version_id=?`, []any{v.ID}},
		{`DELETE FROM issuing_ca_revocations WHERE version_id=?`, []any{v.ID}},
		{`DELETE FROM issuing_ca_versions WHERE version_id=?`, []any{v.ID}},
		{`DELETE FROM discovery_imports WHERE version_id=?`, []any{v.ID}},

		// The numbers of the other versions stay.
		{`UPDATE versions SET deleted_before=deleted_before+1 WHERE certificate_id=?2
			AND (created_ms,rowid)>(SELECT created_ms,rowid FROM versions WHERE id=?1)`, []any{v.ID, v.CertificateID}},
	} {
		if _, err := tx.ExecContext(ctx, step.statement, step.args...); err != nil {
			return out, err
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM versions WHERE id=? AND certificate_id=? AND key_secret_id=''`, v.ID, v.CertificateID)
	if err != nil {
		return out, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return out, err
	} else if n != 1 {
		return out, store.ErrConflict
	}
	for _, step := range []struct {
		statement string
		args      []any
	}{
		{`DELETE FROM dns_records WHERE order_id=(SELECT id FROM acme_orders WHERE id=? AND certificate_id=?)`, []any{v.SealedFor, v.CertificateID}},
		{`DELETE FROM acme_orders WHERE id=? AND certificate_id=?`, []any{v.SealedFor, v.CertificateID}},
	} {
		if _, err := tx.ExecContext(ctx, step.statement, step.args...); err != nil {
			return out, err
		}
	}
	out.Deliveries, out.Jobs = len(deliveries), len(jobs)
	return out, deleteSightings(ctx, tx, v.Fingerprint, ctIdentity)
}

// deleteSightings removes what Discovery recorded about a deleted certificate.
// Without its record the certificate would come back as unmanaged. A sighting
// that something else refers to stays.
func deleteSightings(ctx context.Context, tx *sql.Tx, fingerprint, ctIdentity string) error {
	sightings, err := listIDs(ctx, tx, `SELECT s.id FROM discovery_sightings s WHERE (s.fingerprint=?1 OR (?2<>'' AND s.ct_tbs=?2))
		AND NOT EXISTS (SELECT 1 FROM versions WHERE fingerprint=?1)
		AND NOT EXISTS (SELECT 1 FROM discovery_claims WHERE sighting_id=s.id)
		AND NOT EXISTS (SELECT 1 FROM discovery_imports WHERE sighting_id=s.id)
		AND NOT EXISTS (SELECT 1 FROM discovery_scan_attempts WHERE sighting_id=s.id)
		AND NOT EXISTS (SELECT 1 FROM monitored_endpoints WHERE sighting_id=s.id)`, fingerprint, ctIdentity)
	if err != nil || len(sightings) == 0 {
		return err
	}
	ids := store.JSONString(sightings)
	if _, err := tx.ExecContext(ctx, `DELETE FROM discovery_ct_watch_issuances WHERE sighting_id IN (SELECT value FROM json_each(?))`, ids); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM discovery_sightings WHERE id IN (SELECT value FROM json_each(?))`, ids)
	return err
}

func listIDs(ctx context.Context, q store.Querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
