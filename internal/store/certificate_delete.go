package store

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
)

// A certificate that was deleted permanently keeps its row as the historical
// identity of its versions, deliveries, orders and audit events. The row gives
// up its name for one that ends in its ID. The ID is random and assigned at
// creation, so a name given before it existed cannot end the same way, and
// renaming refuses parentheses. Some creation paths, such as a manual
// certificate, accept parentheses in the first name. The ID also keeps the
// name unique. Joins that print the name therefore still say which
// certificate it was.
func deletedSuffix(id string) string { return " (deleted " + id + ")" }

// markDeleted reads the state back from the row. Only an archived certificate
// can be deleted, so every check that refuses an archived one holds here too.
func (c *Certificate) markDeleted() {
	if name, ok := strings.CutSuffix(c.Name, deletedSuffix(c.ID)); ok && c.Archived {
		c.Name, c.Deleted = name+" (deleted)", true
	}
}

// CertificateDisplayName shortens the stored name of a deleted certificate.
func CertificateDisplayName(id, name string) string {
	if id == "" {
		return name
	}
	if original, ok := strings.CutSuffix(name, deletedSuffix(id)); ok {
		return original + " (deleted)"
	}
	return name
}

// CertificateUse counts what still depends on an archived certificate. It may
// only be deleted when every count is zero.
type CertificateUse struct {
	// Bindings are the pairings of the certificate with places on consumers.
	Bindings int
	// Switches are bindings that were moved to another certificate and still
	// wait for its first delivery. Until then they may serve this one.
	Switches int
	// OpenJobs are queued, running or parked jobs about the certificate or one
	// of its deliveries, or that name it, and jobs of a later delivery to a
	// place it used to occupy, which may have to put it back.
	OpenJobs int
	// OpenOrders are CA orders that are not settled, or have DNS records that
	// are not removed.
	OpenOrders int
	// OpenRequests are certificate requests that are not finished.
	OpenRequests int
	// PendingCSRs are manual signing requests that wait for a certificate.
	PendingCSRs int
	// Enrollments are requests of SCEP and EST devices that are not finished.
	Enrollments int
	// LiveApprovals are active approvals that name the certificate, one of its
	// versions, deliveries or jobs, plus every UnreadableApprovals. An approval
	// to delete this certificate is not among them.
	LiveApprovals       int
	UnreadableApprovals int
	// ConsoleNames are host names the console serves one of its versions for.
	ConsoleNames []string
	// NotificationRules name the certificate. Taking it out of a rule that
	// names nothing else would make the rule apply to every certificate.
	NotificationRules []string
}

// GetCertificateUse counts what depends on the certificate at now. deletion is
// the approval action that deletes it.
func GetCertificateUse(ctx context.Context, q Querier, id, deletion string, now time.Time) (CertificateUse, error) {
	var u CertificateUse
	// CASE keeps json_extract away from rows whose text is not JSON.
	err := q.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM bindings WHERE certificate_id=?1),
		(SELECT count(*) FROM binding_switches s WHERE s.pending=1 AND s.binding_id IN (
			SELECT p.binding_id FROM deployment_bindings p JOIN deployments d ON d.id=p.deployment_id WHERE d.certificate_id=?1)),
		(SELECT count(*) FROM jobs j WHERE j.state IN ('queued','running','needs_attention') AND (
			j.subject_id=?1 OR instr(j.params,?1)>0
			OR (j.subject_type='deployment' AND j.subject_id IN (
				SELECT later.deployment_id FROM deployment_bindings later WHERE later.binding_id IN (
					SELECT p.binding_id FROM deployment_bindings p JOIN deployments d ON d.id=p.deployment_id WHERE d.certificate_id=?1)
				UNION SELECT id FROM deployments WHERE certificate_id=?1)))),
		(SELECT count(*) FROM acme_orders o WHERE o.certificate_id=?1 AND (o.state IN ('creating','open','finalizing')
			OR EXISTS (SELECT 1 FROM dns_records d WHERE d.order_id=o.id AND d.state<>'removed'))),
		(SELECT count(*) FROM certificate_requests WHERE state IN (?2,?3,?4)
			AND CASE WHEN json_valid(input) THEN json_extract(input,'$.certificateId') END=?1),
		(SELECT count(*) FROM manual_certificate_requests WHERE certificate_id=?1 AND version_id IS NULL),
		(SELECT count(*) FROM scep_requests WHERE certificate_id=?1 AND state IN ('pending','issuing'))`,
		id, RequestSubmitted, RequestApproved, RequestRunning).
		Scan(&u.Bindings, &u.Switches, &u.OpenJobs, &u.OpenOrders, &u.OpenRequests, &u.PendingCSRs, &u.Enrollments)
	if err != nil {
		return u, err
	}
	if u.LiveApprovals, u.UnreadableApprovals, err = certificateApprovals(ctx, q, id, deletion, now); err != nil {
		return u, err
	}
	if u.ConsoleNames, err = texts(ctx, q, `SELECT s.name FROM console_selections s WHERE s.version_id IN (SELECT id FROM versions WHERE certificate_id=?1)
		OR s.fingerprint IN (SELECT fingerprint FROM versions WHERE certificate_id=?1) ORDER BY s.name`, id); err != nil {
		return u, err
	}
	u.NotificationRules, err = texts(ctx, q, `SELECT name FROM notification_rules WHERE instr(spec,?)>0 ORDER BY name`, id)
	return u, err
}

// certificateApprovals counts the live approvals that hold the certificate, as
// consumerApprovals does for a consumer.
func certificateApprovals(ctx context.Context, q Querier, id, deletion string, now time.Time) (named, unreadable int, err error) {
	// Everything of the certificate an approval can name besides itself.
	parts, err := texts(ctx, q, `SELECT id FROM versions WHERE certificate_id=?1 UNION ALL SELECT id FROM deployments WHERE certificate_id=?1
		UNION ALL SELECT id FROM bindings WHERE certificate_id=?1
		UNION ALL SELECT id FROM jobs WHERE subject_id=?1 OR subject_id IN (SELECT id FROM deployments WHERE certificate_id=?1)`, id)
	if err != nil {
		return 0, 0, err
	}
	holds := map[string]bool{id: true}
	for _, part := range parts {
		holds[part] = true
	}
	rows, err := q.QueryContext(ctx, `SELECT kind,action,objects,certificate_id,binding_ids FROM approvals
		WHERE state='active' AND superseded_by='' AND `+LiveApprovalExpiry, Ms(now))
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, action, objects, certificate, bound string
		if err := rows.Scan(&kind, &action, &objects, &certificate, &bound); err != nil {
			return 0, 0, err
		}
		refs, ok := approvalRefs(kind, action, objects)
		var ids []string
		if !ok || !strictJSON(bound, &ids) {
			named++
			unreadable++
			continue
		}
		if action == deletion {
			continue
		}
		if holds[certificate] || slices.ContainsFunc(refs, func(r approvalRef) bool { return holds[r.ID] }) ||
			slices.ContainsFunc(ids, func(b string) bool { return holds[b] }) {
			named++
		}
	}
	return named, unreadable, rows.Err()
}

func texts(ctx context.Context, q Querier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		out = append(out, text)
	}
	return out, rows.Err()
}

// CertificateKey names one private key of a certificate in the vault. ObjectID
// is the order, request or job the key was sealed for, VersionID the version
// that was issued for it, if any.
type CertificateKey struct{ SecretID, ObjectID, VersionID string }

// CertificateKeys lists every private key generated or stored for the
// certificate: those of its versions, and those of orders and signing requests
// that never became one.
func CertificateKeys(ctx context.Context, q Querier, id string) ([]CertificateKey, error) {
	rows, err := q.QueryContext(ctx, `WITH held(secret,object,version) AS (
			SELECT key_secret_id,order_id,id FROM versions WHERE certificate_id=?1
			UNION SELECT key_secret_id,id,'' FROM acme_orders WHERE certificate_id=?1
			UNION SELECT r.key_secret_id,r.job_id,'' FROM adcs_requests r JOIN jobs j ON j.id=r.job_id WHERE j.subject_id=?1
			UNION SELECT key_secret_id,id,'' FROM manual_certificate_requests WHERE certificate_id=?1)
		SELECT h.secret,h.object,max(h.version) FROM held h JOIN secrets s ON s.id=h.secret GROUP BY h.secret,h.object ORDER BY h.secret,h.object`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CertificateKey
	for rows.Next() {
		var k CertificateKey
		if err := rows.Scan(&k.SecretID, &k.ObjectID, &k.VersionID); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// ReleaseCertificateKeys takes the references to the keys out of the records
// that stay, so that the keys can be deleted. Call in the transaction that
// deletes them, after CertificateKeys.
func ReleaseCertificateKeys(ctx context.Context, tx *sql.Tx, id string) error {
	for _, statement := range []string{
		`UPDATE versions SET key_secret_id='' WHERE certificate_id=?`,
		`UPDATE acme_orders SET key_secret_id='' WHERE certificate_id=?`,
		`UPDATE adcs_requests SET key_secret_id='' WHERE job_id IN (SELECT id FROM jobs WHERE subject_id=?)`,
		`DELETE FROM manual_certificate_requests WHERE certificate_id=?`,
		`DELETE FROM manual_certificate_profiles WHERE certificate_id=?`,
	} {
		if _, err := tx.ExecContext(ctx, statement, id); err != nil {
			return err
		}
	}
	return nil
}

// ReleaseKey takes the references to one certificate key out of the records
// that stay, as ReleaseCertificateKeys does for all keys of a certificate, so
// that the key can be deleted. The erasure ledger uses it to complete a
// recorded deletion whose transaction did not commit, and to delete a key
// again from a restored database. A signing request is deleted with its key,
// as when its certificate is deleted. A restored database can be older than
// the tables of later releases; a table it does not have holds no reference.
func ReleaseKey(ctx context.Context, tx *sql.Tx, secretID string) error {
	for _, s := range []struct{ table, statement string }{
		{"versions", `UPDATE versions SET key_secret_id='' WHERE key_secret_id=?`},
		{"acme_orders", `UPDATE acme_orders SET key_secret_id='' WHERE key_secret_id=?`},
		{"adcs_requests", `UPDATE adcs_requests SET key_secret_id='' WHERE key_secret_id=?`},
		{"manual_certificate_requests", `DELETE FROM manual_certificate_requests WHERE key_secret_id=?`},
	} {
		var present bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?)`, s.table).Scan(&present); err != nil {
			return err
		}
		if !present {
			continue
		}
		if _, err := tx.ExecContext(ctx, s.statement, secretID); err != nil {
			return err
		}
	}
	return nil
}

// OpenCertificateAlert is an open alert only the certificate can explain.
type OpenCertificateAlert struct{ ObjectType, ObjectID, Condition string }

// OpenCertificateAlerts lists the open alerts of the certificate and those of a
// consumer about delivering it.
func OpenCertificateAlerts(ctx context.Context, q Querier, id string) ([]OpenCertificateAlert, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_type,object_id,condition FROM alerts WHERE state='open' AND
		((object_type='certificate' AND object_id=?1) OR (object_type='consumer' AND substr(condition,-length(':'||?1))=':'||?1))
		ORDER BY object_type,object_id,condition`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpenCertificateAlert
	for rows.Next() {
		var a OpenCertificateAlert
		if err := rows.Scan(&a.ObjectType, &a.ObjectID, &a.Condition); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CertificateRemoval is what DeleteCertificate did besides the definition.
type CertificateRemoval struct {
	// Recorded says whether the row stays as a historical identity. It goes
	// when nothing was ever issued, ordered, delivered or approved for it.
	Recorded bool
	// Endpoints are the monitored endpoints that named the certificate. They
	// are watched as before, without a certificate to compare with.
	Endpoints int64
}

// DeleteCertificate removes the definition of an archived certificate and frees
// its name. Its versions, deliveries, orders, revocations and approvals stay.
// Run in the same transaction as GetCertificateUse, after the keys are deleted.
// deletion is the approval action that deletes it: that approval is no history.
// ErrConflict means the certificate is not archived, was renamed or is deleted.
func DeleteCertificate(ctx context.Context, tx *sql.Tx, id, name, deletion string) (CertificateRemoval, error) {
	var out CertificateRemoval
	for _, statement := range []string{
		`DELETE FROM certificate_caa_evidence WHERE certificate_id=?`,
		`DELETE FROM renewal_info WHERE version_id IN (SELECT id FROM versions WHERE certificate_id=?)`,
		`DELETE FROM discovery_claims WHERE certificate_id=?`,
		`DELETE FROM ca_reissue_items WHERE certificate_id=?`,
		`DELETE FROM certificate_local_keys WHERE certificate_id=?`,
		`DELETE FROM certificate_revisions WHERE ?1 IN (original_id,revision_id)`,
	} {
		if _, err := tx.ExecContext(ctx, statement, id); err != nil {
			return out, err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE monitored_endpoints SET certificate_id=NULL WHERE certificate_id=?`, id)
	if err != nil {
		return out, err
	}
	if out.Endpoints, err = res.RowsAffected(); err != nil {
		return out, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM versions WHERE certificate_id=?1)
		OR EXISTS(SELECT 1 FROM acme_orders WHERE certificate_id=?1) OR EXISTS(SELECT 1 FROM deployments WHERE certificate_id=?1)
		OR EXISTS(SELECT 1 FROM jobs WHERE subject_id=?1) OR EXISTS(SELECT 1 FROM request_links WHERE certificate_id=?1)
		OR EXISTS(SELECT 1 FROM certificate_requests WHERE instr(input,?1)>0) OR EXISTS(SELECT 1 FROM scep_requests WHERE certificate_id=?1)
		OR EXISTS(SELECT 1 FROM approvals WHERE (certificate_id=?1 OR instr(objects,?1)>0) AND action<>?2)`,
		id, deletion).Scan(&out.Recorded); err != nil {
		return out, err
	}
	if out.Recorded {
		// The names stay: the orders counted against a CA's rate limit are
		// found by them (internal/acme, ordersForNames).
		res, err = tx.ExecContext(ctx, `UPDATE certificates SET name=?, paused=1, dns_profile_ids='[]', renew_before_days=0,
			template_id=NULL, template_version_id=NULL, identity=NULL WHERE id=? AND name=? AND archived=1`, name+deletedSuffix(id), id, name)
	} else {
		// A signing request without a certificate is no history.
		for _, statement := range []string{`DELETE FROM csr_enrollments WHERE certificate_id=?`, `DELETE FROM certificate_public_csrs WHERE certificate_id=?`} {
			if _, err := tx.ExecContext(ctx, statement, id); err != nil {
				return out, err
			}
		}
		// No version is left that could have a marked key.
		if _, err := UnmarkLeaked(ctx, tx, id); err != nil {
			return out, err
		}
		res, err = tx.ExecContext(ctx, `DELETE FROM certificates WHERE id=? AND name=? AND archived=1`, id, name)
	}
	if err != nil {
		return out, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return out, err
	} else if n != 1 {
		return out, ErrConflict
	}
	return out, nil
}

// CertificateValidUntil is the end of the latest version of a certificate that
// is neither expired nor revoked, or zero when none is left. A SCEP or EST
// device can still renew with a version that was revoked as superseded (4).
func CertificateValidUntil(ctx context.Context, q Querier, id string, now time.Time) (time.Time, error) {
	var ms int64
	err := q.QueryRowContext(ctx, `SELECT COALESCE(max(v.not_after_ms),0) FROM versions v WHERE v.certificate_id=? AND `+versionStillValid, id, Ms(now)).Scan(&ms)
	if err != nil || ms == 0 {
		return time.Time{}, err
	}
	return T(ms), nil
}

// versionStillValid takes the time now. It is false for a revoked version.
const versionStillValid = `v.not_after_ms>?
		AND NOT EXISTS(SELECT 1 FROM issuing_ca_revocations r WHERE r.version_id=v.id AND (r.reason_code<>4 OR NOT EXISTS(SELECT 1 FROM scep_requests WHERE version_id=v.id)))
		AND NOT EXISTS(SELECT 1 FROM acme_revocations r WHERE r.state='revoked' AND r.fingerprint=v.fingerprint AND (r.reason<>4 OR NOT EXISTS(SELECT 1 FROM scep_requests WHERE version_id=v.id)))
		AND NOT EXISTS(SELECT 1 FROM adcs_requests WHERE revoked_ms IS NOT NULL AND job_id=v.order_id)`

// KeylessValidity is how long a certificate is valid whose key is not stored
// here, and whether it was issued for a certificate request.
type KeylessValidity struct {
	Until time.Time
	CSR   bool
}

// KeylessCertificatesValid is CertificateValidUntil for all certificates
// without a stored key, in one read for the certificate list.
func KeylessCertificatesValid(ctx context.Context, q Querier, now time.Time) (map[string]KeylessValidity, error) {
	rows, err := q.QueryContext(ctx, `SELECT v.certificate_id,max(v.not_after_ms),EXISTS(SELECT 1 FROM certificate_public_csrs p WHERE p.certificate_id=v.certificate_id
			AND NOT EXISTS(SELECT 1 FROM certificate_local_keys l WHERE l.certificate_id=v.certificate_id))
		FROM versions v WHERE v.key_secret_id='' AND `+versionStillValid+` GROUP BY v.certificate_id`, Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]KeylessValidity{}
	for rows.Next() {
		var id string
		var ms int64
		var v KeylessValidity
		if err := rows.Scan(&id, &ms, &v.CSR); err != nil {
			return nil, err
		}
		v.Until = T(ms)
		out[id] = v
	}
	return out, rows.Err()
}
