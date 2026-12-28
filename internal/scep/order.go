package scep

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	wire "github.com/smallstep/scep"

	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Order is one certificate to get from a public CA or an AD CS CA for a request.
type Order struct {
	Request, Profile, Grant, Actor string
	Template                       string // of AD CS
	Certificate                    store.Certificate
}

// Orders runs orders at other CAs as ordinary issue jobs, with their DNS
// automation or agent, reconciliation and history.
type Orders interface {
	// Place stores the job in the caller's transaction. The request ID is its
	// idempotency key.
	Place(ctx context.Context, tx *sql.Tx, o Order) (job string, err error)
	// Busy says whether an order for the certificate is open or may have been
	// issued without having been collected.
	Busy(ctx context.Context, q store.Querier, certificate string) (bool, error)
	// Result returns the outcome of a finished job.
	Result(ctx context.Context, tx *sql.Tx, job string) (Outcome, error)
}

// Outcome is what a finished job did. Done without a version means that the
// device gets no certificate from this job. Refusal then says why, for AD CS.
type Outcome struct {
	Version string
	Done    bool
	Refusal string
}

// order hands the request to the other CA. The device keeps its key, and its
// CSR goes to the CA unchanged. It gets PENDING until the job ends.
func (s *Server) order(ctx context.Context, tx *sql.Tx, p Profile, row *record, csr []byte, certificate, grant string) error {
	// A manual request can have been queued before a different order ended.
	if p.Authorization == AuthManual {
		if err := withheldOrder(ctx, tx, p, row.identity); err != nil {
			return err
		}
	}
	c, err := s.orderedCertificate(ctx, tx, p, *row, certificate)
	if err != nil {
		return err
	}
	if err := store.ReplaceCertificatePublicCSR(ctx, tx, c.ID, csr); err != nil {
		return err
	}
	job, err := s.opts.Orders.Place(ctx, tx, Order{Request: row.id, Profile: p.ID, Grant: grant, Actor: p.actor(), Template: p.Template, Certificate: c})
	if err != nil {
		return err
	}
	row.state, row.certificate, row.job = stateIssuing, c.ID, job
	// Only the report to Intune still needs the CSR here.
	if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='issuing',certificate_id=?,job_id=?,material=CASE WHEN ? THEN material END,updated_ms=? WHERE id=?",
		c.ID, job, row.report == reportPending, store.Ms(s.now()), row.id); err != nil {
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
		if !busy && p.Issuer == issuerACME {
			// A completed job can still need its CSR for the release check.
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_requests
				WHERE certificate_id=? AND state='issuing')`, c.ID).Scan(&busy); err != nil {
				return c, err
			}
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
	// WithheldCondition stays open until an administrator resumes this device.
	WithheldCondition = "scep_acme_withheld"
)

// failedOrder is the last order after which the device got no certificate.
type failedOrder struct {
	id, key, challenge, cause string
	next                      time.Time // no other order before
}

// failedOrder returns nil if the last order for these names, or for the renewal
// of the version replaces, was not refused. The wait doubles with each refusal
// in a row, so that a device that keeps asking recovers by itself once the
// cause is corrected, without an order for each of its requests.
func (s *Server) failedOrder(ctx context.Context, q store.Querier, p Profile, who identity, replaces string) (*failedOrder, error) {
	if !p.ordered() {
		return nil, nil
	}
	// Six refusals reach the longest wait.
	rows, err := q.QueryContext(ctx, `SELECT id,key_hash,COALESCE(challenge_id,''),cause,state,updated_ms FROM scep_requests WHERE profile_id=?1 AND job_id<>''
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
		if err := rows.Scan(&o.id, &o.key, &o.challenge, &o.cause, &state, &updated); err != nil {
			return nil, err
		}
		// Withholding has an explicit administrator release, not a timer.
		if state != stateRefused || causeKind(o.cause) == causeCertificate {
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
// yet. It returns nothing if the request needs an authorization of its own, as
// after every order that an AD CS CA has seen.
func (s *Server) resumeOrder(ctx context.Context, tx *sql.Tx, o *failedOrder, r *request) (string, error) {
	if o == nil || o.key != r.key || slices.Contains(finalOrders, o.cause) || causeKind(o.cause) == causeCertificate {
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

// Only an authorized order can have both a job and a withheld version.
// A refusal recorded for an anonymous request never creates a hold. ACME
// requests DNS SANs. Their order, the optional subject and the key can change.
func withheldOrder(ctx context.Context, q store.Querier, p Profile, who identity) error {
	if p.Issuer != issuerACME {
		return nil
	}
	rows, err := q.QueryContext(ctx, `SELECT r.identity,r.cause FROM alerts a
		JOIN scep_requests r ON r.certificate_id=a.object_id
		WHERE a.object_type='certificate' AND a.condition=? AND a.state='open'
		AND r.profile_id=? AND r.job_id<>'' AND r.state='refused' AND r.cause GLOB '`+causeCertificate+`:*'
		ORDER BY r.rowid DESC`, WithheldCondition, p.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	who.Subject = nil
	for rows.Next() {
		var raw, cause string
		if err := rows.Scan(&raw, &cause); err != nil {
			return err
		}
		var held identity
		if err := json.Unmarshal([]byte(raw), &held); err != nil {
			return err
		}
		held.Subject = nil
		if held.equal(who) {
			return &refusal{info: wire.BadRequest, cause: cause, recorded: true}
		}
	}
	return rows.Err()
}

// orderEnded holds for a stopped job j that nobody can take up again.
const orderEnded = `(j.cause_code IN ('` + causes.ADCSDeviceOrder + `','` + causes.ADCSDeviceRepeated + `')
	OR EXISTS(SELECT 1 FROM adcs_requests a WHERE a.job_id=j.id AND a.state IN ('denied','refused','failed')))`

// parkedText says why the order of a waiting request stopped and what makes it
// go on. unresolved means that nobody knows its request ID at the AD CS CA.
func parkedText(why causes.Cause, unresolved bool) string {
	next := "Once this is corrected, an administrator has to choose Retry on the job. Open the certificate for it."
	if unresolved {
		next = "Open the certificate. An administrator has to enter the request ID from the CA there or close the request."
	}
	return causes.Sentence(why, false) + " The request has stopped. " + next
}

// settle records the outcome of finished orders. It runs before a device is
// answered and on every sweep, and changes nothing while an order is open.
func (s *Server) settle(ctx context.Context, profile string) error {
	ids, err := finishedOrders(ctx, s.db(), profile)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error { return s.settleOne(ctx, tx, id) }); err != nil {
			return err
		}
	}
	return nil
}

func finishedOrders(ctx context.Context, q store.Querier, profile string) ([]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT q.id FROM scep_requests q JOIN jobs j ON j.id=q.job_id
		WHERE q.state='issuing' AND (?1='' OR q.profile_id=?1) AND (j.state IN ('succeeded','failed','cancelled') OR (j.state='needs_attention'
			AND `+orderEnded+`))
		ORDER BY q.created_ms LIMIT 200`, profile)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	return ids, nil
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
	result, err := s.opts.Orders.Result(ctx, tx, row.job)
	if err != nil || !result.Done {
		return err
	}
	now := store.Ms(s.now())
	cause := causeOrder
	if result.Version != "" {
		v, err := store.GetVersion(ctx, tx, result.Version)
		if err != nil {
			return err
		}
		certs, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
		if err != nil {
			return err
		}
		var reason string
		if p.Issuer == issuerACME {
			reason, err = s.checkACMELeaf(ctx, tx, p, row, v, certs[0])
			if err != nil {
				return err
			}
			if reason != "" {
				cause = causeCertificate + ":" + reason
			}
		} else if v.CertificateID != row.certificate || digestOf(certs[0].RawSubjectPublicKeyInfo) != row.key {
			reason = "key"
			s.opts.Log.Error("an order for a device returned a certificate for another key", "request", id, "version", v.ID)
		}
		if reason == "" {
			if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='issued',version_id=?,report_state=CASE WHEN material IS NULL THEN '' ELSE 'pending' END,updated_ms=? WHERE id=?", v.ID, now, id); err != nil {
				return err
			}
			return s.event(ctx, tx, "system", p.Protocol+".request_issued", row.profile, map[string]any{"request": id, "certificate": row.certificate, "version": v.ID})
		}
	}
	if p.Issuer == issuerADCS {
		cause = cmp.Or(result.Refusal, OrderUnusable)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='refused',fail_info=?,cause=?,report_state=CASE WHEN material IS NULL THEN '' ELSE 'pending' END,updated_ms=? WHERE id=?",
		string(wire.BadRequest), cause, now, id); err != nil {
		return err
	}
	if p.Issuer == issuerADCS && cause == OrderUnusable {
		if err := s.stop(ctx, tx, p, row, now); err != nil {
			return err
		}
	}
	detail := map[string]any{"request": id, "certificate": row.certificate, "job": row.job, "cause": causeCode(cause)}
	if result.Version != "" {
		detail["version"] = result.Version
	}
	return s.event(ctx, tx, "system", p.Protocol+".order_failed", row.profile, detail)
}

// A CSR can affect just this result. There is no common AD CS template
// whose correction all devices have to wait for. Keep the affected version
// in the inventory so the administrator can decide whether to revoke it.
func (s *Server) checkACMELeaf(ctx context.Context, tx *sql.Tx, p Profile, row record, v store.Version, leaf *x509.Certificate) (string, error) {
	reason, err := compareACMELeaf(ctx, tx, p, row, v, leaf)
	if err != nil {
		return "", err
	}
	if reason == "" {
		return "", nil
	}
	facts := map[string]any{"reason": reason}
	if v.CertificateID == row.certificate {
		n, err := store.VersionNumber(ctx, tx, store.VersionMark{ID: v.ID, CertificateID: row.certificate})
		if err != nil {
			return "", err
		}
		facts["number"] = strconv.Itoa(n)
	}
	message := causeText(causeCertificate + ":" + reason)
	if err := s.ca.Audit.RaiseAlertWithEvidence(ctx, tx, "certificate", row.certificate, WithheldCondition, message, facts); err != nil {
		return "", err
	}
	return reason, store.SetAlertEvidence(ctx, tx, "certificate", row.certificate, WithheldCondition, facts)
}

func compareACMELeaf(ctx context.Context, q store.Querier, p Profile, row record, v store.Version, leaf *x509.Certificate) (string, error) {
	if v.CertificateID != row.certificate {
		return "request", nil
	}
	der, err := store.CertificateRequestForOrder(ctx, q, row.certificate, row.job)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if digestOf(der) != row.hash {
		return "request", nil
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return "request", nil
	}
	issued, reason := p.checkDeviceLeaf(row, csr, leaf)
	if reason == "names" {
		// parseSANs has checked and normalized each DNS name. Only show
		// an additional DNS name, never an arbitrary subject or account.
		for _, name := range issued.identity.SANs {
			if name.Type == pki.SANDNS && !slices.Contains(row.identity.SANs, name) {
				return reason + ":" + name.Value, nil
			}
		}
	}
	if reason != "" {
		return reason, nil
	}
	if p.allowAsSent(&request{keyType: row.keyType, identity: row.identity}) != nil {
		return "profile", nil
	}
	return "", nil
}
