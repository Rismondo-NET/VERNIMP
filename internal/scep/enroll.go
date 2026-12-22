package scep

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	statePending = "pending"
	stateIssuing = "issuing"
	stateIssued  = "issued"
	stateDeleted = "deleted" // only in answers: issued, and its record is gone
	stateDenied  = "denied"
	stateRefused = "refused"
)

const (
	maxPending   = 100
	pendingLife  = 7 * 24 * time.Hour
	refusalsHour = 200
)

// record is a stored request.
type record struct {
	id, profile, transaction, kind, hash, key, replaces, keyType string
	identity                                                     identity
	material                                                     []byte
	state, info, cause, certificate, version, job, report        string
}

const recordColumns = `id,profile_id,transaction_id,message_type,request_hash,key_hash,replaces,key_type,identity,material,state,fail_info,cause,COALESCE(certificate_id,''),COALESCE(version_id,''),job_id,report_state`

func scanRecord(row interface{ Scan(...any) error }) (record, error) {
	var r record
	var who string
	err := row.Scan(&r.id, &r.profile, &r.transaction, &r.kind, &r.hash, &r.key, &r.replaces, &r.keyType, &who, &r.material, &r.state, &r.info, &r.cause, &r.certificate, &r.version, &r.job, &r.report)
	if errors.Is(err, sql.ErrNoRows) {
		return r, store.ErrNotFound
	}
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal([]byte(who), &r.identity)
}

// material is what issuing needs from a request. A challenge password is not
// part of it, so a waiting request stores none. An order at a public CA needs
// the whole CSR, and there a request with a live challenge is refused. A report
// to Intune needs it too. Its challenge is encrypted for Intune and bound to the
// names of the request, and the CSR is removed once the report is done.
type material struct {
	PublicKey []byte `json:"publicKey,omitempty"`
	Subject   []byte `json:"subject,omitempty"`
	SAN       []byte `json:"san,omitempty"`
	CSR       []byte `json:"csr,omitempty"`
}

// operate answers one PKI message. An error other than the named ones is an
// internal failure without an outcome: the client repeats the message.
func (s *Server) operate(ctx context.Context, p Profile, raw []byte, source string, t *turn) ([]byte, error) {
	credentials, err := s.credentials(ctx, s.db(), p.ID)
	if err != nil {
		return nil, err
	}
	m, err := parseMessage(raw)
	if m == nil {
		return nil, errUnreadable
	}
	m.turn = t
	var r reply
	var req *request
	if err == nil {
		r, req, err = s.dispatch(ctx, p, m, credentials)
	}
	var no *refusal
	if errors.As(err, &no) {
		s.recordRefusal(ctx, p, m, req, no, source)
		if no.retry {
			return nil, errLater
		}
		r, err = reply{status: wire.FAILURE, info: no.info}, nil
	}
	if err != nil {
		return nil, err
	}
	return m.answer(credentials[0], r)
}

func (s *Server) dispatch(ctx context.Context, p Profile, m *message, credentials []raCredential) (reply, *request, error) {
	switch m.kind {
	case wire.PKCSReq, wire.RenewalReq, wire.UpdateReq, wire.CertPoll, wire.GetCert:
	default:
		return reply{}, nil, refuse(wire.BadRequest, causeOperation)
	}
	plain, err := m.open(credentials)
	if err != nil {
		return reply{}, nil, err
	}
	if p.Issuer == issuerACME {
		if err := s.settle(ctx, p.ID); err != nil {
			return reply{}, nil, err
		}
	}
	switch m.kind {
	case wire.CertPoll:
		r, err := s.poll(ctx, p, m)
		if err == nil && r.status == wire.PENDING && p.Authorization == AuthIntune {
			var ended bool
			if err := m.turn.outside(ctx, func() error { ended = s.report(ctx, p, m.transaction); return nil }); err != nil {
				return reply{}, nil, err
			}
			if ended {
				r, err = s.poll(ctx, p, m)
			}
		}
		return r, nil, err
	case wire.GetCert:
		r, err := s.getCert(ctx, p, m, plain)
		return r, nil, err
	}
	req, err := parseCSR(plain)
	if err != nil {
		return reply{}, nil, err
	}
	enroll := func() (r reply, err error) {
		err = s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
			r, err = s.enroll(ctx, tx, p, m, req)
			return err
		})
		if errors.Is(err, issuingca.ErrCSRPolicy) {
			err = refuse(wire.BadRequest, causeIssuer)
		}
		return r, err
	}
	r, err := enroll()
	if p.Authorization == AuthIntune {
		r, err = s.withIntune(ctx, p, m, req, r, err, enroll)
	}
	return r, req, err
}

// signedBy finds the certificate of this profile that signed the message. The
// CMS signature has already proven possession of its key.
func (s *Server) signedBy(ctx context.Context, q store.Querier, p Profile, signer *x509.Certificate) (record, time.Time, error) {
	var end int64
	row := q.QueryRowContext(ctx, `SELECT q.id,v.not_after_ms FROM scep_requests q JOIN versions v ON v.id=q.version_id
		WHERE q.profile_id=? AND v.fingerprint=?`, p.ID, pki.Fingerprint(signer))
	var id string
	if err := row.Scan(&id, &end); errors.Is(err, sql.ErrNoRows) {
		return record{}, time.Time{}, store.ErrNotFound
	} else if err != nil {
		return record{}, time.Time{}, err
	}
	r, err := scanRecord(q.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE id=?", id))
	return r, store.T(end), err
}

// enroll decides one PKCSReq or RenewalReq. A repeated message finds the first
// one here and gets its outcome, so nothing is issued twice.
func (s *Server) enroll(ctx context.Context, tx *sql.Tx, seen Profile, m *message, r *request) (reply, error) {
	p, err := s.profile(ctx, tx, seen.ID)
	if err != nil {
		return reply{}, err
	}
	if !p.Enabled {
		return reply{}, errMissing
	}
	previous, previousEnd, err := s.signedBy(ctx, tx, p, m.signer)
	renewal := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return reply{}, err
	}
	if !renewal {
		if m.kind != wire.PKCSReq {
			return reply{}, refuse(wire.BadCertID, causeUnknownSigner)
		}
		if digestOf(m.signer.RawSubjectPublicKeyInfo) != r.key {
			return reply{}, refuse(wire.BadMessageCheck, causeSignerMismatch)
		}
	}
	if err := s.checkRevoked(ctx, tx, p.ID, r.key, previous.key); err != nil {
		return reply{}, err
	}

	allowed := p.allow(r) // completes the identity, which the comparison below needs
	replaces := previous.version
	known, err := s.known(ctx, tx, p, m.transaction, r, renewal, replaces)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return reply{}, err
	}
	if err == nil {
		if known.key != r.key {
			return reply{}, refuse(wire.BadRequest, causeTransaction)
		}
		if known.state != stateIssued {
			return s.outcome(ctx, tx, known)
		}
		v, err := store.GetVersion(ctx, tx, known.version)
		if err != nil && !errors.Is(err, store.ErrNotFound) { // retention deletes only expired versions
			return reply{}, err
		}
		if err == nil && s.now().Before(v.NotAfter) && known.identity.equal(r.identity) {
			return s.outcome(ctx, tx, known)
		}
		// The same key asks again after its certificate expired or for other
		// names. That is a new enrollment and needs a new authorization.
		if renewal {
			if !known.identity.equal(r.identity) {
				return reply{}, refuse(wire.BadRequest, causeRenewalName)
			}
			return reply{}, refuse(wire.BadRequest, causeReplaced)
		}
		replaces = known.version
	}

	if err := s.requireWork(ctx, tx); err != nil {
		return reply{}, err
	}
	grant, err := s.admit(ctx, tx, p)
	if err != nil {
		return reply{}, err
	}
	row := record{id: store.NewID("scr"), profile: p.ID, transaction: m.transaction, kind: "19", hash: r.hash, key: r.key,
		replaces: replaces, keyType: r.keyType, identity: r.identity, state: stateIssuing}
	challenge := ""
	if renewal {
		row.kind = "17"
		replaced := s.checkSuccessors(ctx, tx, p, previous)
		var no *refusal
		if replaced != nil && !errors.As(replaced, &no) {
			return reply{}, replaced
		}
		switch {
		case !p.AllowRenewal:
			return reply{}, refuse(wire.BadRequest, causeRenewalOff)
		case !s.now().Before(previousEnd):
			return reply{}, refuse(wire.BadCertID, causeExpired)
		case replaced != nil:
			return reply{}, replaced
		case s.now().Before(previousEnd.Add(-time.Duration(p.RenewalDays) * 24 * time.Hour)):
			return reply{}, refuse(wire.BadTime, causeTooEarly)
		case !previous.identity.equal(r.identity):
			return reply{}, refuse(wire.BadRequest, causeRenewalName)
		}
	} else {
		switch p.Authorization {
		case AuthStatic:
			ok, err := s.checkStatic(ctx, tx, p.ID, r.challenge)
			if err != nil {
				return reply{}, err
			}
			if !ok {
				return reply{}, refuse(wire.BadRequest, causeChallenge)
			}
		case AuthOneTime:
			if challenge, err = s.useChallenge(ctx, tx, p.ID, r.challenge, r.identity); err != nil {
				return reply{}, err
			}
		case AuthManual:
			if p.Pending >= maxPending {
				return reply{}, refuse(wire.BadRequest, causeQueue)
			}
			row.state = statePending
		case AuthIntune: // asked below, once everything else is in order
		default:
			return reply{}, refuse(wire.BadRequest, causeChallenge)
		}
	}
	if allowed != nil {
		return reply{}, allowed
	}
	if p.Issuer == issuerACME {
		if err := s.checkForwarded(ctx, tx, p, r.challenge, challenge); err != nil {
			return reply{}, err
		}
	}
	var recent int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM scep_requests WHERE profile_id=? AND state<>'refused' AND created_ms>?",
		p.ID, store.Ms(s.now().Add(-time.Hour))).Scan(&recent); err != nil {
		return reply{}, err
	}
	if recent >= p.MaxPerHour {
		return reply{}, refuse(wire.BadRequest, causeLimit)
	}
	if p.Authorization == AuthIntune && !r.validated {
		// A renewal needs a challenge too. Otherwise a device that has left the
		// organization would keep renewing.
		if r.challenge == "" {
			return reply{}, refuse(wire.BadRequest, causeChallenge)
		}
		return reply{}, errValidate
	}
	stored := material{PublicKey: r.csr.RawSubjectPublicKeyInfo, Subject: r.subject, SAN: r.san}
	if p.Issuer == issuerACME {
		stored = material{}
	}
	if p.Issuer == issuerACME || p.Authorization == AuthIntune {
		stored.CSR = r.csr.Raw
	}
	row.material = []byte(store.JSONString(stored))
	now := store.Ms(s.now())
	if _, err := tx.ExecContext(ctx, `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,replaces,identity,key_type,material,state,challenge_id,created_ms,updated_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,NULLIF(?,''),?,?)`, row.id, p.ID, row.transaction, row.kind, row.hash, row.key, row.replaces, store.JSONString(row.identity),
		row.keyType, row.material, row.state, challenge, now, now); err != nil {
		return reply{}, err
	}
	if row.state == statePending {
		return reply{status: wire.PENDING}, s.event(ctx, tx, "scep:"+p.ID, "scep.request_waiting", p.ID, map[string]any{"request": row.id, "names": row.identity.names()})
	}
	if err := s.issue(ctx, tx, p, &row, previous.certificate, grant); err != nil {
		return reply{}, err
	}
	return s.outcome(ctx, tx, row)
}

// checkForwarded keeps a challenge that still authorizes something out of the
// CSR a public CA receives. used is the one-time challenge this request spent.
func (s *Server) checkForwarded(ctx context.Context, q store.Querier, p Profile, sent, used string) error {
	if sent == "" || used != "" || p.Authorization == AuthIntune {
		return nil
	}
	if p.Authorization == AuthOneTime { // a renewal
		if live, err := s.liveChallenge(ctx, q, sent); err != nil || !live {
			return err
		}
	}
	return refuse(wire.BadRequest, causeChallengeUnused)
}

// revokedVersion says whether the version v was revoked at its CA.
const revokedVersion = `(EXISTS(SELECT 1 FROM issuing_ca_revocations WHERE version_id=v.id)
	OR EXISTS(SELECT 1 FROM acme_revocations WHERE state='revoked' AND fingerprint=v.fingerprint))`

// checkRevoked refuses keys that belong to a revoked certificate of the
// profile. Such a key is never certified again and authorizes nothing.
func (s *Server) checkRevoked(ctx context.Context, q store.Querier, profile, key, signer string) error {
	var revoked bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_requests q JOIN versions v ON v.id=q.version_id
		WHERE q.profile_id=?1 AND (q.key_hash=?2 OR (?3<>'' AND q.key_hash=?3)) AND `+revokedVersion+`)`, profile, key, signer).Scan(&revoked); err != nil {
		return err
	}
	if revoked {
		return refuse(wire.BadRequest, causeRevoked)
	}
	return nil
}

// checkSuccessors refuses to renew a certificate that is no longer the one the
// device uses. It authorizes one renewal only, and none once a newer certificate
// of the same identity was revoked. Otherwise whoever holds an old key could go
// on after the revocation, and could order any number of certificates. A device
// that enrolled again after the revocation has the newer certificate and renews.
// With Intune every renewal has a challenge of its own instead.
func (s *Server) checkSuccessors(ctx context.Context, q store.Querier, p Profile, previous record) error {
	if p.Authorization == AuthIntune {
		return nil
	}
	var renewed bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_requests WHERE profile_id=? AND replaces=? AND message_type='17' AND state<>'refused')`,
		p.ID, previous.version).Scan(&renewed); err != nil {
		return err
	}
	if renewed {
		return refuse(wire.BadRequest, causeReplaced)
	}
	rows, err := q.QueryContext(ctx, `SELECT q.identity FROM scep_requests q JOIN versions v ON v.id=q.version_id
		WHERE q.profile_id=? AND q.rowid>(SELECT rowid FROM scep_requests WHERE id=?) AND `+revokedVersion, p.ID, previous.id)
	if err != nil {
		return err
	}
	defer rows.Close()
	revoked := false
	for rows.Next() {
		var raw string
		var who identity
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &who); err != nil {
			return err
		}
		revoked = revoked || who.equal(previous.identity)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if revoked {
		return refuse(wire.BadRequest, causeRevoked)
	}
	return nil
}

// known finds the request a repeated message belongs to. For a renewal that is
// the request that follows the certificate which signed the message; the one
// that produced this certificate is its predecessor, not a repetition. A device
// that lost the answer may also ask for the same new key in a new message.
func (s *Server) known(ctx context.Context, q store.Querier, p Profile, transaction string, r *request, renewal bool, replaces string) (record, error) {
	match, args := "transaction_id=? OR request_hash=?", []any{p.ID, transaction, r.hash}
	if renewal && p.Authorization != AuthIntune {
		match, args = match+" OR key_hash=?", append(args, r.key)
	}
	where := " AND (" + match + ")"
	if renewal {
		where, args = where+" AND replaces=? AND message_type='17'", append(args, replaces)
	}
	return scanRecord(q.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE profile_id=? AND state<>'refused'"+
		where+" ORDER BY created_ms DESC,rowid DESC LIMIT 1", args...))
}

// admit is the production gate of every issuance.
func (s *Server) admit(ctx context.Context, q store.Querier, p Profile) (string, error) {
	if _, err := s.issuer(ctx, q, p); err != nil {
		if errors.Is(err, ErrConflict) {
			return "", refuse(wire.BadRequest, causeIssuer)
		}
		return "", err
	}
	if p.Environment != store.EnvProduction {
		return "", nil
	}
	err := s.ca.Approvals.CheckSCEPEnrollment(ctx, q, p.GrantID, p.ID, p.CAID)
	if errors.Is(err, approval.ErrUnavailable) || errors.Is(err, store.ErrNotFound) {
		return "", refuse(wire.BadRequest, causeGrant)
	}
	return p.GrantID, err
}

// issue signs for row in the caller's transaction and links the inventory. The
// request ID is the idempotency key of the CA.
func (s *Server) issue(ctx context.Context, tx *sql.Tx, p Profile, row *record, certificate, grant string) error {
	var stored material
	if err := json.Unmarshal(row.material, &stored); err != nil {
		return err
	}
	if p.Issuer == issuerACME {
		return s.order(ctx, tx, p, row, stored.CSR, certificate, grant)
	}
	public, err := x509.ParsePKIXPublicKey(stored.PublicKey)
	if err != nil {
		return err
	}
	c, err := s.inventory(ctx, tx, p, *row, certificate)
	if err != nil {
		return err
	}
	leaf := issuingca.CSRLeaf{Request: &x509.CertificateRequest{PublicKey: public}, ValidityDays: p.ValidityDays,
		Actor: "scep:" + p.ID, RequestID: row.id, ApprovalID: grant,
		Enrolled: &issuingca.Enrolled{RawSubject: stored.Subject, SAN: stored.SAN, Usage: p.usage()}}
	cn := row.identity.commonName()
	named := cn == ""
	for _, san := range row.identity.SANs {
		named = named || san.Value == cn || (san.Type == pki.SANDNS && strings.EqualFold(san.Value, cn))
		switch san.Type {
		case pki.SANDNS:
			leaf.DNSNames = append(leaf.DNSNames, san.Value)
		case pki.SANIP:
			leaf.IPAddresses = append(leaf.IPAddresses, net.ParseIP(san.Value))
		default:
			leaf.Enrolled.OtherNames = true
		}
	}
	leaf.Enrolled.OtherNames = leaf.Enrolled.OtherNames || !named
	v, err := s.ca.IssueEnrolled(ctx, tx, "scep:"+row.id, c, leaf)
	if err != nil {
		return err
	}
	row.state, row.certificate, row.version = stateIssued, c.ID, v.ID
	if p.Authorization == AuthIntune {
		row.report = reportPending
	}
	if _, err := tx.ExecContext(ctx, `UPDATE scep_requests SET state='issued',certificate_id=?1,version_id=?2,report_state=?3,
		material=CASE WHEN ?3='pending' THEN material END,updated_ms=?4 WHERE id=?5`, c.ID, v.ID, row.report, store.Ms(s.now()), row.id); err != nil {
		return err
	}
	if grant != "" {
		return s.ca.Approvals.RecordSCEPEnrollment(ctx, tx, grant, p.ID, row.id, c.ID)
	}
	return nil
}

// inventory returns the entry the certificate belongs to: that of the renewed
// certificate, the one this profile already keeps for the same identity, or a
// new one.
func (s *Server) inventory(ctx context.Context, tx *sql.Tx, p Profile, row record, certificate string) (store.Certificate, error) {
	c, found, err := s.existing(ctx, tx, p, row, certificate)
	if err != nil {
		return c, err
	}
	if found {
		return c, s.setKeyType(ctx, tx, &c, row)
	}
	return s.newInventory(ctx, tx, p, row)
}

func (s *Server) setKeyType(ctx context.Context, tx *sql.Tx, c *store.Certificate, row record) error {
	if c.KeyPolicy == row.keyType {
		return nil
	}
	c.KeyPolicy = row.keyType
	_, err := tx.ExecContext(ctx, "UPDATE certificates SET key_policy=? WHERE id=?", row.keyType, c.ID)
	return err
}

func (s *Server) existing(ctx context.Context, tx *sql.Tx, p Profile, row record, certificate string) (store.Certificate, bool, error) {
	if certificate == "" {
		err := tx.QueryRowContext(ctx, `SELECT q.certificate_id FROM scep_requests q JOIN certificates c ON c.id=q.certificate_id
			WHERE q.profile_id=? AND q.identity=? AND c.archived=0 ORDER BY q.created_ms DESC,q.rowid DESC LIMIT 1`, p.ID, store.JSONString(row.identity)).Scan(&certificate)
		if errors.Is(err, sql.ErrNoRows) {
			return store.Certificate{}, false, nil
		}
		if err != nil {
			return store.Certificate{}, false, err
		}
	}
	c, err := store.GetCertificate(ctx, tx, certificate)
	return c, err == nil, err
}

func (s *Server) newInventory(ctx context.Context, tx *sql.Tx, p Profile, row record) (store.Certificate, error) {
	id := store.NewID("cert")
	names := row.identity.names()
	c := store.Certificate{ID: id, Name: names[0] + " (" + id + ")", Names: names, CAProfileID: p.CAID, KeyPolicy: row.keyType,
		RenewBeforeDays: 30, Paused: true, Environment: p.Environment, Created: s.now(), Identity: row.identity.inventory()}
	if p.Issuer == issuerACME {
		// The public CA decides about the subject, so the entry does not claim one.
		c.DNSProfileIDs, c.Identity = p.DNSProfileIDs, nil
	}
	return c, store.CreateCertificate(ctx, tx, c)
}

// outcome is the answer for a recorded request.
func (s *Server) outcome(ctx context.Context, q store.Querier, row record) (reply, error) {
	switch row.state {
	case statePending, stateIssuing:
		return reply{status: wire.PENDING}, nil
	case stateDenied:
		return reply{}, refuse(wire.BadRequest, causeDenied)
	case stateRefused:
		return reply{}, refuse(wire.FailInfo(row.info), row.cause)
	}
	v, err := store.GetVersion(ctx, q, row.version)
	if errors.Is(err, store.ErrNotFound) { // expired and deleted by retention
		return reply{}, refuse(wire.BadCertID, causeUnknownRequest)
	}
	if err != nil {
		return reply{}, err
	}
	revoked, err := store.IsVersionRevoked(ctx, q, v.ID)
	if err != nil {
		return reply{}, err
	}
	if revoked {
		return reply{}, refuse(wire.BadRequest, causeRevoked)
	}
	switch row.report {
	case reportPending:
		return reply{status: wire.PENDING}, nil
	case reportFailed:
		return reply{}, refuse(wire.BadRequest, causeIntuneReport)
	}
	certs, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM + v.ChainPEM))
	return reply{status: wire.SUCCESS, certs: certs}, err
}

// poll answers CertPoll. The transaction belongs to whoever holds the key of
// the request or, for a renewal, of the certificate being renewed.
func (s *Server) poll(ctx context.Context, p Profile, m *message) (reply, error) {
	q := s.db()
	previous, _, err := s.signedBy(ctx, q, p, m.signer)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return reply{}, err
	}
	row, err := scanRecord(q.QueryRowContext(ctx, "SELECT "+recordColumns+` FROM scep_requests WHERE profile_id=?1 AND transaction_id=?2
		AND (key_hash=?3 OR (?4<>'' AND replaces=?4)) ORDER BY state='refused',created_ms DESC,rowid DESC LIMIT 1`,
		p.ID, m.transaction, digestOf(m.signer.RawSubjectPublicKeyInfo), previous.version))
	if errors.Is(err, store.ErrNotFound) {
		return reply{}, refuse(wire.BadCertID, causeUnknownRequest)
	}
	if err != nil {
		return reply{}, err
	}
	return s.outcome(ctx, q, row)
}

// getCert returns a certificate of this profile to the holder of its key.
func (s *Server) getCert(ctx context.Context, p Profile, m *message, plain []byte) (reply, error) {
	unknown := refuse(wire.BadCertID, causeUnknownRequest)
	var wanted struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	if rest, err := asn1.Unmarshal(plain, &wanted); err != nil || len(rest) != 0 || wanted.Serial == nil {
		return reply{}, unknown
	}
	row, err := scanRecord(s.db().QueryRowContext(ctx, "SELECT "+recordColumns+` FROM scep_requests WHERE profile_id=? AND key_hash=?
		AND version_id=(SELECT id FROM versions WHERE serial=? AND id=version_id)`, p.ID, digestOf(m.signer.RawSubjectPublicKeyInfo), wanted.Serial.Text(16)))
	if errors.Is(err, store.ErrNotFound) {
		return reply{}, unknown
	}
	if err != nil {
		return reply{}, err
	}
	r, err := s.outcome(ctx, s.db(), row)
	if err == nil && r.status == wire.SUCCESS && string(r.certs[0].RawIssuer) != string(wanted.Issuer.FullBytes) {
		return reply{}, unknown
	}
	return r, err
}

// recordRefusal keeps the history of a profile without letting an anonymous
// client fill the database: past the hourly limit only the aggregated audit
// row remains.
func (s *Server) recordRefusal(ctx context.Context, p Profile, m *message, r *request, no *refusal, source string) {
	if err := s.ca.Audit.Aggregate(ctx, audit.Event{Actor: "anonymous", Action: "scep.request_refused", ObjectType: "scep_profile", ObjectID: p.ID,
		Outcome: audit.OutcomeDenied, Detail: map[string]any{"source": source, "cause": no.cause}}); err != nil {
		s.opts.Log.Error("audit of a refused SCEP request failed", "error", err.Error())
	}
	if m.kind == wire.CertPoll || m.kind == wire.GetCert {
		return
	}
	row := record{hash: "", key: digestOf(m.signerKey()), identity: identity{Subject: []attribute{}}}
	if r != nil {
		row.hash, row.key, row.identity, row.keyType = r.hash, r.key, r.identity, r.keyType
	}
	kind := "19"
	if m.kind != wire.PKCSReq {
		kind = "17"
	}
	var csr []byte
	if no.report && r != nil {
		row.report, csr = reportPending, []byte(store.JSONString(material{CSR: r.csr.Raw}))
	}
	now := s.now()
	if err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,fail_info,cause,created_ms,updated_ms,report_state,material)
			SELECT ?1,?2,?3,?4,?5,?6,?7,?8,'refused',?9,?10,?11,?11,?14,?15
			WHERE (SELECT count(*) FROM scep_requests WHERE profile_id=?2 AND state='refused' AND created_ms>?12)<?13`,
			store.NewID("scr"), p.ID, m.transaction, kind, row.hash, row.key, store.JSONString(row.identity), row.keyType, string(no.info), no.cause,
			store.Ms(now), store.Ms(now.Add(-time.Hour)), refusalsHour, row.report, csr)
		return err
	}); err != nil {
		s.opts.Log.Error("a refused SCEP request was not recorded", "error", err.Error())
	}
}

func (m *message) signerKey() []byte {
	if m.signer == nil {
		return nil
	}
	return m.signer.RawSubjectPublicKeyInfo
}

// Request is one row of the enrollment history.
type Request struct {
	ID            string       `json:"id"`
	Transaction   string       `json:"transactionId"`
	Renewal       bool         `json:"renewal"`
	Names         []string     `json:"names"`
	Identity      pki.Identity `json:"identity"`
	KeyType       string       `json:"keyType"`
	KeyHash       string       `json:"keySha256"`
	State         string       `json:"state"`
	Cause         string       `json:"cause,omitempty"`
	Message       string       `json:"message,omitempty"`
	CertificateID string       `json:"certificateId,omitempty"`
	VersionID     string       `json:"versionId,omitempty"`
	NotAfter      *time.Time   `json:"notAfter,omitempty"`
	Revoked       bool         `json:"revoked"`
	DecidedBy     string       `json:"decidedBy,omitempty"`
	Report        string       `json:"report,omitempty"`
	CreatedAt     time.Time    `json:"createdAt"`
	UpdatedAt     time.Time    `json:"updatedAt"`
}

// Requests returns the newest requests of a profile. Waiting ones come first.
func (s *Server) Requests(ctx context.Context, profile string) ([]Request, error) {
	if _, err := s.profile(ctx, s.db(), profile); err != nil {
		return nil, err
	}
	rows, err := s.db().QueryContext(ctx, `SELECT q.id,q.transaction_id,q.message_type,q.identity,q.key_type,q.key_hash,q.state,q.cause,
		COALESCE(q.certificate_id,''),COALESCE(q.version_id,''),v.not_after_ms,
		COALESCE(EXISTS(SELECT 1 FROM issuing_ca_revocations WHERE version_id=v.id) OR EXISTS(SELECT 1 FROM acme_revocations WHERE state='revoked' AND fingerprint=v.fingerprint),0),
		q.decided_by,q.report_state,q.created_ms,q.updated_ms
		FROM scep_requests q LEFT JOIN versions v ON v.id=q.version_id WHERE q.profile_id=?
		ORDER BY q.state='pending' DESC,q.created_ms DESC,q.rowid DESC LIMIT 500`, profile)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Request{}
	for rows.Next() {
		var r Request
		var kind, raw string
		var end sql.NullInt64
		var created, updated int64
		if err := rows.Scan(&r.ID, &r.Transaction, &kind, &raw, &r.KeyType, &r.KeyHash, &r.State, &r.Cause, &r.CertificateID, &r.VersionID, &end,
			&r.Revoked, &r.DecidedBy, &r.Report, &created, &updated); err != nil {
			return nil, err
		}
		var who identity
		if err := json.Unmarshal([]byte(raw), &who); err != nil {
			return nil, err
		}
		r.Names = slices.DeleteFunc(who.names(), func(n string) bool { return n == "" })
		r.Identity, r.Renewal, r.Message = *who.inventory(), kind == "17", causeText(r.Cause)
		if r.Identity.SANs == nil {
			r.Identity.SANs = []pki.SAN{}
		}
		r.CreatedAt, r.UpdatedAt = store.T(created), store.T(updated)
		if end.Valid {
			at := store.T(end.Int64)
			r.NotAfter = &at
		} else if r.State == stateIssued {
			r.State, r.VersionID = stateDeleted, ""
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Approve issues a waiting request. A denied one can still be approved, because
// a device with a fixed key repeats the same request.
func (s *Server) Approve(ctx context.Context, actor, profile, id string) error {
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, row, err := s.waiting(ctx, tx, profile, id)
		if err != nil || row.state == stateIssued {
			return err
		}
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		if !p.Enabled {
			return conflict("this SCEP profile is switched off")
		}
		grant, err := s.admit(ctx, tx, p)
		if err != nil {
			return err
		}
		if err := s.checkRevoked(ctx, tx, p.ID, row.key, ""); err != nil {
			return err
		}
		// The profile may have changed since the request arrived.
		if err := p.allow(&request{identity: row.identity, keyType: row.keyType}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='issuing',decided_by=?,cause='',fail_info='' WHERE id=?", actor, id); err != nil {
			return err
		}
		if err := s.issue(ctx, tx, p, &row, "", grant); err != nil {
			return err
		}
		return s.event(ctx, tx, actor, "scep.request_approved", profile, map[string]any{"request": id, "certificate": row.certificate})
	})
	var no *refusal
	if errors.As(err, &no) {
		return conflict(causeText(no.cause))
	}
	if errors.Is(err, issuingca.ErrCSRPolicy) {
		return conflict(causeText(causeIssuer))
	}
	return err
}

func (s *Server) Deny(ctx context.Context, actor, profile, id string) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		_, row, err := s.waiting(ctx, tx, profile, id)
		if err != nil {
			return err
		}
		if row.state == stateIssued {
			return conflict("this request was already approved")
		}
		if row.state == stateDenied {
			return nil
		}
		if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET state='denied',fail_info=?,cause=?,decided_by=?,updated_ms=? WHERE id=?",
			string(wire.BadRequest), causeDenied, actor, store.Ms(s.now()), id); err != nil {
			return err
		}
		return s.event(ctx, tx, actor, "scep.request_denied", profile, map[string]any{"request": id})
	})
}

func (s *Server) waiting(ctx context.Context, tx *sql.Tx, profile, id string) (Profile, record, error) {
	p, err := s.profile(ctx, tx, profile)
	if err != nil {
		return p, record{}, err
	}
	row, err := scanRecord(tx.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE id=? AND profile_id=?", id, profile))
	if err != nil {
		return p, row, err
	}
	if row.state == stateRefused || row.state == stateIssuing || (row.state == stateDenied && len(row.material) == 0) {
		return p, row, conflict("this request is not waiting for a decision")
	}
	return p, row, nil
}
