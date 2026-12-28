package scep

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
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
	challengeHash, signerHash                                    string // only to write
	// signedMark is the hash of the mark that a certificate without a list of
	// devices was signed under, and released says that a device got it.
	signedMark string
	released   bool
}

const recordColumns = `id,profile_id,transaction_id,message_type,request_hash,key_hash,replaces,key_type,identity,material,state,fail_info,cause,COALESCE(certificate_id,''),COALESCE(version_id,''),job_id,report_state,signed_mark,released_ms IS NOT NULL`

func scanRecord(row interface{ Scan(...any) error }) (record, error) {
	var r record
	var who string
	err := row.Scan(&r.id, &r.profile, &r.transaction, &r.kind, &r.hash, &r.key, &r.replaces, &r.keyType, &who, &r.material, &r.state, &r.info, &r.cause, &r.certificate, &r.version, &r.job, &r.report, &r.signedMark, &r.released)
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
	// Intune is the tenant whose Intune confirmed this very request.
	Intune string `json:"intune,omitempty"`
}

// operate answers one PKI message. An error other than the named ones is an
// internal failure without an outcome: the client repeats the message.
func (s *Server) operate(ctx context.Context, p Profile, raw []byte, source string, t *turn, arrived time.Time) ([]byte, error) {
	credentials, err := s.credentials(ctx, s.db(), p)
	if err != nil {
		return nil, err
	}
	m, err := parseMessage(raw)
	if m == nil {
		return nil, errUnreadable
	}
	m.turn, m.arrived = t, arrived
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
	ra := credentials[0]
	if m.ra != nil {
		ra = *m.ra
	}
	data, err := m.answer(ra, r)
	if err == nil && (r.status == wire.SUCCESS || r.status == wire.PENDING && r.renewal) {
		s.Attempts.clear(source, p.Protocol, p.ID)
	}
	return data, err
}

func (s *Server) dispatch(ctx context.Context, p Profile, m *message, credentials []raCredential) (reply, *request, error) {
	switch m.kind {
	case wire.PKCSReq, wire.RenewalReq, wire.UpdateReq, wire.CertPoll, wire.GetCert:
	default:
		return reply{}, nil, refuse(wire.BadRequest, causeOperation)
	}
	plain, err := m.open(credentials, p.Allow3DES)
	if err != nil {
		return reply{}, nil, err
	}
	if p.ordered() {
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
	req, err := parseCSR(plain, false)
	if err != nil {
		return reply{}, nil, err
	}
	if p.deviceIdentity() {
		p.unmark(req)
	}
	if p.unconnected() { // like a refused sign-in, the device repeats the request later
		return reply{}, req, &refusal{info: wire.BadRequest, cause: causeIntuneConnect, retry: true}
	}
	enroll := func() (reply, error) { return s.decide(ctx, p, m, req) }
	r, err := enroll()
	if p.Authorization == AuthIntune {
		r, err = s.withIntune(ctx, p, m, req, r, err, enroll)
	}
	if err == nil && r.status == wire.PENDING {
		r, err = s.awaitOrder(ctx, p, m, r, m.arrived)
	}
	return r, req, err
}

// decide runs one enrollment in a transaction of its own.
func (s *Server) decide(ctx context.Context, p Profile, m *message, req *request) (r reply, err error) {
	err = s.txKeeping(ctx, func(tx *sql.Tx) error {
		r, err = s.enroll(ctx, tx, p, m, req)
		return err
	})
	if errors.Is(err, issuingca.ErrCSRPolicy) {
		err = refuse(wire.BadRequest, causeIssuer)
	}
	return r, err
}

// txKeeping is a transaction that can sign. A refusal that it recorded, together
// with the certificate that was signed, is committed with it.
func (s *Server) txKeeping(ctx context.Context, work func(*sql.Tx) error) error {
	var kept error
	err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		err := work(tx)
		if no := (*refusal)(nil); errors.As(err, &no) && no.kept {
			kept, err = err, nil
		}
		return err
	})
	if err == nil {
		err = kept
	}
	return err
}

// signedBy finds the certificate of this profile that signed the message. The
// CMS signature, or with EST the TLS handshake, has already proven possession of
// its key.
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
	if r.validated && p.Intune != nil && !seen.sameTenant(p.Settings) {
		return reply{}, &refusal{info: wire.BadRequest, cause: causeIntuneConnect, retry: true}
	}
	// What Intune validated has to be what signs. This transaction ends after the signature.
	if r.validated && p.deviceIdentity() && !p.unchangedSince(seen) {
		return reply{}, &refusal{info: wire.BadRequest, cause: causeDeviceID + ":changed", retry: true}
	}
	// An EST device without a certificate has no signer. Its secret comes with
	// the login.
	var previous record
	var previousEnd time.Time
	renewal := false
	if m.signer != nil {
		previous, previousEnd, err = s.signedBy(ctx, tx, p, m.signer)
		renewal = err == nil
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return reply{}, err
		}
	}
	if !renewal {
		if m.kind != wire.PKCSReq {
			return reply{}, refuse(wire.BadCertID, causeUnknownSigner)
		}
	}
	if err := s.checkRevoked(ctx, tx, p.ID, r.key, previous.key); err != nil {
		return reply{}, err
	}

	a := attempt{previous: previous, previousEnd: previousEnd, allowed: p.allow(r)} // allow completes the identity
	if a.unused, a.unseen, err = s.newChallenge(ctx, tx, p, r); err != nil {
		return reply{}, err
	}
	if renewal {
		// A device can sign with the certificate it has and still enroll anew.
		// Whoever created a challenge for it decided that.
		anew := a.unused && p.Authorization == AuthOneTime
		if anew {
			// A challenge whose only order was refused can lie in the device for
			// years. Once it is of no use, the device may still renew.
			answer, err := s.attempt(ctx, tx, p, m, r, a)
			var no *refusal
			if !errors.As(err, &no) || no.cause != causeChallengeUsed {
				return answer, err
			}
			anew, a.unused, a.unseen = false, false, false
		} else {
			if anew, err = s.enrolledAnew(ctx, tx, p, r, previous); err != nil {
				return reply{}, err
			}
		}
		if !anew {
			a.renewal = true
			answer, err := s.attempt(ctx, tx, p, m, r, a)
			var no *refusal
			if !errors.As(err, &no) {
				answer.renewal = err == nil
				return answer, err
			}
			if no.kept { // something was signed, so this was the only try
				return reply{}, err
			}
			ok, e := s.mayEnrollAnew(ctx, tx, p, r)
			if e != nil {
				return reply{}, e
			}
			if !ok {
				return reply{}, err
			}
			a.renewal = false
		}
	}
	return s.attempt(ctx, tx, p, m, r, a)
}

// attempt is one way to read a request: as the renewal of the certificate that
// signed it, or as a new enrollment.
type attempt struct {
	renewal     bool
	previous    record // what produced the certificate that signed the message
	previousEnd time.Time
	allowed     error
	// unused says that the challenge has not led to a certificate or an open
	// request yet, unseen that no order was placed for it either.
	unused, unseen bool
}

func (s *Server) attempt(ctx context.Context, tx *sql.Tx, p Profile, m *message, r *request, a attempt) (reply, error) {
	previous, renewal := a.previous, a.renewal
	replaces := previous.version // a new enrollment keeps it too, so that the signer can poll
	// The CSR has a signature of its own, made with the key it names. A device may
	// sign the message with another one (RFC 8894, section 2.3), as Windows does.
	signer := ""
	if hash := digestOf(m.signerKey()); !renewal && m.signer != nil && hash != r.key {
		signer = hash
	}
	known, err := s.known(ctx, tx, p, m.transaction, r, renewal, replaces)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return reply{}, err
	}
	if err == nil {
		if known.key != r.key {
			return reply{}, refuse(wire.BadRequest, causeTransaction)
		}
		rows := []record{known}
		if !renewal {
			// The same key can have a newer request for these names, and one for
			// other names that is still open.
			same, err := s.withKey(ctx, tx, p, r)
			if err != nil {
				return reply{}, err
			}
			if i := slices.IndexFunc(same, func(o record) bool { return o.identity.equal(r.identity) }); i >= 0 {
				rows = append(rows, same[i])
			}
			if replaces = same[0].version; same[0].state != stateIssued {
				rows = append(rows, same[0])
			}
		}
		for _, row := range rows {
			answers, err := s.answers(ctx, tx, row, r, a.unused)
			if err != nil {
				return reply{}, err
			}
			if !answers {
				continue
			}
			if p.Protocol == ProtocolEST && !renewal {
				if err := s.checkCollector(ctx, tx, p, row, r); err != nil {
					return reply{}, err
				}
			}
			if err := row.waitsFor(r, renewal); err != nil {
				return reply{}, err
			}
			out, err := s.handOut(ctx, tx, row)
			// Whoever repeats the request signs with the key it has now, and polls
			// with that one.
			if err == nil && out.status == wire.PENDING && signer != "" {
				_, err = tx.ExecContext(ctx, "UPDATE scep_requests SET signer_hash=? WHERE id=?", signer, row.id)
			}
			return out, err
		}
		// The same key asks again after its certificate expired, for other names or
		// with a new challenge. That is a new enrollment and needs an authorization.
		if renewal {
			if !known.identity.equal(r.identity) {
				return reply{}, refuse(wire.BadRequest, causeRenewalName)
			}
			return reply{}, refuse(wire.BadRequest, causeReplaced)
		}
	}

	if err := s.requireWork(ctx, tx); err != nil {
		return reply{}, err
	}
	// A hold prevents new orders, never collection of a prior acceptance.
	if err := withheldOrder(ctx, tx, p, r.identity); err != nil {
		return reply{}, err
	}
	if err := s.finalOrder(ctx, tx, p, r); err != nil {
		return reply{}, err
	}
	if p.stopped != 0 && p.deviceIdentity() {
		return reply{}, refuse(wire.BadRequest, causeDeviceID+":stopped")
	}
	if p.stopped != 0 {
		return reply{}, refuse(wire.BadRequest, causeStopped)
	}
	grant, err := s.admit(ctx, tx, p)
	if err != nil {
		return reply{}, err
	}
	row := record{id: store.NewID("scr"), profile: p.ID, transaction: m.transaction, kind: "19", hash: r.hash, key: r.key,
		replaces: replaces, keyType: r.keyType, identity: r.identity, state: stateIssuing, signerHash: signer}
	failed, err := s.failedOrder(ctx, tx, p, r.identity, previous.version)
	if err != nil {
		return reply{}, err
	}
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
		case !s.now().Before(a.previousEnd):
			return reply{}, refuse(wire.BadCertID, causeExpired)
		case replaced != nil:
			return reply{}, replaced
		case s.now().Before(a.previousEnd.Add(-time.Duration(p.RenewalDays) * 24 * time.Hour)):
			// The device shows only badTime, as for a wrong clock. The history names the day.
			opens := a.previousEnd.Add(-time.Duration(p.RenewalDays) * 24 * time.Hour)
			return reply{}, refuse(wire.BadTime, causeTooEarly+":"+opens.UTC().Format(time.RFC3339))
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
			if challenge, err = s.resumeOrder(ctx, tx, failed, r); err == nil && challenge == "" {
				challenge, err = s.useChallenge(ctx, tx, p.ID, r.secret, r.identity)
			}
			if err != nil {
				return reply{}, err
			}
			if failed != nil && challenge != failed.challenge {
				failed = nil // somebody created another secret for this device
			}
		case AuthManual:
			failed = nil // somebody decides about each request
			if p.Pending >= maxPending {
				return reply{}, refuse(wire.BadRequest, causeQueue)
			}
			row.state = statePending
		case AuthIntune: // asked below, once everything else is in order
		default:
			return reply{}, refuse(wire.BadRequest, causeChallenge)
		}
	}
	if p.Authorization == AuthIntune {
		if row.challengeHash = digestOf([]byte(r.challenge)); a.unseen {
			failed = nil // Intune is asked below whether it created this one
		}
	}
	if a.allowed != nil {
		return reply{}, a.allowed
	}
	if p.ordered() {
		if err := s.checkForwarded(ctx, tx, p, r, challenge); err != nil {
			return reply{}, err
		}
	}
	if failed != nil && s.now().Before(failed.next) {
		return reply{}, &refusal{info: wire.BadRequest, cause: failed.cause, wait: failed.next.Sub(s.now()), recorded: true}
	}
	// An order counts even if the CA refused it.
	var recent int
	if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM scep_requests WHERE profile_id=? AND (state<>'refused' OR job_id<>'') AND created_ms>?",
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
	if p.ordered() {
		stored = material{}
	}
	if p.ordered() || p.Authorization == AuthIntune {
		stored.CSR = r.csr.Raw
	}
	// The tests prove the check for errValidate above: no Intune request comes this
	// far without a yes. Asking again here only guards against a later mistake.
	if r.validated && p.Authorization == AuthIntune && p.Intune != nil {
		stored.Intune = p.Intune.TenantID // enroll has compared it with the one that was asked
	}
	row.material = []byte(store.JSONString(stored))
	now := store.Ms(s.now())
	if _, err := tx.ExecContext(ctx, `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,replaces,identity,key_type,material,state,challenge_id,challenge_hash,signer_hash,created_ms,updated_ms)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,NULLIF(?,''),?,?,?,?)`, row.id, p.ID, row.transaction, row.kind, row.hash, row.key, row.replaces, store.JSONString(row.identity),
		row.keyType, row.material, row.state, challenge, row.challengeHash, row.signerHash, now, now); err != nil {
		return reply{}, err
	}
	if row.state == statePending {
		return reply{status: wire.PENDING}, s.event(ctx, tx, p.actor(), "scep.request_waiting", p.ID, map[string]any{"request": row.id, "names": row.identity.names()})
	}
	certificate := ""
	if renewal {
		certificate = previous.certificate
	}
	if err := s.issue(ctx, tx, p, &row, certificate, grant); err != nil {
		return reply{}, err
	}
	return s.handOut(ctx, tx, row)
}

// newChallenge says whether the challenge of a request is a new one. A request
// that repeats an older one with the challenge it had is a repetition, and gets
// what the older one got.
func (s *Server) newChallenge(ctx context.Context, q store.Querier, p Profile, r *request) (unused, unseen bool, err error) {
	if r.secret == "" {
		return false, false, nil
	}
	var open bool
	var row *sql.Row
	switch p.Authorization {
	case AuthOneTime:
		_, _, err := s.openChallenge(ctx, q, p.ID, r.secret, r.identity)
		var no *refusal
		if err != nil && !errors.As(err, &no) {
			return false, false, err
		}
		digest := sha256.Sum256([]byte(r.secret))
		open, row = err == nil, q.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(q.state='refused'),0) FROM scep_requests q JOIN scep_challenges c ON c.id=q.challenge_id
			WHERE q.profile_id=? AND q.key_hash=? AND c.digest=?`, p.ID, r.key, digest[:])
	case AuthIntune:
		// Intune alone knows whether it created the challenge. The hash of the
		// request also finds those from before the challenge was kept.
		open, row = true, q.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(state='refused'),0) FROM scep_requests
			WHERE profile_id=?1 AND (request_hash=?2 OR challenge_hash=?3) AND (state<>'refused' OR job_id<>'')`, p.ID, r.hash, digestOf([]byte(r.challenge)))
	default:
		return false, false, nil
	}
	var all, refused int
	if err := row.Scan(&all, &refused); err != nil {
		return false, false, err
	}
	return all == refused && (open || all > 0), all == 0, nil
}

// enrolledAnew says whether this very request already counted as a new
// enrollment after the certificate that signed it.
func (s *Server) enrolledAnew(ctx context.Context, q store.Querier, p Profile, r *request, previous record) (known bool, err error) {
	if r.challenge == "" {
		return false, nil
	}
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_requests WHERE profile_id=? AND request_hash=? AND message_type='19' AND state<>'refused'
		AND rowid>(SELECT rowid FROM scep_requests WHERE id=?))`, p.ID, r.hash, previous.id).Scan(&known)
	return known, err
}

// mayEnrollAnew says whether a request that is no renewal carries what a new
// device needs. The holder of the challenge could as well sign with a key of its
// own, so refusing the request would only stop honest devices.
func (s *Server) mayEnrollAnew(ctx context.Context, q store.Querier, p Profile, r *request) (bool, error) {
	switch p.Authorization {
	case AuthStatic:
		return s.checkStatic(ctx, q, p.ID, r.challenge)
	case AuthIntune: // Intune is asked before anything is issued
		return r.challenge != "", nil
	}
	return false, nil
}

// answers says whether the outcome of row is the answer to r: while row is
// undecided, and as long as its certificate is valid and has the same names. A
// new challenge asks for another certificate.
func (s *Server) answers(ctx context.Context, q store.Querier, row record, r *request, unused bool) (bool, error) {
	if row.state != stateIssued {
		return true, nil
	}
	if unused || !row.identity.equal(r.identity) {
		return false, nil
	}
	v, err := store.GetVersion(ctx, q, row.version)
	if errors.Is(err, store.ErrNotFound) { // retention deletes only expired versions
		return false, nil
	}
	if err != nil || !s.now().Before(v.NotAfter) {
		return false, err
	}
	revoked, err := store.IsVersionRevoked(ctx, q, v.ID)
	return !revoked, err
}

// checkForwarded keeps a challenge that still authorizes something out of the
// CSR another CA receives. used is the one-time challenge this request spent.
func (s *Server) checkForwarded(ctx context.Context, q store.Querier, p Profile, r *request, used string) error {
	if p.Issuer == issuerADCS {
		if err := p.checkContent(r.csr); err != nil {
			return err
		}
	}
	sent := r.challenge
	// With EST the field only holds the value that binds it to a connection.
	if sent == "" || used != "" || p.Authorization == AuthIntune || p.Protocol == ProtocolEST {
		return nil
	}
	if p.Authorization == AuthOneTime { // a renewal
		if live, err := s.liveChallenge(ctx, q, sent); err != nil || !live {
			return err
		}
	}
	return refuse(wire.BadRequest, causeChallengeUnused)
}

// revocations are those of the version v: 2 for a certain one, 1 for one whose
// outcome at a public CA is not known yet. Those at an AD CS CA are recorded by
// an administrator.
const revocations = `(SELECT 2 AS level,reason_code AS reason FROM issuing_ca_revocations WHERE version_id=v.id
	UNION ALL SELECT CASE state WHEN 'revoked' THEN 2 ELSE 1 END,reason FROM acme_revocations WHERE state IN ('unknown','revoked') AND fingerprint=v.fingerprint
	UNION ALL SELECT 2,0 FROM adcs_requests WHERE job_id=v.order_id AND revoked_ms IS NOT NULL)`

func refuseRevoked(level int) error {
	switch level {
	case 0:
		return nil
	case 1:
		return refuse(wire.BadRequest, causeRevocationOpen)
	}
	return refuse(wire.BadRequest, causeRevoked)
}

// checkRevoked refuses keys that belong to a revoked certificate of the
// profile, and those reported as leaked at any certificate. Such a key is never
// certified again and authorizes nothing. The reason superseded (4) says nothing
// against the key: the device went on to its next certificate, and many devices
// keep the key for it.
func (s *Server) checkRevoked(ctx context.Context, q store.Querier, profile, key, signer string) error {
	var level int
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(max((SELECT max(level) FROM `+revocations+` WHERE reason<>4)),0) FROM scep_requests q JOIN versions v ON v.id=q.version_id
		WHERE q.profile_id=?1 AND (q.key_hash=?2 OR (?3<>'' AND q.key_hash=?3))`, profile, key, signer).Scan(&level); err != nil {
		return err
	}
	for _, k := range []string{key, signer} {
		if leaked, err := store.KeyLeaked(ctx, q, k); err != nil {
			return err
		} else if leaked {
			return refuse(wire.BadRequest, causeKeyLeaked)
		}
	}
	// A withheld request has no version_id. Only key compromise on its
	// returned certificate condemns the key. Compare the signed leaf since
	// the CA may have returned a different key from the one requested.
	rows, err := q.QueryContext(ctx, `SELECT v.leaf_pem,a.state FROM acme_revocations a
		JOIN versions v ON v.fingerprint=a.fingerprint JOIN acme_orders o ON o.id=v.order_id
		JOIN scep_requests r ON r.job_id=o.job_id AND r.certificate_id=v.certificate_id
		WHERE r.profile_id=?1 AND r.state='refused' AND a.reason=1 AND a.state IN ('unknown','revoked')
		AND (r.key_hash IN (?2,?3) OR r.cause IN ('acme_certificate:key','acme_certificate:request'))
		UNION ALL SELECT v.leaf_pem,'revoked' FROM scep_requests r JOIN versions v ON v.certificate_id=r.certificate_id AND v.order_id='scep:'||r.id
		JOIN issuing_ca_revocations i ON i.version_id=v.id
		WHERE r.profile_id=?1 AND r.state='refused' AND i.reason_code=1 AND (r.key_hash IN (?2,?3) OR r.cause='`+withheldDevice+`key')`, profile, key, signer)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var pem, state string
		if err := rows.Scan(&pem, &state); err != nil {
			return err
		}
		k, err := store.LeafKey(pem)
		if err != nil {
			return err
		}
		if k == key || k == signer {
			if state == "revoked" {
				return refuseRevoked(2)
			}
			level = max(level, 1)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return refuseRevoked(level)
}

// checkSuccessors refuses to renew a certificate that no longer authorizes
// anything. It authorizes one renewal only. Otherwise whoever holds an old key
// could order any number of certificates. A certificate obtained with one that
// was revoked later does not renew, because whoever held the revoked key may
// have ordered it. Neither does one that is older than a revoked certificate of
// the same identity. Several devices may share their names, so a newer valid
// certificate alone ends nothing. With Intune every renewal has a challenge of
// its own instead, so there only the certificate itself counts.
func (s *Server) checkSuccessors(ctx context.Context, q store.Querier, p Profile, previous record) error {
	intune := p.Authorization == AuthIntune
	var renewed bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_requests WHERE profile_id=? AND replaces=? AND message_type='17' AND state<>'refused')`,
		p.ID, previous.version).Scan(&renewed); err != nil {
		return err
	}
	if renewed && !intune {
		return refuse(wire.BadRequest, causeReplaced)
	}
	// Superseded (4) stops only the certificate itself.
	if err := s.checkLine(ctx, q, p, previous.version, true); err != nil || intune {
		return err
	}
	var level int
	// The order of the versions counts, because a request can wait for a person
	// or for a public CA.
	rows, err := q.QueryContext(ctx, `SELECT q.identity,COALESCE((SELECT max(level) FROM `+revocations+` WHERE reason<>4),0) FROM versions v JOIN scep_requests q ON q.version_id=v.id
		WHERE q.profile_id=? AND v.rowid>(SELECT rowid FROM versions WHERE id=?)`, p.ID, previous.version)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		var who identity
		var one int
		if err := rows.Scan(&raw, &one); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &who); err != nil {
			return err
		}
		if who.equal(previous.identity) {
			level = max(level, one)
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	return refuseRevoked(level)
}

// checkLine refuses if a certificate or one of those it was renewed from, back
// to the first enrollment, counts as revoked. Superseded (4) says nothing
// against the line, only that the device went on. It counts for the certificate
// itself if superseded is set. With Intune the line has one member, because
// every renewal has a challenge of its own.
func (s *Server) checkLine(ctx context.Context, q store.Querier, p Profile, version string, superseded bool) error {
	var level int
	if err := q.QueryRowContext(ctx, `WITH RECURSIVE line(version) AS (SELECT ?2 UNION
			SELECT q.replaces FROM line JOIN scep_requests q ON q.version_id=line.version WHERE q.profile_id=?1 AND q.message_type='17' AND NOT ?3)
		SELECT COALESCE(max((SELECT max(level) FROM `+revocations+` WHERE reason<>4 OR (?4 AND v.id=?2))),0) FROM line JOIN versions v ON v.id=line.version`,
		p.ID, version, p.Authorization == AuthIntune, superseded).Scan(&level); err != nil {
		return err
	}
	return refuseRevoked(level)
}

// known finds the request a repeated message belongs to. For a renewal that is
// the request that follows the certificate which signed the message; the one
// that produced this certificate is its predecessor, not a repetition. A device
// that lost the answer may also ask for the same new key in a new message. One
// key can have requests for several names, so the identical request comes first,
// then one for the same names, then the newest.
func (s *Server) known(ctx context.Context, q store.Querier, p Profile, transaction string, r *request, renewal bool, replaces string) (record, error) {
	match, args := "transaction_id=? OR request_hash=?", []any{p.ID, r.hash, digestOf([]byte(r.challenge)), transaction, r.hash}
	if renewal && p.Authorization != AuthIntune {
		match, args = match+" OR key_hash=?", append(args, r.key)
	}
	where, kind := " AND ("+match+")", "19"
	if renewal {
		kind = "17"
		where, args = where+" AND replaces=? AND message_type='17'", append(args, replaces)
	}
	return scanRecord(q.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE profile_id=? AND "+notOver+
		where+" ORDER BY request_hash=? AND message_type=? DESC,identity=? DESC,created_ms DESC,rowid DESC LIMIT 1",
		append(args, r.hash, kind, store.JSONString(r.identity))...))
}

// notOver leaves out refused requests. A withheld certificate is still the
// answer to its own request, see withholdDeviceLeaf, also when the device signs
// that one again. Its parameters are the hashes of the request and its challenge.
const notOver = "(state<>'refused' OR cause LIKE '" + withheldDevice + "%' AND (request_hash=? OR challenge_hash=?))"

// withKey lists the requests for the key of r, the newest first, whatever names they had.
func (s *Server) withKey(ctx context.Context, q store.Querier, p Profile, r *request) ([]record, error) {
	rows, err := q.QueryContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE profile_id=? AND "+notOver+" AND key_hash=? ORDER BY created_ms DESC,rowid DESC",
		p.ID, r.hash, digestOf([]byte(r.challenge)), r.key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []record
	for rows.Next() {
		row, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// waitsFor refuses a request for other names than the open one with the same
// key. The device would otherwise wait for a certificate it did not ask for.
func (row record) waitsFor(r *request, renewal bool) error {
	switch {
	case (row.state != statePending && row.state != stateIssuing) || row.identity.equal(r.identity):
		return nil
	case renewal:
		return refuse(wire.BadRequest, causeRenewalName)
	default:
		return refuse(wire.BadRequest, causeOpenName)
	}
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
	scope, err := s.grantScope(ctx, q, p)
	if err != nil {
		return "", err
	}
	err = s.ca.Approvals.CheckSCEPEnrollment(ctx, q, p.GrantID, scope)
	if errors.Is(err, approval.ErrUnavailable) || errors.Is(err, store.ErrNotFound) {
		return "", refuse(wire.BadRequest, causeGrant)
	}
	return p.GrantID, err
}

// issue signs for row in the caller's transaction and links the inventory. The
// request ID is the idempotency key of the CA.
func (s *Server) issue(ctx context.Context, tx *sql.Tx, p Profile, row *record, certificate, grant string) error {
	if err := p.checkConfirmed(row.material); err != nil {
		return err
	}
	var stored material
	if err := json.Unmarshal(row.material, &stored); err != nil {
		return err
	}
	// A manual request can still be waiting when its profile joins Intune.
	// Only the tenant that confirmed this request gets its result.
	if p.Authorization == AuthIntune && p.Intune != nil && stored.Intune != "" && stored.Intune == p.Intune.TenantID {
		row.report = reportPending
	}
	if p.ordered() && !p.deviceIdentity() {
		return s.order(ctx, tx, p, row, stored.CSR, certificate, grant)
	}
	var built []byte
	if p.deviceIdentity() {
		var err error
		if built, err = s.checkDeviceIssue(ctx, tx, p, *row, stored); err != nil {
			return err
		}
	}
	public, err := x509.ParsePKIXPublicKey(stored.PublicKey)
	if err != nil {
		return err
	}
	c, err := s.inventory(ctx, tx, p, *row, certificate)
	if err != nil {
		return err
	}
	leaf := p.leaf(row.identity)
	leaf.Request, leaf.Actor, leaf.RequestID, leaf.ApprovalID = &x509.CertificateRequest{PublicKey: public}, p.actor(), row.id, grant
	leaf.Enrolled.RawSubject, leaf.Enrolled.SAN = stored.Subject, stored.SAN
	if p.deviceIdentity() {
		leaf.Enrolled.RawSubject, leaf.Enrolled.SAN = built, nil
	}
	if p.deviceIdentity() {
		// The CA reports the new version before the check below. With the link to
		// its request, the version is unreleased until the check accepts it.
		if _, err := tx.ExecContext(ctx, "UPDATE scep_requests SET certificate_id=? WHERE id=?", c.ID, row.id); err != nil {
			return err
		}
	}
	v, err := s.ca.IssueEnrolled(ctx, tx, "scep:"+row.id, c, leaf)
	if err != nil {
		return err
	}
	if p.deviceIdentity() {
		signed, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
		if err != nil || len(signed) == 0 {
			return errors.Join(errors.New("the signed certificate cannot be read"), err)
		}
		if reason := s.deviceLeafCheck(signed[0], row.key, built); reason != "" {
			row.certificate = c.ID
			if err := s.withholdDeviceLeaf(ctx, tx, p, row, stored.CSR, reason); err != nil {
				return err
			}
			return &refusal{info: wire.BadRequest, cause: row.cause, kept: true, recorded: true}
		}
	}
	row.state, row.certificate, row.version = stateIssued, c.ID, v.ID
	if p.WithoutList {
		row.signedMark = digestOf([]byte(p.proven.mark))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE scep_requests SET state='issued',certificate_id=?1,version_id=?2,report_state=?3,
		material=CASE WHEN ?3='pending' THEN material END,updated_ms=?4,signed_mark=?6 WHERE id=?5`, c.ID, v.ID, row.report, store.Ms(s.now()), row.id, row.signedMark); err != nil {
		return err
	}
	if p.deviceIdentity() {
		// Only now can the renewal of the certificate be announced.
		if err := s.event(ctx, tx, "system", p.Protocol+".request_issued", p.ID, map[string]any{"request": row.id, "certificate": c.ID, "version": v.ID}); err != nil {
			return err
		}
	}
	if grant != "" {
		return s.ca.Approvals.RecordSCEPEnrollment(ctx, tx, p.actor(), grant, p.ID, row.id, c.ID)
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

// handOut is the outcome of a recorded request, for the device. Before a
// certificate leaves for the first time, the decision has to hold still.
func (s *Server) handOut(ctx context.Context, tx *sql.Tx, row record) (reply, error) {
	out, err := s.outcome(ctx, tx, row)
	if err != nil || out.status != wire.SUCCESS || !row.guarded() {
		return out, err
	}
	waits, err := s.recheck(ctx, tx, &row)
	switch {
	case err != nil:
		return reply{}, err
	case waits:
		return reply{status: wire.PENDING}, nil
	case row.state == stateRefused:
		return reply{}, &refusal{info: wire.BadRequest, cause: row.cause, kept: true, recorded: true}
	}
	_, err = tx.ExecContext(ctx, "UPDATE scep_requests SET released_ms=? WHERE id=?", store.Ms(s.now()), row.id)
	return out, err
}

// collected is handOut for a certificate that a device comes back for. seen is
// what the caller read outside of a transaction.
func (s *Server) collected(ctx context.Context, row record, seen reply) (out reply, err error) {
	if seen.status != wire.SUCCESS || !row.guarded() {
		return seen, nil
	}
	err = s.txKeeping(ctx, func(tx *sql.Tx) error {
		if row, err = scanRecord(tx.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE id=?", row.id)); err != nil {
			return err
		}
		out, err = s.handOut(ctx, tx, row)
		return err
	})
	return out, err
}

// outcome is what became of a recorded request.
func (s *Server) outcome(ctx context.Context, q store.Querier, row record) (reply, error) {
	switch row.state {
	case statePending, stateIssuing:
		return reply{status: wire.PENDING}, nil
	case stateDenied:
		return reply{}, refuse(wire.BadRequest, causeDenied)
	case stateRefused:
		// The history and Intune already have a withheld certificate.
		return reply{}, &refusal{info: wire.FailInfo(row.info), cause: row.cause, recorded: strings.HasPrefix(row.cause, withheldDevice)}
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
	if err := s.checkPredecessors(ctx, q, row); err != nil {
		return reply{}, err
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

// checkPredecessors keeps the certificate of a renewal from the device once one
// that it goes back to counts as revoked: whoever held that key may have
// ordered it. A renewal can wait for days, for a person or for another CA.
func (s *Server) checkPredecessors(ctx context.Context, q store.Querier, row record) error {
	if row.kind != "17" {
		return nil
	}
	p, err := s.profile(ctx, q, row.profile)
	if err != nil {
		return err
	}
	return s.checkLine(ctx, q, p, row.replaces, false)
}

// asked finds the request that a CertPoll with this message asks about, and when
// it was made. The transaction belongs to whoever holds the key of
// the request, or the key or the certificate that signed it. A request that ended without
// a certificate, at the public CA or because nobody decided, has that as its
// outcome. One that was refused at once is no request to ask about, so an older
// one of the same transaction still answers.
func (s *Server) asked(ctx context.Context, p Profile, m *message) (record, time.Time, error) {
	q := s.db()
	previous, _, err := s.signedBy(ctx, q, p, m.signer)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return record{}, time.Time{}, err
	}
	var created int64
	row, err := scanRecord(scanWith{q.QueryRowContext(ctx, "SELECT "+recordColumns+`,created_ms FROM scep_requests WHERE profile_id=?1 AND transaction_id=?2
		AND (?3 IN (key_hash,signer_hash) OR (?4<>'' AND replaces=?4)) ORDER BY state='refused' AND job_id='' AND cause<>?5,created_ms DESC,rowid DESC LIMIT 1`,
		p.ID, m.transaction, digestOf(m.signer.RawSubjectPublicKeyInfo), previous.version, causeAbandoned), &created})
	return row, store.T(created), err
}

// poll answers CertPoll.
func (s *Server) poll(ctx context.Context, p Profile, m *message) (reply, error) {
	q := s.db()
	row, _, err := s.asked(ctx, p, m)
	if errors.Is(err, store.ErrNotFound) {
		return reply{}, refuse(wire.BadCertID, causeUnknownRequest)
	}
	if err != nil {
		return reply{}, err
	}
	if row.state == stateIssued {
		// An expired certificate never answers a device that waits for a new one.
		v, err := store.GetVersion(ctx, q, row.version)
		if errors.Is(err, store.ErrNotFound) || err == nil && !s.now().Before(v.NotAfter) {
			return reply{}, refuse(wire.BadCertID, causeUnknownRequest)
		}
		if err != nil {
			return reply{}, err
		}
	}
	r, err := s.outcome(ctx, q, row)
	if err != nil {
		return r, err
	}
	return s.collected(ctx, row, r)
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
	if err != nil {
		return r, err
	}
	if r.status == wire.SUCCESS && string(r.certs[0].RawIssuer) != string(wanted.Issuer.FullBytes) {
		return reply{}, unknown
	}
	return s.collected(ctx, row, r)
}

// recordRefusal keeps the history of a profile without letting an anonymous
// client fill the database: past the hourly limit only the aggregated audit
// row remains.
func (s *Server) recordRefusal(ctx context.Context, p Profile, m *message, r *request, no *refusal, source string) {
	if err := s.ca.Audit.Aggregate(ctx, audit.Event{Actor: "anonymous", Action: p.Protocol + ".request_refused", ObjectType: "scep_profile", ObjectID: p.ID,
		Outcome: audit.OutcomeDenied, Detail: map[string]any{"source": source, "cause": causeCode(no.cause)}}); err != nil {
		s.opts.Log.Error("audit of a refused enrollment failed", "error", err.Error())
	}
	if m.kind == wire.CertPoll || m.kind == wire.GetCert || no.recorded {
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
		if row.report != "" {
			current, err := s.profile(ctx, tx, p.ID)
			if err != nil {
				return err
			}
			if !p.sameTenant(current.Settings) { // the new one has never heard of this request
				row.report, csr = "", nil
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO scep_requests(id,profile_id,transaction_id,message_type,request_hash,key_hash,identity,key_type,state,fail_info,cause,created_ms,updated_ms,report_state,material)
			SELECT ?1,?2,?3,?4,?5,?6,?7,?8,'refused',?9,?10,?11,?11,?14,?15
			WHERE (SELECT count(*) FROM scep_requests WHERE profile_id=?2 AND state='refused' AND created_ms>?12)<?13`,
			store.NewID("scr"), p.ID, m.transaction, kind, row.hash, row.key, store.JSONString(row.identity), row.keyType, string(no.info), no.cause,
			store.Ms(now), store.Ms(now.Add(-time.Hour)), refusalsHour, row.report, csr)
		return err
	}); err != nil {
		s.opts.Log.Error("a refused enrollment was not recorded", "error", err.Error())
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
	Subject       []attribute  `json:"subject"`
	KeyType       string       `json:"keyType"`
	KeyHash       string       `json:"keySha256"`
	State         string       `json:"state"`
	Cause         string       `json:"cause,omitempty"`
	Message       string       `json:"message,omitempty"`
	CertificateID string       `json:"certificateId,omitempty"`
	VersionID     string       `json:"versionId,omitempty"`
	NotAfter      *time.Time   `json:"notAfter,omitempty"`
	Revoked       bool         `json:"revoked"`
	// RenewsRevoked says that a certificate this one goes back to is revoked. The
	// device does not get this one, but the CA has issued it.
	RenewsRevoked bool   `json:"renewsRevoked,omitempty"`
	DecidedBy     string `json:"decidedBy,omitempty"`
	Report        string `json:"report,omitempty"`
	// ConfirmedByIntune says that Intune confirmed the names of an accepted
	// request. It does not say which variable of Intune a name comes from.
	ConfirmedByIntune bool `json:"namesConfirmedByIntune,omitempty"`
	// ADCSRequestID is the number of the request at the AD CS CA, and CAMessage
	// the reason the CA gave for a refusal.
	ADCSRequestID int32     `json:"adcsRequestId,omitempty"`
	CAMessage     string    `json:"caMessage,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`
}

// Requests returns the newest requests of a profile. Waiting ones come first.
func (s *Server) Requests(ctx context.Context, profile string) ([]Request, error) {
	p, err := s.profile(ctx, s.db(), profile)
	if err != nil {
		return nil, err
	}
	rows, err := s.db().QueryContext(ctx, `SELECT q.id,q.transaction_id,q.message_type,q.identity,q.key_type,q.key_hash,q.state,q.cause,
		COALESCE(q.certificate_id,''),COALESCE(q.version_id,''),v.not_after_ms,
		COALESCE(EXISTS(SELECT 1 FROM issuing_ca_revocations WHERE version_id=v.id) OR EXISTS(SELECT 1 FROM acme_revocations WHERE state='revoked' AND fingerprint=v.fingerprint) OR a.revoked_ms IS NOT NULL,0),
		q.message_type='17' AND q.state='issued' AND EXISTS(WITH RECURSIVE line(version) AS (SELECT q.replaces UNION
			SELECT r.replaces FROM line JOIN scep_requests r ON r.version_id=line.version WHERE r.profile_id=q.profile_id AND r.message_type='17' AND NOT ?2)
			SELECT 1 FROM line JOIN versions v ON v.id=line.version WHERE EXISTS(SELECT 1 FROM `+revocations+` WHERE level=2 AND reason<>4)),
		q.decided_by,q.report_state,COALESCE(a.request_id,0),CASE WHEN a.state='denied' THEN a.disposition ELSE '' END,COALESCE(j.cause_code,''),
		COALESCE(q.state='issuing' AND j.state='needs_attention' AND NOT `+orderEnded+`,0),COALESCE(j.cause_evidence,'{}'),
		COALESCE(a.state IN ('unknown','parked') AND a.request_id=0 OR a.operator_request_id=1,0),?3 AND q.challenge_hash<>'' AND q.state IN ('issuing','issued'),q.created_ms,q.updated_ms
		FROM scep_requests q LEFT JOIN versions v ON v.id=q.version_id LEFT JOIN adcs_requests a ON a.job_id=q.job_id LEFT JOIN jobs j ON j.id=q.job_id WHERE q.profile_id=?1
		ORDER BY q.state='pending' DESC,q.created_ms DESC,q.rowid DESC LIMIT 500`, profile, p.Authorization == AuthIntune, len(p.managed()) != 0)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Request{}
	for rows.Next() {
		var r Request
		var kind, raw, stopped, evidence string
		var parked, unresolved bool
		var end sql.NullInt64
		var created, updated int64
		if err := rows.Scan(&r.ID, &r.Transaction, &kind, &raw, &r.KeyType, &r.KeyHash, &r.State, &r.Cause, &r.CertificateID, &r.VersionID, &end,
			&r.Revoked, &r.RenewsRevoked, &r.DecidedBy, &r.Report, &r.ADCSRequestID, &r.CAMessage, &stopped, &parked, &evidence, &unresolved, &r.ConfirmedByIntune, &created, &updated); err != nil {
			return nil, err
		}
		var who identity
		if err := json.Unmarshal([]byte(raw), &who); err != nil {
			return nil, err
		}
		r.Names = slices.DeleteFunc(who.names(), func(n string) bool { return n == "" })
		r.Identity, r.Renewal, r.Message = *who.inventory(), kind == "17", requestText(p, r.Cause)
		r.Cause = causeCode(r.Cause)
		if r.Cause == OrderNotSent {
			r.Message = notSentText(stopped)
		} else if r.Cause == OrderProfileChanged && r.ADCSRequestID != 0 {
			r.Message = fmt.Sprintf("The profile was changed while the CA worked on this request. Revoke the certificate at the CA (request %d). The device can ask again.", r.ADCSRequestID)
		}
		if parked {
			why := causes.Cause{Code: cmp.Or(stopped, causes.Parked)}
			if err := json.Unmarshal([]byte(evidence), &why.Evidence); err != nil {
				return nil, err
			}
			r.Cause, r.Message = why.Code, parkedText(why, unresolved)
		}
		if r.Subject = who.Subject; r.Subject == nil {
			r.Subject = []attribute{}
		}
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
	err := s.txKeeping(ctx, func(tx *sql.Tx) error {
		p, row, err := s.waiting(ctx, tx, profile, id)
		if err != nil || row.state == stateIssued {
			return err
		}
		if err := s.requireWork(ctx, tx); err != nil {
			return err
		}
		if !p.Enabled {
			return conflict("this profile is switched off")
		}
		if p.stopped != 0 {
			return refuse(wire.BadRequest, causeStopped)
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
