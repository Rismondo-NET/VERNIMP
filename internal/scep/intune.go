package scep

import (
	"cmp"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	intuneCondition = "scep_intune_certificate"
	intuneWarning   = 30 * 24 * time.Hour
	intuneTimeout   = 25 * time.Second
	reportLife      = 7 * 24 * time.Hour
	// intuneCalls is how many devices of one profile wait for Intune at a time.
	intuneCalls = 8
	// reportFailures ends a round of reports when Microsoft answers none.
	reportFailures = 3
	// reportBatch limits how many reports one round sends.
	reportBatch = 50

	reportPending = "pending"
	reportSent    = "sent"
	reportFailed  = "failed"
)

// intuneLane keeps the calls of one profile apart from those of the others.
type intuneLane struct {
	calls chan struct{}
	// reporting lets one caller at a time send reports. It guards failed,
	// which numbers the attempts by request. The longest untried report is next.
	reporting sync.Mutex
	attempts  int
	failed    map[string]int
}

func (s *Server) lane(profile string) *intuneLane {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.intune[profile]
	if l == nil {
		l = &intuneLane{calls: make(chan struct{}, intuneCalls), failed: map[string]int{}}
		s.intune[profile] = l
	}
	return l
}

// IntuneCertificate is the public half of the credential an administrator adds
// to the app registration.
type IntuneCertificate struct {
	PEM         string    `json:"pem"`
	Fingerprint string    `json:"sha256"`
	ExpiresAt   time.Time `json:"expiresAt"`
	// Replacing says that the previous certificate still works until Entra ID
	// accepts this one.
	Replacing bool `json:"replacing"`
}

type intuneCredential struct {
	certificate *x509.Certificate
	key         vault.Secret
}

// newIntuneCredential makes the key outside of any transaction.
func (s *Server) newIntuneCredential() (intuneCredential, error) {
	text, key, err := clientassert.NewCertificate("VERNIMP Intune SCEP validation", s.now())
	if err != nil {
		return intuneCredential{}, err
	}
	certs, err := pki.ParseCertificatesPEM([]byte(text))
	if err != nil {
		key.Zero()
		return intuneCredential{}, err
	}
	return intuneCredential{certs[0], key}, nil
}

// installIntune makes c current. The certificate Entra ID knows stays in use
// until it accepts the new one, so that enrollment continues in between.
func (s *Server) installIntune(ctx context.Context, tx *sql.Tx, actor, profile string, c intuneCredential) error {
	now := store.Ms(s.now())
	// While a replaced certificate is still kept, nothing has been signed in with
	// the current one. The older one is then the one to keep.
	var kept bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM scep_credentials WHERE profile_id=? AND kind='intune' AND retired_ms IS NOT NULL AND not_after_ms>?)", profile, now).Scan(&kept); err != nil {
		return err
	}
	if kept {
		if err := s.dropIntune(ctx, tx, profile, "retired_ms IS NULL"); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, "UPDATE scep_credentials SET retired_ms=? WHERE profile_id=? AND kind='intune' AND retired_ms IS NULL", now, profile); err != nil {
		return err
	}
	id := store.NewID("scc")
	ref, err := s.ca.Keys.Put(ctx, tx, id, purposeIntune, c.key)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO scep_credentials(id,profile_id,kind,secret_id,cert_der,not_after_ms,created_ms) VALUES(?,?,'intune',?,?,?,?)",
		id, profile, ref, c.certificate.Raw, store.Ms(c.certificate.NotAfter), now); err != nil {
		return err
	}
	if err := s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", profile, intuneCondition); err != nil {
		return err
	}
	return s.event(ctx, tx, actor, "scep.intune_certificate_created", profile, map[string]any{"fingerprint": pki.Fingerprint(c.certificate), "not_after": c.certificate.NotAfter.UTC().Format(time.RFC3339)})
}

func (s *Server) dropIntune(ctx context.Context, tx *sql.Tx, profile, which string) error {
	rows, err := tx.QueryContext(ctx, "SELECT id,secret_id FROM scep_credentials WHERE profile_id=? AND kind='intune' AND "+which, profile)
	if err != nil {
		return err
	}
	return s.dropRows(ctx, tx, rows, purposeIntune)
}

// leaveIntune ends the relation to an Entra tenant. Certificates that waited for
// their report are handed out without one, and so are those another CA has yet
// to issue. Nothing is kept that a later tenant could be told. A profile that is
// being connected goes through here too, for what an earlier version kept.
func (s *Server) leaveIntune(ctx context.Context, tx *sql.Tx, profile string) error {
	_, err := tx.ExecContext(ctx, "UPDATE scep_requests SET report_state='',material=NULL WHERE profile_id=? AND (report_state='pending' OR state='issuing')", profile)
	return err
}

func (s *Server) intuneCertificate(ctx context.Context, p *Profile) error {
	if p.Authorization != AuthIntune {
		return nil
	}
	var der []byte
	c := &IntuneCertificate{}
	err := s.db().QueryRowContext(ctx, `SELECT cert_der,EXISTS(SELECT 1 FROM scep_credentials WHERE profile_id=c.profile_id AND kind='intune' AND retired_ms IS NOT NULL AND not_after_ms>?)
		FROM scep_credentials c WHERE profile_id=? AND kind='intune' AND retired_ms IS NULL`, store.Ms(s.now()), p.ID).Scan(&der, &c.Replacing)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	c.PEM, c.Fingerprint, c.ExpiresAt = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), pki.Fingerprint(cert), cert.NotAfter
	p.IntuneCertificate = c
	return nil
}

// ReplaceIntuneCertificate makes a new credential for the app registration.
func (s *Server) ReplaceIntuneCertificate(ctx context.Context, actor, id string) (Profile, error) {
	c, err := s.newIntuneCredential()
	if err != nil {
		return Profile{}, err
	}
	defer c.key.Zero()
	err = s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, id)
		if err != nil {
			return err
		}
		if p.Authorization != AuthIntune {
			return input("this profile does not use Intune")
		}
		return s.installIntune(ctx, tx, actor, id, c)
	})
	if err != nil {
		return Profile{}, err
	}
	return s.Profile(ctx, id)
}

// askIntune calls ask with the current credential and, while Entra ID does not
// accept that one yet, with the one it replaces. Once the current one is
// accepted, the other one is done. The next call removes it if the time of this
// one is over.
func (s *Server) askIntune(ctx context.Context, p Profile, ask func(context.Context, intune.App) error) error {
	ctx, cancel := clock.WithTimeout(ctx, intuneTimeout)
	defer cancel()
	accepted, err := s.withIntuneCredential(ctx, p, ask)
	if accepted != "" {
		if e := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error { return s.retireIntune(ctx, tx, p, accepted) }); e != nil {
			s.opts.Log.Warn("a replaced Intune certificate was not removed", "error", e.Error())
		}
	}
	return err
}

// retireIntune removes what the accepted credential replaced. If another one is
// current by now, or p was connected to another app registration, the replaced
// one can be the only one that Entra ID knows, and it stays.
func (s *Server) retireIntune(ctx context.Context, tx *sql.Tx, p Profile, accepted string) error {
	now, err := s.profile(ctx, tx, p.ID)
	if errors.Is(err, store.ErrNotFound) || err == nil && (now.Intune == nil || *now.Intune != *p.Intune) {
		return nil
	}
	if err != nil {
		return err
	}
	var current bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM scep_credentials WHERE id=? AND profile_id=? AND kind='intune' AND retired_ms IS NULL)", accepted, p.ID).Scan(&current); err != nil || !current {
		return err
	}
	return s.dropIntune(ctx, tx, p.ID, "retired_ms IS NOT NULL")
}

// signedIn says whether the end of a call proves that Entra ID accepted the
// certificate: the steps after the sign-in need its token.
func signedIn(err error) bool {
	var no *intune.Rejected
	var down *intune.Unavailable
	return err == nil || errors.As(err, &no) || errors.As(err, &down) && down.Step != intune.StepSignIn
}

// withIntuneCredential chooses the credential for askIntune and changes nothing.
// It names the current one if Entra ID accepted it while a replaced one is still
// there. The caller limits the time.
func (s *Server) withIntuneCredential(ctx context.Context, p Profile, ask func(context.Context, intune.App) error) (accepted string, err error) {
	if s.opts.Intune == nil {
		return "", &intune.Unavailable{Step: intune.StepSignIn}
	}
	if p.Intune == nil {
		return "", &intune.Unavailable{Step: intune.StepSignIn, Setup: true}
	}
	rows, err := s.db().QueryContext(ctx, `SELECT id,secret_id,cert_der,retired_ms IS NOT NULL FROM scep_credentials
		WHERE profile_id=? AND kind='intune' AND not_after_ms>? ORDER BY retired_ms IS NOT NULL,created_ms DESC`, p.ID, store.Ms(s.now()))
	if err != nil {
		return "", err
	}
	type row struct {
		id, secret string
		der        []byte
		retired    bool
	}
	var held []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.secret, &r.der, &r.retired); err != nil {
			rows.Close()
			return "", err
		}
		held = append(held, r)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return "", err
	}
	if len(held) == 0 {
		return "", &intune.Unavailable{Step: intune.StepSignIn, Setup: true}
	}
	for i, r := range held {
		key, err := s.ca.Keys.Get(ctx, s.db(), r.secret, r.id, purposeIntune)
		if err != nil {
			return "", err
		}
		err = ask(ctx, intune.App{Tenant: p.Intune.TenantID, ClientID: p.Intune.ClientID, Key: key,
			CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: r.der}))})
		key.Zero()
		var down *intune.Unavailable
		if errors.As(err, &down) && down.Step == intune.StepSignIn && down.Setup && i+1 < len(held) {
			continue
		}
		if signedIn(err) && !r.retired && len(held) > 1 {
			accepted = r.id
		}
		return accepted, err
	}
	return "", nil
}

// reportable are refusals of a request that Intune would have accepted. An
// administrator who looks in Intune has to find them there too.
var reportable = []string{causeKeyType, causeName, causeSubject, causeForm, causeMark, causeLimit, causeGrant, causeIssuer, causeDeviceID}

// withIntune finishes what enroll started. Intune is asked between two
// transactions, never inside one: the first decides that everything else is in
// order, the second decides again and issues.
func (s *Server) withIntune(ctx context.Context, p Profile, m *message, req *request, r reply, err error, enroll func() (reply, error)) (reply, error) {
	var no *refusal
	refused := errors.As(err, &no) && req.challenge != "" && slices.Contains(reportable, causeKind(no.cause))
	if refused || errors.Is(err, errValidate) {
		if e := m.turn.outside(ctx, func() error {
			calls := s.lane(p.ID).calls
			select {
			case calls <- struct{}{}:
				defer func() { <-calls }()
			default:
				return errBusy
			}
			if !refused {
				if err := s.deviceProven(ctx, p); err != nil {
					return err
				}
			}
			return s.askIntune(ctx, p, func(ctx context.Context, app intune.App) error {
				return s.opts.Intune.Validate(ctx, app, m.transaction, req.csr.Raw)
			})
		}); e != nil {
			if refused {
				return r, err
			}
			return reply{}, s.intuneRefusal(e)
		}
		if !refused {
			req.validated = true
			r, err = enroll()
			refused = errors.As(err, &no)
		}
		if refused && !no.retry { // the device repeats that one, so it has not failed
			no.report = true
		}
	}
	if err != nil || r.status != wire.PENDING {
		return r, err
	}
	var ended bool
	if e := m.turn.outside(ctx, func() error { ended = s.report(ctx, p, m.transaction); return nil }); e != nil {
		return reply{}, e
	}
	if ended {
		return enroll()
	}
	return r, nil
}

// intuneRefusal keeps a definite answer apart from a failure to get one. After
// the latter the device may repeat the same request.
func (s *Server) intuneRefusal(err error) error {
	var no *intune.Rejected
	if errors.As(err, &no) {
		return refuse(wire.BadRequest, causeIntune+":"+no.Code)
	}
	var down *intune.Unavailable
	if !errors.As(err, &down) {
		return err
	}
	s.opts.Log.Warn("Intune did not validate a SCEP challenge", "error", down.Error())
	cause := causeIntuneError
	if down.Setup {
		cause = causeIntuneSetup
	}
	return &refusal{info: wire.BadRequest, cause: cause, retry: true}
}

// report sends outstanding reports of a profile, or those of one transaction. It
// says whether any of them came to an end. A certificate is handed out only
// after its report, as Microsoft requires of a third-party CA. A report whose
// answer was lost is sent again with the same transaction ID. Without a list of
// devices, the caller always looks again, since a new reading can have decided
// about a certificate that Intune knows already.
func (s *Server) report(ctx context.Context, p Profile, transaction string) bool {
	ended, _ := s.reportFor(ctx, p, transaction) // if busy, the device asks again
	return ended
}

// reportFor is report for a caller that can try again: busy says that nothing
// was done, because another caller sends reports of this profile.
func (s *Server) reportFor(ctx context.Context, p Profile, transaction string) (ended, busy bool) {
	if err := s.proveDevices(ctx, p.ID, proofLife, proofRetry, proofWait); err != nil {
		s.opts.Log.Error("the profiles in Intune could not be read", "error", err.Error())
	}
	lane := s.lane(p.ID)
	if !lane.reporting.TryLock() {
		return false, true
	}
	defer lane.reporting.Unlock()
	if s.requireWork(ctx, s.db()) != nil {
		return false, false
	}
	type open struct {
		record
		created int64
	}
	var waiting []open
	// The reports belong to the tenant that the profile names now, which can be
	// another one than when the caller read it.
	if err := s.ca.DB.Read(ctx, func(tx *sql.Tx) error {
		var err error
		if p, err = s.profile(ctx, tx, p.ID); err != nil || p.Intune == nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT "+recordColumns+`,created_ms FROM scep_requests
			WHERE profile_id=?1 AND report_state='pending' AND decided_by='' AND state IN ('issued','refused') AND (?2='' OR transaction_id=?2) ORDER BY created_ms LIMIT 1000`, p.ID, transaction)
		if err != nil {
			return err
		}
		for rows.Next() {
			var o open
			if o.record, err = scanRecord(scanWith{rows, &o.created}); err != nil {
				break
			}
			waiting = append(waiting, o)
		}
		return errors.Join(err, rows.Err(), rows.Close())
	}); err != nil {
		s.opts.Log.Error("reports to Intune could not be read", "error", err.Error())
		return false, false
	}
	slices.SortStableFunc(waiting, func(a, b open) int { return cmp.Compare(lane.failed[a.id], lane.failed[b.id]) })
	if len(waiting) > reportBatch {
		waiting = waiting[:reportBatch]
	}
	ended = p.WithoutList
	failures := 0
	for _, o := range waiting {
		var err error
		if o.guarded() {
			err = s.recheckReport(ctx, &o.record)
		}
		if err == nil {
			err = s.reportOne(ctx, p, o.record)
		}
		var no *intune.Rejected
		result, detail := reportSent, map[string]any{"request": o.id, "outcome": o.state}
		switch {
		case errors.As(err, &no):
			result, detail["answer"] = reportFailed, no.Code
		case err != nil && s.now().Sub(store.T(o.created)) > reportLife:
			result, detail["answer"] = reportFailed, "unreachable"
		case errors.Is(err, errUnproven):
			lane.attempts++
			lane.failed[o.id] = lane.attempts
			continue
		case err != nil:
			s.opts.Log.Warn("a report to Intune was not delivered", "request", o.id, "error", err.Error())
			lane.attempts++
			lane.failed[o.id] = lane.attempts
			if failures++; failures == reportFailures {
				return ended, false
			}
			continue
		}
		detail["report"] = result
		if err := s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
			done, err := tx.ExecContext(ctx, `UPDATE scep_requests SET report_state=?1,material=NULL,cause=CASE WHEN ?1='failed' AND state='issued' THEN ?2 ELSE cause END,updated_ms=?3
				WHERE id=?4 AND report_state='pending'`, result, causeIntuneReport, store.Ms(s.now()), o.id)
			if err != nil {
				return err
			}
			if n, err := done.RowsAffected(); err != nil || n == 0 {
				return err
			}
			return s.event(ctx, tx, "system", "scep.intune_reported", p.ID, detail)
		}); err != nil {
			s.opts.Log.Error("the result of a report to Intune was not recorded", "request", o.id, "error", err.Error())
			return ended, false
		}
		delete(lane.failed, o.id)
		ended = true
	}
	return ended, false
}

// errUnproven holds back a report until VERNIMP can tell whether the device may
// still get the certificate.
var errUnproven = errors.New("the decision about the certificate cannot be proven now")

func (s *Server) recheckReport(ctx context.Context, row *record) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		now, err := scanRecord(tx.QueryRowContext(ctx, "SELECT "+recordColumns+" FROM scep_requests WHERE id=?", row.id))
		if err != nil {
			return err
		}
		if *row = now; !row.guarded() {
			return nil
		}
		waits, err := s.recheck(ctx, tx, row)
		if err == nil && waits {
			err = errUnproven
		}
		return err
	})
}

// scanWith appends one column to those of a record.
type scanWith struct {
	row  interface{ Scan(...any) error }
	last any
}

func (s scanWith) Scan(to ...any) error { return s.row.Scan(append(to, s.last)...) }

func (s *Server) reportOne(ctx context.Context, p Profile, row record) error {
	var stored material
	if err := json.Unmarshal(row.material, &stored); err != nil {
		return err
	}
	if row.state == stateRefused {
		code := intune.RefusedByPolicy
		if row.cause == causeOrder || row.cause == causeIssuer || causeKind(row.cause) == causeCertificate || strings.HasPrefix(row.cause, withheldDevice) {
			code = intune.IssuanceFailed
		}
		return s.askIntune(ctx, p, func(ctx context.Context, app intune.App) error {
			return s.opts.Intune.ReportFailure(ctx, app, row.transaction, stored.CSR, code, causeText(row.cause))
		})
	}
	v, err := store.GetVersion(ctx, s.db(), row.version)
	if err != nil {
		return err
	}
	certs, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil {
		return err
	}
	return s.askIntune(ctx, p, func(ctx context.Context, app intune.App) error {
		return s.opts.Intune.ReportSuccess(ctx, app, row.transaction, stored.CSR, certs[0])
	})
}

// IntuneCheck is the result of a connection check.
type IntuneCheck struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

// CheckIntune signs in and finds the validation service. It sends no request of
// a device.
func (s *Server) CheckIntune(ctx context.Context, actor, id string) (IntuneCheck, error) {
	p, err := s.profile(ctx, s.db(), id)
	if err != nil {
		return IntuneCheck{}, err
	}
	if p.Authorization != AuthIntune {
		return IntuneCheck{}, input("this profile does not use Intune")
	}
	if p.Intune == nil {
		return IntuneCheck{}, conflict("this profile is not connected to Intune yet. Run the script on the profile page, or enter the two IDs")
	}
	err = s.askIntune(ctx, p, func(ctx context.Context, app intune.App) error { return s.opts.Intune.Check(ctx, app) })
	var down *intune.Unavailable
	if err != nil && !errors.As(err, &down) {
		return IntuneCheck{}, err
	}
	if err == nil {
		if err := s.proveDevices(ctx, id, 0, 0, intuneTimeout); err != nil {
			return IntuneCheck{}, err
		}
	}
	out := IntuneCheck{OK: err == nil, Message: "Entra ID accepts the certificate, and Microsoft Graph names the validation service of this tenant. Whether Intune accepts the permission shows with the first device."}
	if err != nil {
		out.Message = connectionText(down)
	}
	return out, s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		return s.event(ctx, tx, actor, "scep.intune_checked", id, map[string]any{"ok": out.OK})
	})
}

func connectionText(down *intune.Unavailable) string {
	switch {
	case errors.Is(down, netguard.ErrRefused):
		return "VERNIMP refused the address of a Microsoft service. Check the DNS server, which must return public addresses for it."
	case !down.Setup && down.Step == intune.StepSignIn:
		return "Entra ID could not be reached. Check that the server may open HTTPS connections to login.microsoftonline.com."
	case !down.Setup && down.Step == intune.StepDiscovery:
		return "Microsoft Graph gave no usable answer. Check that the server may open HTTPS connections to graph.microsoft.com."
	case !down.Setup:
		return "Intune gave no usable answer. Check that the server may open HTTPS connections to addresses below manage.microsoft.com."
	case down.Step == intune.StepDiscovery && down.Status == 200:
		return "Microsoft Graph names no SCEP validation service for this tenant. Check that the tenant uses Intune."
	case down.Step == intune.StepDiscovery:
		return "Microsoft Graph refused the request. Grant the application permission Application.Read.All and give admin consent."
	case down.Step == intune.StepService:
		return "Intune refused the app. Grant the application permission scep_challenge_provider and give admin consent."
	case down.Code == "90002":
		return "Entra ID does not know this directory (tenant) ID."
	case down.Code == "700016":
		return "The tenant has no application with this application (client) ID."
	case down.Code == "700027":
		return "Entra ID does not know the certificate. Upload the current certificate to the app registration."
	case down.Status == 0:
		return "The certificate for the app registration is missing or has expired. Create a new one and upload it."
	}
	text := "Entra ID refused the sign-in"
	if down.Code != "" {
		text += " with AADSTS" + down.Code
	}
	return text + ". Check the tenant ID, the application ID and the uploaded certificate."
}

// warnIntune raises an alert before the credential of the app registration ends.
func (s *Server) warnIntune(ctx context.Context, tx *sql.Tx, p Profile) error {
	if p.Enabled && p.Authorization == AuthIntune && p.intuneEnd != 0 && store.T(p.intuneEnd).Sub(s.now()) <= intuneWarning {
		message := "The Intune app certificate of this SCEP profile expires " + store.T(p.intuneEnd).UTC().Format(time.RFC3339)
		var unchanged bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM alerts WHERE object_type='scep_profile' AND object_id=? AND condition=? AND state='open' AND message=?)`,
			p.ID, intuneCondition, message).Scan(&unchanged); err != nil || unchanged {
			return err
		}
		return s.ca.Audit.RaiseAlert(ctx, tx, "scep_profile", p.ID, intuneCondition, message)
	}
	return s.ca.Audit.CloseAlert(ctx, tx, "scep_profile", p.ID, intuneCondition)
}
