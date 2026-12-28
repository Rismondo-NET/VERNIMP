package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// EnableSCEP starts the server for SCEP and EST profiles. publish and withdraw keep the
// platform route to a tenant cell and are nil on a combined installation.
func (s *Service) EnableSCEP(origin string, grantWarningDays int, publish, withdraw func(context.Context, string) error) error {
	opts := scep.Options{Origin: origin, HTTPOrigin: s.IssuingCA.PublicationOrigin, ESTOrigin: s.ESTOrigin, WorkHeld: s.UpdatePending, Log: s.Log,
		GrantWarningDays: func() int { return grantWarningDays }, Publish: publish, Withdraw: withdraw, Orders: scepOrders{s}, Intune: s.Intune, IntuneNames: s.IntuneNames, AnswerWait: s.SCEPWait}
	if opts.Intune == nil {
		opts.Intune = &intune.Client{Guard: s.Guard, Clock: s.Clock}
	}
	if policy := s.issuanceSettings; policy != nil {
		opts.GrantWarningDays = func() int { return policy.current.Load().GrantWarningDays }
	}
	server, err := scep.New(s.IssuingCA, opts)
	if err != nil {
		return err
	}
	s.SCEP = server
	s.Approvals.DeviceOrder = server.DeviceOrder
	return nil
}

// scepOrders runs the orders of SCEP requests as issue jobs of the ACME or AD CS
// issuer.
// Nothing else may order for such a certificate, because only the device can ask
// for one with its key.
type scepOrders struct{ s *Service }

func (o scepOrders) Place(ctx context.Context, tx *sql.Tx, order scep.Order) (string, error) {
	after := ""
	if v, err := store.LatestVersion(ctx, tx, order.Certificate.ID); err == nil {
		after = v.ID
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	ca, err := store.GetCAProfile(ctx, tx, order.Certificate.CAProfileID)
	if err != nil {
		return "", err
	}
	params := map[string]string{acme.ParamCertificate: order.Certificate.ID, "action": approval.ActionIssue, issueSourceParam: ca.Source,
		approval.SCEPProfileParam: order.Profile, "after_version": after}
	if order.Template != "" {
		params[approval.SCEPTemplateParam] = order.Template
	}
	job, created, err := o.s.Engine.SubmitTx(ctx, tx, engine.JobSpec{
		Kind: acme.Kind, IdempotencyKey: "scep:" + order.Request, SubjectType: "certificate", SubjectID: order.Certificate.ID,
		LockKey: "certificate:" + order.Certificate.ID, Actor: order.Actor,
		Params: params,
		// The registration authority has checked the grant in this transaction.
		// The approval gate checks it again before every step of the order.
		Admit: func(context.Context, *sql.Tx, string) (string, error) { return order.Grant, nil },
	})
	if err == nil && !created {
		err = errors.New("the order of this request already exists")
	}
	if issuer, ok := o.s.issuers().forJob(job).(*adcs.Issuer); err == nil && ok {
		err = issuer.Accept(ctx, tx, job)
	}
	return job.ID, err
}

func (o scepOrders) Busy(ctx context.Context, q store.Querier, certificate string) (bool, error) {
	jobs, err := o.s.Engine.JobsOfIn(ctx, q, acme.Kind, certificate)
	if err != nil {
		return false, err
	}
	for _, j := range jobs {
		switch j.State {
		case engine.JobQueued, engine.JobRunning, engine.JobNeedsAttention:
			return true, nil
		}
		if h, ok := o.s.issuers().forJob(j).(issuerSubmission); ok {
			if open, err := h.SubmissionUnresolved(ctx, q, j.ID); err != nil || open {
				return open, err
			}
		}
		if open, err := o.s.uncollectedOrder(ctx, q, j); err != nil || open {
			return open, err
		}
	}
	return false, nil
}

// Result cancels a failed job, so that nobody can take up an order again for
// which the device has already been refused. An order the CA may have issued
// stays open until its certificate has been collected. A job whose step was
// interrupted is parked even when its AD CS request has ended, or when the
// profile no longer lets it be sent.
func (o scepOrders) Result(ctx context.Context, tx *sql.Tx, id string) (scep.Outcome, error) {
	var out scep.Outcome
	job, err := engine.JobIn(ctx, tx, id)
	if err != nil {
		return out, err
	}
	switch job.State {
	case engine.JobSucceeded:
		v, err := store.PortalVersionByJob(ctx, tx, id)
		if errors.Is(err, store.ErrNotFound) {
			err = nil
		}
		out.Version, out.Done = v.ID, err == nil
		return out, err
	case engine.JobFailed, engine.JobCancelled, engine.JobNeedsAttention:
		if job.State == engine.JobNeedsAttention {
			if !approval.IsDeviceOrder(job) {
				return out, nil
			}
			if ended, err := adcs.DeviceEnded(ctx, tx, job); err != nil || !ended {
				return out, err
			}
		}
		open := false
		if approval.IsDeviceOrder(job) {
			out.Refusal, open, err = adcsRefusal(ctx, tx, job)
		} else {
			open, err = o.s.uncollectedOrder(ctx, tx, job)
		}
		if err != nil || open {
			return scep.Outcome{}, err
		}
		out.Done = true
		return out, o.s.Engine.CancelIn(ctx, tx, id, "system", "the request of the device was refused; it has to ask again")
	}
	return out, nil
}

// adcsRefusal says why an ended AD CS request brought the device nothing. While
// the CA may still have the request the device keeps waiting.
func adcsRefusal(ctx context.Context, tx *sql.Tx, job engine.Job) (string, bool, error) {
	state, disposition, open, err := adcs.DeviceOutcome(ctx, tx, job.ID)
	switch {
	case err != nil || open:
		return "", open, err
	case state == "" && job.CauseCode == causes.ADCSDeviceRepeated:
		return scep.OrderRepeated, false, nil
	case disposition == causes.ADCSDeviceClosed:
		return scep.OrderClosed, false, nil
	case state == "" || state == "refused":
		return scep.OrderNotSent, false, nil
	case state == "denied":
		return scep.OrderDenied, false, nil
	case disposition == causes.ADCSCAError, disposition == causes.ADCSRevoked:
		return scep.OrderFailed, false, nil
	case disposition == causes.ADCSProfileChanged:
		return scep.OrderProfileChanged, false, nil
	}
	return scep.OrderUnusable, false, nil
}

func (a Acting) scepAccess(ctx context.Context, action authz.Action, work bool) error {
	if err := a.allow(action); err != nil {
		return err
	}
	if a.s.SCEP == nil {
		return store.ErrNotFound
	}
	if work {
		return a.s.checkRestore(ctx)
	}
	return nil
}

func scepError(err error) error {
	switch {
	case errors.Is(err, scep.ErrInput):
		return invalid("%v", err)
	case errors.Is(err, scep.ErrProfileChanged):
		return fmt.Errorf("%w: %w", ErrConflict, err)
	case errors.Is(err, scep.ErrConflict):
		return conflictf("%v", err)
	default:
		return err
	}
}

func (a Acting) SCEPProfiles(ctx context.Context) ([]scep.Profile, error) {
	if err := a.scepAccess(ctx, authz.Read, false); err != nil {
		return nil, err
	}
	items, err := a.s.SCEP.Profiles(ctx)
	for i := range items {
		a.hideIntuneNames(&items[i])
	}
	return items, err
}

// hideIntuneNames leaves out what Intune calls its profiles for people who may
// not change enrollment. They still see whether devices can enroll.
func (a Acting) hideIntuneNames(p *scep.Profile) {
	if p.DeviceEnrollment == nil || a.allow(authz.ManageEnrollment) == nil {
		return
	}
	seen := *p.DeviceEnrollment
	seen.IntuneProfile, seen.Detail, seen.AssignmentsRevision, seen.Assignments = "", "", "", nil
	p.DeviceEnrollment = &seen
}

func (a Acting) SCEPProfile(ctx context.Context, id string) (scep.Profile, error) {
	if err := a.scepAccess(ctx, authz.Read, false); err != nil {
		return scep.Profile{}, err
	}
	p, err := a.s.SCEP.Profile(ctx, id)
	a.hideIntuneNames(&p)
	return p, err
}

// SCEPRegistrationCertificates lists what a profile of the AD CS CA can answer
// devices with.
func (a Acting) SCEPRegistrationCertificates(ctx context.Context, ca string) ([]scep.RegistrationCertificate, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return nil, err
	}
	out, err := a.s.SCEP.RegistrationCertificates(ctx, ca)
	return out, scepError(err)
}

// checkRegistrationUse refuses to move the registration certificate of a SCEP
// profile away from its CA or its RSA key.
func checkRegistrationUse(ctx context.Context, q store.Querier, old, next store.Certificate) error {
	if store.RegistrationOnly(old.ID) && (old.CAProfileID != next.CAProfileID || !strings.HasPrefix(next.KeyPolicy, "rsa")) {
		return invalid("a certificate reserved for SCEP registration needs its CA and an RSA key")
	}
	profiles, err := registrationUse(ctx, q, old.ID)
	if err == nil && profiles != "" && (old.CAProfileID != next.CAProfileID || !strings.HasPrefix(next.KeyPolicy, "rsa")) {
		err = invalid("SCEP profiles use it as their registration certificate, which needs its CA and an RSA key: %s. Choose another one there first", profiles)
	}
	return err
}

// registrationUse names the SCEP profiles that answer devices with the
// certificate, or returns "".
func registrationUse(ctx context.Context, q store.Querier, certificate string) (string, error) {
	names, err := store.RegistrationProfiles(ctx, q, certificate)
	for i, name := range names {
		names[i] = strconv.Quote(name)
	}
	return strings.Join(names, ", "), err
}

func (a Acting) CreateSCEPProfile(ctx context.Context, in scep.ProfileInput) (scep.Profile, vault.Secret, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return scep.Profile{}, vault.Secret{}, err
	}
	p, secret, err := a.s.SCEP.CreateProfile(ctx, a.who.ID, in)
	return p, secret, scepError(err)
}

// UpdateSCEPProfile stays possible while work is held, so that a profile can
// always be switched off.
func (a Acting) UpdateSCEPProfile(ctx context.Context, id string, in scep.ProfileInput) (scep.Profile, vault.Secret, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return scep.Profile{}, vault.Secret{}, err
	}
	p, secret, err := a.s.SCEP.UpdateProfile(ctx, a.who.ID, id, in)
	return p, secret, scepError(err)
}

func (a Acting) DeleteSCEPProfile(ctx context.Context, id string) error {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return err
	}
	return scepError(a.s.SCEP.DeleteProfile(ctx, a.who.ID, id))
}

func (a Acting) GrantSCEPProfile(ctx context.Context, id string, days int) (scep.Profile, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return scep.Profile{}, err
	}
	p, err := a.s.SCEP.Grant(ctx, a.who.ID, id, days)
	return p, scepError(err)
}

func (a Acting) RevokeSCEPGrant(ctx context.Context, id string) error {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return err
	}
	return scepError(a.s.SCEP.RevokeGrant(ctx, a.who.ID, id))
}

func (a Acting) RotateSCEPChallenge(ctx context.Context, id string) (vault.Secret, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return vault.Secret{}, err
	}
	secret, err := a.s.SCEP.RotateChallenge(ctx, a.who.ID, id)
	return secret, scepError(err)
}

func (a Acting) ReplaceSCEPIntuneCertificate(ctx context.Context, id string) (scep.Profile, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return scep.Profile{}, err
	}
	p, err := a.s.SCEP.ReplaceIntuneCertificate(ctx, a.who.ID, id)
	return p, scepError(err)
}

func (a Acting) CheckSCEPIntune(ctx context.Context, id string) (scep.IntuneCheck, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return scep.IntuneCheck{}, err
	}
	result, err := a.s.SCEP.CheckIntune(ctx, a.who.ID, id)
	return result, scepError(err)
}

// ReadSCEPIntuneProfiles reads what the certificate profiles of Intune can put
// into a name. The answer is for the page only.
func (a Acting) ReadSCEPIntuneProfiles(ctx context.Context, id string) (scep.IntuneProfiles, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return scep.IntuneProfiles{}, err
	}
	result, err := a.s.SCEP.ReadIntuneProfiles(ctx, a.who.ID, id)
	return result, scepError(err)
}

// NewSCEPIntuneMark ends the mark that Intune puts before the device ID and
// makes another one.
func (a Acting) NewSCEPIntuneMark(ctx context.Context, id string) (scep.Profile, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return scep.Profile{}, err
	}
	p, err := a.s.SCEP.NewDeviceMark(ctx, a.who.ID, id)
	return p, scepError(err)
}

// ConfirmSCEPIntuneAssignments accepts the assignments of the Intune profile that
// the administrator was asked about.
func (a Acting) ConfirmSCEPIntuneAssignments(ctx context.Context, id, revision string) (scep.Profile, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return scep.Profile{}, err
	}
	p, err := a.s.SCEP.ConfirmDeviceAssignments(ctx, a.who.ID, id, revision)
	return p, scepError(err)
}

// SCEPIntuneReadScript returns the script that adds the permission for that.
func (a Acting) SCEPIntuneReadScript(ctx context.Context, id string) (scep.IntuneScript, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return scep.IntuneScript{}, err
	}
	script, err := a.s.SCEP.IntuneReadScript(ctx, id)
	return script, scepError(err)
}

// ConnectSCEPIntune saves the app registration that the script set up.
func (a Acting) ConnectSCEPIntune(ctx context.Context, id string, app scep.Intune) (scep.Profile, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return scep.Profile{}, err
	}
	p, err := a.s.SCEP.ConnectIntune(ctx, a.who.ID, id, app)
	return p, scepError(err)
}

// SCEPIntuneScript returns the script that connects a profile to Intune.
func (a Acting) SCEPIntuneScript(ctx context.Context, id string) (scep.IntuneScript, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return scep.IntuneScript{}, err
	}
	script, err := a.s.SCEP.IntuneScript(ctx, id)
	return script, scepError(err)
}

func (a Acting) SCEPChallenges(ctx context.Context, id string) ([]scep.Challenge, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return nil, err
	}
	return a.s.SCEP.Challenges(ctx, id)
}

func (a Acting) CreateSCEPChallenge(ctx context.Context, id string, names []string, uses int, life time.Duration) (scep.Challenge, vault.Secret, error) {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return scep.Challenge{}, vault.Secret{}, err
	}
	c, secret, err := a.s.SCEP.CreateChallenge(ctx, a.who.ID, id, names, uses, life)
	return c, secret, scepError(err)
}

func (a Acting) RevokeSCEPChallenge(ctx context.Context, id, challenge string) error {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return err
	}
	return scepError(a.s.SCEP.RevokeChallenge(ctx, a.who.ID, id, challenge))
}

func (a Acting) SCEPRequests(ctx context.Context, id string) ([]scep.Request, error) {
	if err := a.scepAccess(ctx, authz.Read, false); err != nil {
		return nil, err
	}
	return a.s.SCEP.Requests(ctx, id)
}

// RecordSCEPRevocation stays possible while work is held, because it only stops
// renewals.
func (a Acting) RecordSCEPRevocation(ctx context.Context, id, request string) error {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, false); err != nil {
		return err
	}
	return scepError(a.s.SCEP.RecordRevocation(ctx, a.who.ID, id, request))
}

// ResumeSCEPProfile lets a profile send requests again that stopped after AD CS
// issued a certificate it does not allow.
func (a Acting) ResumeSCEPProfile(ctx context.Context, id string) error {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, true); err != nil {
		return err
	}
	return scepError(a.s.SCEP.Resume(ctx, a.who.ID, id))
}

// SetSCEPWithoutLabel lets one EST profile answer at the address without a
// label as well, or no longer.
func (a Acting) SetSCEPWithoutLabel(ctx context.Context, id string, on bool, current string) error {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, on); err != nil {
		return err
	}
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	return scepError(a.s.SCEP.SetWithoutLabel(ctx, a.who.ID, id, on, current))
}

func (a Acting) DecideSCEPRequest(ctx context.Context, id, request string, approve bool) error {
	if err := a.scepAccess(ctx, authz.ManageEnrollment, approve); err != nil {
		return err
	}
	if approve {
		return scepError(a.s.SCEP.Approve(ctx, a.who.ID, id, request))
	}
	return scepError(a.s.SCEP.Deny(ctx, a.who.ID, id, request))
}
