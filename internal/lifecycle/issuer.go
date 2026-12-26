package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

const issueSourceParam = "issue_source"

// IssuanceHandler selects the issuer from the source persisted with the job,
// so the step list is stable through retries and restarts.
func (s *Service) IssuanceHandler() engine.Handler {
	return s.issuers()
}

func (s *Service) issuers() issueSources {
	var transport adcs.Transport
	if s.Workers != nil {
		transport = s.Workers
	}
	agent := &adcs.Issuer{DB: s.DB, Clock: s.Clock, Keys: s.Keys, Audit: s.Audit, Approvals: s.Approvals, Environments: s.Environments, Transport: transport}
	agent.Devices = func() adcs.Devices { // the engine keeps this issuer, and SCEP starts after it
		if s.SCEP == nil {
			return nil
		}
		return s.SCEP
	}
	return issueSources{first: s.keySteps, handlers: map[string]engine.Handler{store.CASourceACME: s.Issuer, store.CASourceVernimp: s.IssuingCA, store.CASourceADCS: agent}}
}

type issueSources struct {
	first    func(engine.Job) []engine.Step // what comes before the steps of the issuer
	handlers map[string]engine.Handler
}

func (sources issueSources) forJob(j engine.Job) engine.Handler {
	return sources.bySource(j.Params[issueSourceParam])
}

func (sources issueSources) bySource(source string) engine.Handler {
	if source == "" {
		source = store.CASourceACME // issue jobs created before source selection
	}
	if h := sources.handlers[source]; h != nil {
		return h
	}
	return unknownIssuer{}
}

func (sources issueSources) Steps(j engine.Job) []engine.Step {
	return append(sources.first(j), sources.forJob(j).Steps(j)...)
}

// SlowRecovery applies within one scheduled renewal, never to a new order
// requested by an operator or to the spacing between renewal jobs.
func (sources issueSources) SlowRecovery(j engine.Job) bool {
	return j.Kind == acme.Kind && j.Params["action"] == approval.ActionRenew
}

func (sources issueSources) Gate(ctx context.Context, j engine.Job, step string) error {
	return sources.forJob(j).Gate(ctx, j, step)
}

func (sources issueSources) Rejected(ctx context.Context, j engine.Job, step string, err *remote.Error) error {
	return sources.forJob(j).Rejected(ctx, j, step, err)
}

func (sources issueSources) Finished(ctx context.Context, j engine.Job, step string, err error) error {
	return sources.forJob(j).Finished(ctx, j, step, err)
}

func (sources issueSources) Retrying(ctx context.Context, tx *sql.Tx, j engine.Job) ([]string, error) {
	if err := checkKeyNotReplaced(ctx, tx, j); err != nil {
		return nil, err
	}
	return sources.forJob(j).Retrying(ctx, tx, j)
}

// IssueRecovery says for failed or parked ACME and AD CS orders what a retry
// can do: "closed" is one that the server always refuses.
func (s *Service) IssueRecovery(ctx context.Context, jobs []engine.Job) (map[string]string, error) {
	var ids, atADCS []string
	for _, j := range jobs {
		if j.Kind != acme.Kind || j.State != engine.JobFailed && j.State != engine.JobNeedsAttention {
			continue
		}
		switch j.Params[issueSourceParam] {
		case "", store.CASourceACME:
			ids = append(ids, j.ID)
		case store.CASourceADCS:
			atADCS = append(atADCS, j.ID)
		}
	}
	out, err := acme.RecoveryStates(ctx, s.DB.SQL(), ids)
	if err != nil {
		return nil, err
	}
	closed, err := adcs.ClosedOrders(ctx, s.DB.SQL(), atADCS)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = map[string]string{}
	}
	for id := range closed {
		out[id] = "closed"
	}
	return out, nil
}

type unknownIssuer struct{}

func (unknownIssuer) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "unknown_issuer", Do: refuseUnknownIssuer}}
}

func refuseUnknownIssuer(context.Context, engine.Job) error {
	return remote.Errorf(remote.Terminal, "the issuance job names an unknown CA source")
}

func (unknownIssuer) Gate(ctx context.Context, j engine.Job, _ string) error {
	return refuseUnknownIssuer(ctx, j)
}

func (unknownIssuer) Rejected(context.Context, engine.Job, string, *remote.Error) error {
	return nil
}

func (unknownIssuer) Finished(context.Context, engine.Job, string, error) error {
	return nil
}

func (unknownIssuer) Retrying(ctx context.Context, _ *sql.Tx, j engine.Job) ([]string, error) {
	return nil, refuseUnknownIssuer(ctx, j)
}

func (s *Service) issueParams(ctx context.Context, c store.Certificate, action string) (map[string]string, error) {
	source, err := acmeserver.CertificateSource(ctx, s.DB.SQL(), c.ID)
	if err != nil {
		return nil, err
	}
	if source.Source != "" {
		return nil, conflictf("renew this certificate through its ACME, SCEP or EST client or by signing a new CSR")
	}
	if err := checkProfilesInUse(ctx, s.DB.SQL(), c.CAProfileID, c.DNSProfileIDs); err != nil {
		return nil, err
	}
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), c.CAProfileID)
	if err != nil {
		return nil, err
	}
	if ca.Source == store.CASourceManual {
		return nil, invalid("download the manual CSR and upload the signed certificate")
	}
	params := map[string]string{acme.ParamCertificate: c.ID, "action": action, issueSourceParam: ca.Source}
	if c.TemplateVersionID != "" {
		params[templates.JobVersionParam] = c.TemplateVersionID
	}
	custody, err := store.CertificateKeyCustody(ctx, s.DB.SQL(), c.ID)
	if err != nil {
		return nil, err
	}
	if custody.ConnectionID != "" {
		params[keyConnectionParam] = custody.ConnectionID
	}
	return params, nil
}

func (s *Service) issueMayHaveSubmitted(ctx context.Context, job engine.Job) (bool, error) {
	if h, ok := s.issuers().forJob(job).(issuerSubmission); ok {
		return h.SubmissionUnresolved(ctx, s.DB.SQL(), job.ID)
	}
	return s.uncollectedOrder(ctx, s.DB.SQL(), job)
}

// A failed download can release the open-order lock even though the CA may
// have issued the leaf. The job that owns it can still collect it on retry.
func (s *Service) uncollectedOrder(ctx context.Context, q store.Querier, job engine.Job) (bool, error) {
	type collector interface {
		UncollectedIn(context.Context, store.Querier, string) (bool, error)
	}
	if h, ok := s.issuers().forJob(job).(collector); ok {
		return h.UncollectedIn(ctx, q, job.ID)
	}
	return false, nil
}

// errCollectFirst refuses an order while the CA may hold the certificate of the
// previous one. A person reads it, so it names no job.
var errCollectFirst = conflictf("the previous order was sent to the CA. Retry it to collect its certificate before ordering another")

// Check inside admission, including jobs with a different idempotency key.
// Return the same snapshot for force renewal to retire any replaceable jobs.
func (s *Service) checkIssueOwner(ctx context.Context, q store.Querier, certificateID, jobID string) ([]engine.Job, error) {
	if err := requireUnarchived(ctx, q, certificateID); err != nil {
		return nil, err
	}
	jobs, err := s.Engine.JobsOfIn(ctx, q, acme.Kind, certificateID)
	if err != nil {
		return nil, err
	}
	for _, other := range jobs {
		if other.ID != jobID && (other.State == engine.JobRunning || other.State == engine.JobQueued) {
			return nil, conflictf("another order of this certificate is still running")
		}
	}
	pending, err := acme.CollectionJob(ctx, q, certificateID)
	if err != nil {
		return nil, err
	}
	if pending != "" && pending != jobID {
		return nil, errCollectFirst
	}
	submitted := pending != ""
	for _, own := range jobs {
		if h, ok := s.issuers().forJob(own).(issuerSubmission); ok && own.ID == jobID {
			if submitted, err = h.SubmissionUnresolved(ctx, q, jobID); err != nil {
				return nil, err
			}
		}
	}
	if submitted { // Collecting what the CA has issued orders nothing.
		return jobs, nil
	}
	if leaked, err := store.LeakedRequest(ctx, q, certificateID); err != nil {
		return nil, err
	} else if leaked {
		return nil, conflictf("%s", cause.KeyLeakedReason())
	}
	return jobs, nil
}

// RenewalHold says why nobody can renew this certificate now, or nothing: an
// order, a delivery or a roll back of it is open. It is the reason of the
// disabled button and that of the refusal. except is the job of the renewal
// itself. A delivery that stopped or waits for a person holds nothing.
func (s *Service) RenewalHold(ctx context.Context, q store.Querier, certificateID, except string) (string, error) {
	jobs, err := s.Engine.JobsOfIn(ctx, q, acme.Kind, certificateID)
	if err != nil {
		return "", err
	}
	for _, j := range jobs {
		if j.ID != except && (j.State == engine.JobQueued || j.State == engine.JobRunning) {
			return "An order is already in progress.", nil
		}
	}
	if pending, err := acme.CollectionJob(ctx, q, certificateID); err != nil {
		return "", err
	} else if pending != "" {
		return "Collect the submitted order first.", nil
	}
	for _, j := range jobs {
		h, ok := s.issuers().forJob(j).(replacementConflict)
		if !ok || j.State != engine.JobNeedsAttention {
			continue
		}
		if open, err := h.SubmissionUnresolved(ctx, q, j.ID); err != nil {
			return "", err
		} else if open {
			return h.ReplacementConflict(ctx, q, j.ID)
		}
	}
	var version string
	var back bool
	err = q.QueryRowContext(ctx, `SELECT d.version_id,d.rollback_job_id=j.id FROM deployments d JOIN jobs j ON j.id IN (d.job_id,d.rollback_job_id)
		WHERE d.certificate_id=? AND j.state IN ('queued','running') ORDER BY 2 DESC,j.rowid LIMIT 1`, certificateID).Scan(&version, &back)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	versions, err := store.ListVersions(ctx, q, certificateID)
	if err != nil {
		return "", err
	}
	name := "A version"
	for _, v := range versions {
		if v.ID == version {
			name = fmt.Sprintf("Version %d", v.Number)
		}
	}
	if back {
		return name + " is being rolled back. Renew when that has ended.", nil
	}
	return name + " is being delivered. Renew when that has ended, or stop the delivery first.", nil
}

// CurrentIssueJob follows the same priority as admission. A stalled download
// can be older than a later stopped attempt on servers upgraded in place.
func (s *Service) CurrentIssueJob(ctx context.Context, certificateID string) (engine.Job, error) {
	return CurrentIssueJobIn(ctx, s.DB.SQL(), certificateID)
}

// CurrentIssueJobIn checks the same priority inside the caller's transaction.
func CurrentIssueJobIn(ctx context.Context, q store.Querier, certificateID string) (engine.Job, error) {
	pending, err := acme.CollectionJob(ctx, q, certificateID)
	if err != nil {
		return engine.Job{}, err
	}
	if pending == "" {
		if pending, err = store.OutstandingADCSJob(ctx, q, certificateID); err != nil {
			return engine.Job{}, err
		}
	}
	return engine.CurrentJobOfIn(ctx, q, acme.Kind, certificateID, pending)
}

func (s *Service) abandonIssue(ctx context.Context, q store.Querier, job engine.Job) error {
	if h, ok := s.issuers().forJob(job).(issuerSubmission); ok {
		live, err := h.SubmissionUnresolved(ctx, q, job.ID)
		if live {
			return acme.ErrFinalised
		}
		return err
	}
	return s.Issuer.AbandonIn(ctx, q, job.ID)
}

// replacementConflict is an issuer that says what to do about a request it still holds.
type replacementConflict interface {
	SubmissionUnresolved(context.Context, store.Querier, string) (bool, error)
	ReplacementConflict(context.Context, store.Querier, string) (string, error)
}

type issuerSubmission interface {
	SubmissionUnresolved(context.Context, store.Querier, string) (bool, error)
	SubmissionOutcomeOpen(context.Context, store.Querier, string) (bool, error)
	StopsAutomaticRetry(engine.Job) bool
	BlocksAutomaticReplacement(context.Context, string) (bool, error)
	RenewalFailureCondition(engine.Job) string
}

type issuerRenewalPeriod interface {
	RenewalPeriod(context.Context, store.Querier, string) (time.Duration, error)
}
