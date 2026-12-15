package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// The first setup of one service binding (today: LDAPS on a domain
// controller), as the console runs it: a read-only preflight on the host, its
// result, a read-only preview of every check of the start, and the start under
// a single-use approval that a fresh confirmation gives just now. The service
// decides everything; these handlers only carry the request, the
// confirmation and the refusal with its cause.

// bindingPlace is the binding the path names.
func bindingPlace(c *call) (consumer, binding string) {
	return c.id(), c.r.PathValue("bindingId")
}

// requestKeyOf is the request key of a body, or else the Idempotency-Key.
func requestKeyOf(c *call, body string) (string, error) {
	if body = strings.TrimSpace(body); body != "" {
		if !idempotencyKey.MatchString(body) {
			return "", fmt.Errorf("%w: requestKey must be 1 to 128 of A-Z, a-z, 0-9, dot, hyphen, underscore", errBadRequest)
		}
		return body, nil
	}
	return c.key()
}

func (s *Server) preflightBinding(c *call) (int, any, error) {
	var in lifecycle.BindingPreflightInput
	if c.r.ContentLength != 0 {
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
	}
	key, err := requestKeyOf(c, in.RequestKey)
	if err != nil {
		return failed(err)
	}
	in.RequestKey = key
	consumer, binding := bindingPlace(c)
	view, err := s.as(c).PreflightBinding(c.r.Context(), consumer, binding, in)
	if err != nil {
		return initializationRefused(err)
	}
	// Queued, or the job of the same request: the result comes later.
	return http.StatusAccepted, view, nil
}

func (s *Server) bindingPreflight(c *call) (int, any, error) {
	consumer, binding := bindingPlace(c)
	view, err := s.as(c).BindingPreflight(c.r.Context(), consumer, binding, c.r.PathValue("jobId"))
	if err != nil {
		return initializationRefused(err)
	}
	return ok(view)
}

func (s *Server) previewBindingInitialization(c *call) (int, any, error) {
	var in lifecycle.BindingInitializationInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	consumer, binding := bindingPlace(c)
	p, err := s.as(c).PreviewBindingInitialization(c.r.Context(), consumer, binding, in)
	if err != nil {
		return initializationRefused(err)
	}
	return ok(p)
}

// initializationRequest is what a person confirms: exactly this first setup
// of this binding, for this reason. A Microsoft re-sign-in is bound to it.
type initializationRequest struct {
	Action     string `json:"action"`
	ConsumerID string `json:"consumerId"`
	BindingID  string `json:"bindingId"`
	Preflight  string `json:"preflight"`
	VersionID  string `json:"versionId"`
	Mode       string `json:"mode"`
	Baseline   string `json:"baseline"`
	Reason     string `json:"reason"`
}

func initializationProof(consumer, binding string, in lifecycle.BindingInitializationInput, reason string) initializationRequest {
	return initializationRequest{Action: approval.ActionInitializeBinding, ConsumerID: consumer, BindingID: binding,
		Preflight: strings.TrimSpace(in.Preflight), VersionID: strings.TrimSpace(in.VersionID), Mode: strings.TrimSpace(in.Mode),
		Baseline: strings.TrimSpace(in.Baseline), Reason: strings.TrimSpace(reason)}
}

// readyForInitialization runs the preview and refuses a first setup that
// cannot start now, before a person is asked to confirm it.
func (s *Server) readyForInitialization(c *call, consumer, binding string, in lifecycle.BindingInitializationInput) (int, any, error) {
	p, err := s.as(c).PreviewBindingInitialization(c.r.Context(), consumer, binding, in)
	if err != nil {
		return initializationRefused(err)
	}
	if p.Ready {
		return 0, nil, nil
	}
	first := p.Blockers[0]
	return http.StatusConflict, initializationBlocked{Error: first.Message, Cause: blockerCause(first), Blockers: p.Blockers}, nil
}

type initializationBlocked struct {
	Error    string                            `json:"error"`
	Cause    *causeView                        `json:"cause,omitempty"`
	Blockers []lifecycle.InitializationBlocker `json:"blockers"`
}

func blockerCause(b lifecycle.InitializationBlocker) *causeView {
	if b.Code == "" {
		return nil
	}
	return newCause(cause.Cause{Code: b.Code}, false, "warning")
}

type initializationStartBody struct {
	lifecycle.BindingInitializationStart
	Password secretField `json:"password"`
	ReauthID string      `json:"reauthId"`
	// ConfirmWithSession is named only to be refused: the first setup of a
	// binding never stands on the session's earlier confirmation.
	ConfirmWithSession bool `json:"confirmWithSession"`
}

func (s *Server) startBindingInitialization(c *call) (int, any, error) {
	var in initializationStartBody
	defer in.Password.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.ConfirmWithSession {
		return failed(fmt.Errorf("%w: the first setup of a binding is confirmed with a fresh sign-in; the session's earlier confirmation is not used", errBadRequest))
	}
	if strings.TrimSpace(in.Reason) == "" {
		return failed(fmt.Errorf("%w: say why this first setup is made", errBadRequest))
	}
	key, err := requestKeyOf(c, in.RequestKey)
	if err != nil {
		return failed(err)
	}
	in.RequestKey = key
	consumer, binding := bindingPlace(c)
	if status, body, err := s.readyForInitialization(c, consumer, binding, in.BindingInitializationInput); status != 0 || err != nil {
		return status, body, err
	}
	ctx, err := s.actionConfirmation(c, in.Password, in.ReauthID, authn.PurposeApproval, approval.ActionInitializeBinding,
		initializationProof(consumer, binding, in.BindingInitializationInput, in.Reason))
	if err != nil {
		return failed(err)
	}
	started, err := s.as(c).StartBindingInitialization(ctx, consumer, binding, in.BindingInitializationStart)
	if err != nil {
		return initializationRefused(err)
	}
	out := initializationStarted{ApprovalID: started.ApprovalID, Job: viewJob(started.Job)}
	if d := started.Deployment; d.ID != "" {
		out.Deployment = &initializationDeployment{ID: d.ID, State: d.State, Stage: d.Stage, Mode: d.Mode, CertificateID: d.CertificateID,
			ConsumerID: d.ConsumerID, VersionID: d.VersionID, JobID: d.JobID}
	}
	return made(out)
}

type initializationStarted struct {
	ApprovalID string                    `json:"approvalId"`
	Deployment *initializationDeployment `json:"deployment,omitempty"`
	Job        jobView                   `json:"job"`
}

// initializationDeployment names the delivery of a started first setup; its
// full view is GET /api/v1/deployments/{id}.
type initializationDeployment struct {
	ID            string `json:"id"`
	State         string `json:"state"`
	Stage         string `json:"stage"`
	Mode          string `json:"mode"`
	CertificateID string `json:"certificateId"`
	ConsumerID    string `json:"consumerId"`
	VersionID     string `json:"versionId"`
	JobID         string `json:"jobId"`
}

// reauthBindingInitialization starts the Microsoft re-sign-in that confirms
// exactly one first setup. It asks only when the first setup could start.
func (s *Server) reauthBindingInitialization(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in struct {
		lifecycle.BindingInitializationInput
		Reason string `json:"reason"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if strings.TrimSpace(in.Reason) == "" {
		return failed(fmt.Errorf("%w: say why this first setup is made", errBadRequest))
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	consumer, binding := bindingPlace(c)
	if status, body, err := s.readyForInitialization(c, consumer, binding, in.BindingInitializationInput); status != 0 || err != nil {
		return status, body, err
	}
	departure, err := f.StartConfirmation(c.r.Context(), authn.PurposeApproval, c.user, c.token,
		initializationProof(consumer, binding, in.BindingInitializationInput, in.Reason))
	return s.leaveToConfirm(c, departure, err)
}

// initializationRefused answers a refusal of the first setup with its cause,
// so that the console can name the next step without parsing the message.
// Everything else is answered as any error.
func initializationRefused(err error) (int, any, error) {
	why := cause.Of(err)
	if why.Code == "" {
		return failed(err)
	}
	var status int
	switch {
	case errors.Is(err, lifecycle.ErrConflict), errors.Is(err, approval.ErrUnavailable):
		status = http.StatusConflict
	case errors.Is(err, lifecycle.ErrInvalid), errors.Is(err, approval.ErrInvalid):
		status = http.StatusBadRequest
	default:
		return failed(err)
	}
	return status, struct {
		Error string     `json:"error"`
		Cause *causeView `json:"cause"`
	}{err.Error(), newCause(why, false, "warning")}, nil
}
