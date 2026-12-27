package httpapi

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

type approvalView struct {
	ID               string         `json:"id"`
	RevokeName       string         `json:"revokeName"`
	Kind             string         `json:"kind"`
	State            string         `json:"state"`
	Action           string         `json:"action"`
	Objects          []approval.Ref `json:"objects"`
	CertificateID    string         `json:"certificateId"`
	CAProfileID      string         `json:"caProfileId"`
	BindingIDs       []string       `json:"bindingIds"`
	Actions          []string       `json:"actions"`
	Reason           string         `json:"reason"`
	CreatedBy        string         `json:"createdBy"`
	CreatedAt        *string        `json:"createdAt"`
	ExpiresAt        *string        `json:"expiresAt"`
	UsedAt           *string        `json:"usedAt"`
	UsedBy           string         `json:"usedBy"`
	RevokedAt        *string        `json:"revokedAt"`
	RevokedBy        string         `json:"revokedBy"`
	CreatedByName    string         `json:"createdByName"`
	RevokedByName    string         `json:"revokedByName"`
	SupersededBy     string         `json:"supersededBy"`
	ConfirmedBy      string         `json:"confirmedBy,omitempty"`
	ConfirmedByName  string         `json:"confirmedByName,omitempty"`
	ApproverDisabled bool           `json:"approverDisabled,omitempty"`
	// EnrollmentAgentIDs are the AD CS agents a standing approval names.
	EnrollmentAgentIDs []string `json:"enrollmentAgentIds,omitempty"`
	Auto               bool     `json:"auto,omitempty"`
	Via                string   `json:"via,omitempty"`

	TemplateVersionLabels map[string]string `json:"templateVersionLabels,omitempty"`
}

func revokeApprovalName(a approval.Approval, names map[string]string) string {
	if name := names[a.CertificateID]; name != "" {
		return name
	}
	for _, kind := range []string{"certificate", "version", "acme_profile", "scep_profile", "deployment", "job"} {
		for _, ref := range a.Objects {
			if ref.Type == kind && names[ref.ID] != "" {
				return names[ref.ID]
			}
		}
	}
	for _, ref := range a.Objects {
		if name := names[ref.ID]; name != "" {
			return name
		}
	}
	if a.Action != "" {
		return a.Action
	}
	return "Unattended renewal"
}

func (s *Server) viewApproval(a approval.Approval, names map[string]string) approvalView {
	return approvalView{ID: a.ID, RevokeName: revokeApprovalName(a, names), Kind: a.Kind, State: a.Status(s.Service.Clock.Now()), Action: a.Action, Objects: list(a.Objects),
		TemplateVersionLabels: templateVersionLabels(a.Objects, names),
		CertificateID:         a.CertificateID, CAProfileID: a.CAProfileID, BindingIDs: list(a.BindingIDs), Actions: list(a.Actions), Reason: a.Reason,
		CreatedBy: a.CreatedBy, CreatedAt: stamp(a.Created), ExpiresAt: stamp(a.Expires), UsedAt: stamp(a.Used), UsedBy: a.UsedBy,
		RevokedAt: stamp(a.Revoked), RevokedBy: a.RevokedBy, CreatedByName: names[a.CreatedBy], RevokedByName: names[a.RevokedBy],
		SupersededBy: a.SupersededBy, Auto: a.Auto, Via: a.Via, ConfirmedBy: a.ConfirmedBy(), ConfirmedByName: names[a.ConfirmedBy()],
		ApproverDisabled: a.ApproverDisabled, EnrollmentAgentIDs: a.EnrollmentAgents()}
}

func templateVersionLabels(refs []approval.Ref, names map[string]string) map[string]string {
	labels := make(map[string]string)
	for _, ref := range refs {
		if label := names[ref.ID]; ref.Type == approval.TemplateVersionType && label != "" {
			labels[ref.ID] = label
		}
	}
	return labels
}

func (s *Server) approvalNames(c *call, approvals ...approval.Approval) (map[string]string, error) {
	ids := []string{c.user.ID}
	for _, a := range approvals {
		ids = append(ids, a.CertificateID, a.CreatedBy, a.RevokedBy, a.ConfirmedBy())
		for _, ref := range a.Objects {
			ids = append(ids, ref.ID)
		}
		ids = append(ids, a.EnrollmentAgents()...)
	}
	return s.objectNames(c, ids)
}

func (s *Server) listApprovals(c *call) (int, any, error) {
	all, err := s.Service.Approvals.List(c.r.Context())
	if err != nil {
		return failed(err)
	}
	global := authz.VisibleOwner(c.r.Context(), "")
	var names map[string]string
	if global {
		names, err = s.approvalNames(c, all...)
		if err != nil {
			return failed(err)
		}
	}
	out := make([]approvalView, 0, len(all))
	for _, a := range all {
		if !global {
			view, visible, err := s.teamApprovalView(c, a)
			if err != nil {
				return failed(err)
			}
			if visible {
				out = append(out, view)
			}
			continue
		}
		out = append(out, s.viewApproval(a, names))
	}
	labels, err := s.approvalLabels(c.r.Context(), out, names)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"approvals": out, "limits": lifetimeLimits(), "objectLabels": labels})
}

// createApproval gives an approval. It is the one place where a production
// action is allowed: so it takes a person at the console (a session, never a
// token of any other kind) with a current confirmation.
func (s *Server) createApproval(c *call) (int, any, error) {
	var in struct {
		Password secretField `json:"password"`
		ReauthID string      `json:"reauthId"`
		oldConfirmation
		approvalRequest
	}
	defer in.Password.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.fromSetup(c, &in.approvalRequest); err != nil {
		return failed(err)
	}
	if err := in.check(); err != nil {
		return failed(err)
	}
	// An approval that cannot be given is refused before the person is asked.
	if err := s.Service.Approvals.CheckCreate(c.r.Context(), s.db(), c.user.ID, in.input()); err != nil {
		return failed(err)
	}
	action := in.Action
	if in.Kind == approval.Standing {
		action = approval.Standing
	}
	ctx, err := s.actionConfirmation(c, in.Password, in.ReauthID, authn.PurposeApproval, action, in.canonical())
	if err != nil {
		return failed(err)
	}
	names, err := s.approvalNames(c, approval.Approval{CertificateID: in.CertificateID, Objects: in.Objects})
	if err != nil {
		return failed(err)
	}
	a, err := s.as(c).CreateApproval(ctx, in.input())
	if err != nil {
		return failed(err)
	}
	return made(s.viewApproval(a, names))
}

func (s *Server) revokeApproval(c *call) (int, any, error) {
	var in typedConfirmation
	if c.r.ContentLength != 0 {
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
	}
	a, err := s.Service.Approvals.Get(c.r.Context(), s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	names, err := s.approvalNames(c, a)
	if err != nil {
		return failed(err)
	}
	if err := requireTypedName("revoke", in.TypedName, revokeApprovalName(a, names)); err != nil {
		return failed(err)
	}
	if err := s.as(c).RevokeApproval(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	a, err = s.Service.Approvals.Get(c.r.Context(), s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(s.viewApproval(a, names))
}

// oldConfirmation is accepted and ignored: an older client asked with it to use
// its sign-in, which now counts without asking.
type oldConfirmation struct {
	ConfirmWithSession bool `json:"confirmWithSession"`
}

type typedConfirmation struct {
	TypedName string `json:"typedName"`
}

func requireTypedName(action, typed, expected string) error {
	if approval.RuleFor(action).TypedName && (expected == "" || !strings.EqualFold(strings.TrimSpace(typed), expected)) {
		return fmt.Errorf("%w: type the name of the object to confirm this action", errBadRequest)
	}
	return nil
}

type standingConfirmationRequest struct {
	RemoveEndDate bool `json:"removeEndDate"`
}

func (s *Server) confirmStandingApproval(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in struct {
		Password secretField `json:"password"`
		ReauthID string      `json:"reauthId"`
		standingConfirmationRequest
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	defer in.Password.value.Zero()
	ctx := c.r.Context()
	expected, err := s.Service.Approvals.CheckStandingConfirmation(ctx, s.db(), c.id(), in.RemoveEndDate)
	if err != nil {
		return failed(err)
	}
	action := "reconfirm_standing"
	if in.RemoveEndDate {
		action = "remove_end_date"
	}
	ctx, err = s.actionConfirmation(c, in.Password, in.ReauthID, authn.PurposeApproval, action, expected)
	if err != nil {
		return failed(err)
	}
	current, err := s.Service.Approvals.Get(ctx, s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	names, err := s.approvalNames(c, current)
	if err != nil {
		return failed(err)
	}
	a, err := s.as(c).ConfirmStandingApproval(ctx, expected)
	if err != nil {
		return failed(err)
	}
	return ok(s.viewApproval(a, names))
}

func (s *Server) reauthStandingApproval(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	var in standingConfirmationRequest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	ctx := c.r.Context()
	expected, err := s.Service.Approvals.CheckStandingConfirmation(ctx, s.db(), c.id(), in.RemoveEndDate)
	if err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeApproval, expected)
	return s.leaveToConfirm(c, departure, err)
}

type approvalLifetime struct {
	DefaultMinutes *int `json:"defaultMinutes"`
	MaximumMinutes *int `json:"maximumMinutes"`
}

type approvalLimits struct {
	SingleUse approvalLifetime `json:"singleUse"`
	Standing  approvalLifetime `json:"standing"`
}

func lifetimeLimits() approvalLimits {
	def, max := int(approval.DefaultSingleUseTTL.Minutes()), int(approval.MaxSingleUseTTL.Minutes())
	return approvalLimits{
		SingleUse: approvalLifetime{&def, &max},
	}
}

type needView struct {
	Action            string         `json:"action"`
	Production        bool           `json:"production"`
	ProductionObjects []string       `json:"productionObjects"`
	Required          string         `json:"required"`
	Covered           bool           `json:"covered"`
	CoveredBy         string         `json:"coveredBy"`
	CoveredByKind     string         `json:"coveredByKind"`
	Named             []approval.Ref `json:"named"`
	PolicyVersion     string         `json:"policyVersion,omitempty"`
	// Places are what a rollback restores: every place the delivery changed.
	Places          []approval.Place      `json:"places"`
	DeliveryNotices []string              `json:"deliveryNotices,omitempty"`
	Message         string                `json:"message"`
	Limits          approvalLimits        `json:"limits"`
	Reissue         *approval.ReissuePlan `json:"reissue,omitempty"`
	// EnrollmentAgent is the agent that gets a resubmitted AD CS request.
	EnrollmentAgent *adcsAgentView `json:"enrollmentAgent,omitempty"`

	TemplateVersionLabels map[string]string `json:"templateVersionLabels,omitempty"`
}

func viewNeed(sc approval.Scope, n approval.Need) needView {
	v := needView{Action: sc.Action, Production: n.Production, ProductionObjects: list(n.ProductionObjects), Required: n.Required,
		Covered: n.Covered(), Named: list(n.Named), Places: list(n.Places), Message: n.Message, Limits: lifetimeLimits()}
	if n.Covering != nil {
		v.CoveredBy, v.CoveredByKind = n.Covering.ID, n.Covering.Kind
	}
	return v
}

// previewApproval answers "what approval would this action need".
func (s *Server) previewApproval(c *call) (int, any, error) {
	var in struct {
		Action        string                       `json:"action"`
		CAProfileID   string                       `json:"caProfileId"`
		ACMEProfileID string                       `json:"acmeProfileId"`
		ACMEAccountID string                       `json:"acmeAccountId"`
		SCEPProfileID string                       `json:"scepProfileId"`
		GrantDays     int                          `json:"grantDays"`
		ReasonCode    *int                         `json:"reasonCode"`
		CAFingerprint string                       `json:"caFingerprint"`
		SignedCA      *issuingca.SignedCertificate `json:"signedCa"`
		CAPolicy      *lifecycle.CAPolicyInput     `json:"caPolicy"`
		VersionID     string                       `json:"versionId"`
		CertificateID string                       `json:"certificateId"`
		ConsumerID    string                       `json:"consumerId"`
		BindingID     string                       `json:"bindingId"`
		DeploymentID  string                       `json:"deploymentId"`
		ConnectionID  string                       `json:"connectionProfileId"`
		DNSProfileID  string                       `json:"dnsProfileId"`
		JobID         string                       `json:"jobId"`
		WorkerHostID  string                       `json:"workerHostId"`
		// AdoptionEnvironment is the environment chosen for an unassigned
		// adoption request; ignored for every other question.
		AdoptionEnvironment string                       `json:"adoptionEnvironment"`
		WindowsRoles        string                       `json:"windowsRoles"`
		AgentVersion        string                       `json:"agentVersion"`
		AgentSHA256         string                       `json:"agentSha256"`
		MCPPreview          bool                         `json:"mcpPreview"`
		TemplateAssignment  lifecycle.TemplateAssignment `json:"templateAssignment"`
		// BindingKind and BindingParams are the place a pairing would create.
		BindingKind   string            `json:"bindingKind"`
		BindingParams map[string]string `json:"bindingParams"`
		// FirstDelivery says that the pairing also asks for the first delivery.
		FirstDelivery bool `json:"firstDelivery"`
		// The new device of a replacement, as its check showed it.
		Device      string   `json:"device"`
		DeviceKey   string   `json:"deviceKey"`
		DeviceRoots []string `json:"deviceRoots"`
		// The root certificate and the computers that are to trust it.
		TrustRoot     string   `json:"trustRoot"`
		WorkerHostIDs []string `json:"workerHostIds"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	question := lifecycle.ApprovalQuestion{Action: in.Action, CertificateID: in.CertificateID, ConsumerID: in.ConsumerID,
		BindingID: in.BindingID, DeploymentID: in.DeploymentID, ConnectionID: in.ConnectionID, DNSID: in.DNSProfileID, JobID: in.JobID, WorkerHostID: in.WorkerHostID,
		AdoptionEnvironment: in.AdoptionEnvironment, WindowsRoles: in.WindowsRoles, AgentVersion: in.AgentVersion, AgentSHA256: in.AgentSHA256,
		CAProfileID: in.CAProfileID, ACMEProfileID: in.ACMEProfileID, ACMEAccountID: in.ACMEAccountID, SCEPProfileID: in.SCEPProfileID, GrantDays: in.GrantDays, CAFingerprint: in.CAFingerprint, SignedCA: in.SignedCA, CAPolicy: in.CAPolicy,
		RevocationReason: in.ReasonCode, VersionID: in.VersionID, BindingKind: in.BindingKind, BindingParams: in.BindingParams, FirstDelivery: in.FirstDelivery, MCPPreview: in.MCPPreview,
		TemplateAssignment: in.TemplateAssignment, Device: in.Device, DeviceKey: in.DeviceKey, DeviceRoots: in.DeviceRoots, TrustRoot: in.TrustRoot, WorkerHostIDs: in.WorkerHostIDs}
	if err := s.checkTeamApprovalQuestion(c, question); err != nil {
		return failed(err)
	}
	switch in.Action {
	case approval.ActionIssue, approval.ActionForceRenew, approval.ActionReissueDeliver:
		// Nobody approves an order that the CA profile is known to refuse.
		if err := s.Service.CheckOrderNames(c.r.Context(), in.CertificateID); err != nil {
			return failed(err)
		}
	}
	if in.Action == approval.Standing {
		p, err := s.Service.PreviewStanding(c.r.Context(), in.CertificateID)
		if err != nil {
			return failed(err)
		}
		return ok(struct {
			Action string `json:"action"`
			lifecycle.StandingPreview
			Limits approvalLimits `json:"limits"`
		}{approval.Standing, p, lifetimeLimits()})
	}
	if in.Action == approval.ActionReissueDeliver {
		plan, err := s.Service.Approvals.PlanReissue(c.r.Context(), s.db(), in.CertificateID)
		if err != nil {
			return failed(err)
		}
		required := "none"
		if plan.Production && len(plan.Targets) > 0 {
			required = "single_use"
		}
		v := viewNeed(approval.Scope{Action: in.Action}, approval.Need{Production: plan.Production, Named: plan.Objects, Required: required})
		v.Reissue = &plan
		if v.DeliveryNotices, err = s.Service.ApprovalDeliveryNotices(c.r.Context(), question, approval.Scope{}, plan.Targets); err != nil {
			return failed(err)
		}
		if v.PolicyVersion, err = s.Service.Approvals.PolicyVersion(c.r.Context(), s.db(), in.Action, plan.Objects); err != nil {
			return failed(err)
		}
		return ok(v)
	}
	sc, n, err := s.Service.WhatApproval(c.r.Context(), question)
	if err != nil {
		return failed(err)
	}
	v := viewNeed(sc, n)
	if v.DeliveryNotices, err = s.Service.ApprovalDeliveryNotices(c.r.Context(), question, sc, nil); err != nil {
		return failed(err)
	}
	if v.PolicyVersion, err = s.Service.Approvals.PolicyVersion(c.r.Context(), s.db(), sc.Action, n.Named); err != nil {
		return failed(err)
	}
	if !authz.VisibleOwner(c.r.Context(), "") {
		v.ProductionObjects = []string{}
		v.Named = []approval.Ref{}
		v.Message = "No approval is required."
		if !v.Covered {
			v.Message = "A global administrator must approve this action."
		} else if n.Covering != nil {
			v.Message = "An approval covers this action."
		}
		return ok(v)
	}
	if sc.Action == approval.ActionADCSResubmit {
		ca, err := store.GetCAProfile(c.r.Context(), s.db(), sc.CAProfile)
		if err != nil {
			return failed(err)
		}
		agent, err := s.viewADCSAgent(c.r.Context(), sc.WorkerHost, ca.Environment)
		if err != nil {
			return failed(err)
		}
		v.EnrollmentAgent = &agent
	}
	var templateVersions []string
	for _, ref := range n.Named {
		if ref.Type == approval.TemplateVersionType {
			templateVersions = append(templateVersions, ref.ID)
		}
	}
	if len(templateVersions) != 0 {
		names, err := s.objectNames(c, templateVersions)
		if err != nil {
			return failed(err)
		}
		v.TemplateVersionLabels = templateVersionLabels(n.Named, names)
	}
	return ok(v)
}

func (s *Server) reauthenticate(c *call, password secretField) error {
	defer password.value.Zero()
	if c.token == "" {
		return errForbidden
	}
	if password.value.IsZero() {
		return confirmationNeeded{"password is required: type your own password again"}
	}
	refund, err := s.console(c).admitConfirmation(c)
	if err != nil {
		return err
	}
	if err := s.Auth.Reauthenticate(c.r.Context(), c.user, password.value, source(c.r)); err != nil {
		if errors.Is(err, authn.ErrCredentials) {
			return errReauth
		}
		return err
	}
	refund()
	return nil
}

var (
	errTooManyRequests = errors.New("too many attempts from this address; wait and try again")
	errReauth          = errors.New("the password is wrong")
)
