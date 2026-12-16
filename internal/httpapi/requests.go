package httpapi

import (
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const approveCertificateRequest = "approve_certificate_request"

type portalRequestView struct {
	Progress              string   `json:"progress,omitempty"`
	BindingID             string   `json:"bindingId,omitempty"`
	DeliveryID            string   `json:"deliveryId,omitempty"`
	ID                    string   `json:"id"`
	TeamID                string   `json:"teamId"`
	Type                  string   `json:"type"`
	State                 string   `json:"state"`
	Environment           string   `json:"environment"`
	Production            bool     `json:"production"`
	Name                  string   `json:"name"`
	Names                 []string `json:"names"`
	Reason                string   `json:"reason,omitempty"`
	Mine                  bool     `json:"mine"`
	CanReview             bool     `json:"canReview"`
	CanDownload           bool     `json:"canDownload"`
	ConsumerRequested     bool     `json:"consumerRequested"`
	ConsumerID            string   `json:"consumerId,omitempty"`
	ConsumerName          string   `json:"consumerName,omitempty"`
	CertificateID         string   `json:"certificateId"`
	VersionID             string   `json:"versionId,omitempty"`
	CAProfileID           string   `json:"caProfileId"`
	DNSProfileIDs         []string `json:"dnsProfileIds"`
	TemplateID            string   `json:"templateId,omitempty"`
	TemplateVersionID     string   `json:"templateVersionId,omitempty"`
	KeyPolicy             string   `json:"keyPolicy,omitempty"`
	Preauthorized         bool     `json:"preauthorized,omitempty"`
	CreatedAt             *string  `json:"createdAt"`
	UpdatedAt             *string  `json:"updatedAt"`
	RequesterID           string   `json:"requesterId"`
	RequesterName         string   `json:"requesterName"`
	RequesterHasTeamGrant bool     `json:"requesterHasTeamGrant"`
}

func viewPortalRequest(c *call, req store.CertificateRequest) portalRequestView {
	mine := c.user.ID == req.RequesterID
	_, reviewErr := c.scope().ReviewRequest(req)
	var binding, delivery string
	if authz.Allow(c.scope().Global, authz.Manage) {
		binding, delivery = req.BindingID, req.DeliveryID
	}
	return portalRequestView{Progress: req.Progress, BindingID: binding, DeliveryID: delivery,
		ID: req.ID, TeamID: req.TeamID, Type: req.Kind, State: req.State, Environment: req.Environment, Production: req.Production,
		Name: req.Input.CertificateName, Names: list(req.Input.Names), Reason: req.Reason, Mine: mine,
		CanReview:         reviewErr == nil && !mine && req.State == store.RequestSubmitted,
		CanDownload:       mine && req.State == store.RequestDone && req.Input.ConsumerID == "" && req.ResultVersionID != "",
		ConsumerRequested: req.Input.ConsumerID != "",
		VersionID:         req.Input.VersionID,
		ConsumerID:        req.Input.ConsumerID, ConsumerName: req.Input.ConsumerName, CertificateID: req.Input.CertificateID,
		CAProfileID: req.Input.CAProfileID, DNSProfileIDs: list(req.Input.DNSProfileIDs),
		TemplateID: req.Input.TemplateID, TemplateVersionID: req.Input.TemplateVersionID, KeyPolicy: req.Input.KeyPolicy, Preauthorized: req.Input.Preauthorized,
		CreatedAt: stamp(req.Created), UpdatedAt: stamp(req.Updated),
		RequesterID: req.RequesterID, RequesterName: req.RequesterName, RequesterHasTeamGrant: req.RequesterHasTeamGrant,
	}
}

func (s *Server) requestPortalOptions(c *call) (int, any, error) {
	out, err := s.as(c).RequestOptions(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) listPortalRequests(c *call) (int, any, error) {
	rows, err := s.as(c).CertificateRequests(c.r.Context())
	if err != nil {
		return failed(err)
	}
	out := make([]portalRequestView, 0, len(rows))
	for _, row := range rows {
		out = append(out, viewPortalRequest(c, row))
	}
	return ok(map[string]any{"requests": out})
}

func (s *Server) getPortalRequest(c *call) (int, any, error) {
	req, err := s.as(c).CertificateRequest(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(viewPortalRequest(c, req))
}

func (s *Server) submitPortalRequest(c *call) (int, any, error) {
	var in lifecycle.PortalSubmission
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	req, err := s.as(c).SubmitCertificateRequest(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return made(viewPortalRequest(c, req))
}

func (s *Server) approvePortalRequest(c *call) (int, any, error) {
	ctx := c.r.Context()
	req, err := s.as(c).CertificateRequest(ctx, c.id())
	if err != nil {
		return failed(err)
	}
	if req.RequesterID == c.user.ID {
		return failed(authz.ErrRole)
	}
	confirmed := false
	if req.Production && c.r.ContentLength != 0 {
		var in struct {
			confirmation
			ConfirmWithSession bool `json:"confirmWithSession"`
		}
		defer func() { in.OwnPassword.value.Zero() }()
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
		if in.ConfirmWithSession {
			if req.Kind != store.RequestNew && req.Kind != store.RequestRenew {
				return failed(errForbidden)
			}
			ctx, err = s.orderInstallContext(c, in.OwnPassword, in.ReauthID)
			if err != nil {
				return failed(err)
			}
			confirmed = true
		} else if !in.OwnPassword.value.IsZero() || in.ReauthID != "" {
			proof := administration{Action: approveCertificateRequest, RequestID: req.ID}
			ctx, err = s.actionConfirmation(c, in.OwnPassword, in.ReauthID, authn.PurposeAdministration, approveCertificateRequest, proof)
			if err != nil {
				return failed(err)
			}
			confirmed = true
		}
	}
	req, err = s.as(c).ReviewCertificateRequest(ctx, req.ID, true, "", confirmed)
	if err != nil {
		return failed(err)
	}
	return ok(viewPortalRequest(c, req))
}

func (s *Server) rejectPortalRequest(c *call) (int, any, error) {
	var in struct {
		Reason string `json:"reason"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	req, err := s.as(c).ReviewCertificateRequest(c.r.Context(), c.id(), false, in.Reason, false)
	if err != nil {
		return failed(err)
	}
	return ok(viewPortalRequest(c, req))
}

func (s *Server) downloadPortalCertificate(c *call) (int, any, error) {
	ctx := c.r.Context()
	req, err := s.as(c).CertificateRequest(ctx, c.id())
	if err != nil {
		return failed(err)
	}
	if !viewPortalRequest(c, req).CanDownload {
		return failed(store.ErrNotFound)
	}
	version, err := store.GetVersion(ctx, s.db(), req.ResultVersionID)
	if err != nil {
		return failed(err)
	}
	c.w.Header().Set("Content-Disposition", `attachment; filename="certificate-chain.pem"`)
	return http.StatusOK, rawBody{
		contentType: "application/x-pem-file", data: append([]byte(version.LeafPEM), []byte(version.ChainPEM)...),
	}, nil
}
