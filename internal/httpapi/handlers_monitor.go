package httpapi

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (s *Server) monitorRoutes() []route {
	const endpoints = "/api/v1/discovery/monitored-endpoints"
	const manual = "/api/v1/certificates/{id}/manual"
	const version = "/api/v1/certificates/{id}/versions/{versionId}"
	return []route{
		{http.MethodGet, endpoints, false, authz.Read, s.listMonitorEndpoints, scopeTenant, viaSession},
		{http.MethodPost, endpoints, false, authz.Manage, s.saveMonitorEndpoint, scopeTenant, viaSession},
		{http.MethodGet, endpoints + "/{id}", false, authz.Read, s.getMonitorEndpoint, scopeTenant, viaSession},
		{http.MethodPut, endpoints + "/{id}", false, authz.Manage, s.saveMonitorEndpoint, scopeTenant, viaSession},
		{http.MethodDelete, endpoints + "/{id}", false, authz.Manage, s.removeMonitorEndpoint, scopeTenant, viaSession},
		{http.MethodPost, endpoints + "/{id}/probe", false, authz.Deploy, s.probeMonitorEndpoint, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/discovery/sightings/{id}/monitor", false, authz.Manage, s.claimMonitorEndpoint, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/discovery/monitor-policy", false, authz.Read, s.readMonitorPolicy, scopeTenant, viaSession},
		{http.MethodPut, "/api/v1/discovery/monitor-policy", false, authz.Manage, s.saveMonitorPolicy, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/certificates/manual", false, authz.Manage, s.createManualCertificate, scopeTenant, viaSession},
		{http.MethodGet, manual, false, authz.Read, s.readManualCertificate, scopeTenant, viaSession},
		{http.MethodPost, manual + "/requests", false, authz.Manage, s.generateManualCSR, scopeTenant, viaSession},
		{http.MethodGet, manual + "/requests/{requestId}", false, authz.Manage, s.downloadManualCSR, scopeTenant, viaSession},
		{http.MethodPost, manual + "/requests/{requestId}", false, authz.Manage, s.uploadManualCertificate, scopeTenant, viaSession},
		{http.MethodDelete, manual + "/requests/{requestId}", false, authz.Manage, s.cancelManualCSR, scopeTenant, viaSession},
		{http.MethodPost, version + "/revoke-acme", false, authz.Manage, s.revokeACMEVersion, scopeTenant, viaSession},
		{http.MethodPost, version + "/leaked-key", false, authz.Manage, s.reportLeakedKey, scopeTenant, viaSession},
		{http.MethodDelete, "/api/v1/certificates/{id}/leaked-key", false, authz.Manage, s.withdrawLeakedKey, scopeTenant, viaSession},
		{http.MethodPost, version + "/bundle/reauth", false, authz.Manage, s.reauthBundle, scopeTenant, viaSession},
		{http.MethodPost, version + "/bundle", false, authz.Manage, s.downloadBundle, scopeTenant, viaSession},
	}
}

func (s *Server) listMonitorEndpoints(c *call) (int, any, error) {
	list, err := s.as(c).MonitorEndpoints(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"endpoints": list})
}

func (s *Server) getMonitorEndpoint(c *call) (int, any, error) {
	var before int64
	if raw := c.r.URL.Query().Get("before"); raw != "" {
		var err error
		before, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || before <= 0 {
			return failed(fmt.Errorf("%w: invalid history cursor", errBadRequest))
		}
	}
	e, history, findings, err := s.as(c).MonitorEndpoint(c.r.Context(), c.id(), before)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"endpoint": e, "history": history, "findings": findings})
}

func (s *Server) saveMonitorEndpoint(c *call) (int, any, error) {
	var in monitor.EndpointInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	e, err := s.as(c).SaveMonitorEndpoint(c.r.Context(), c.id(), in, "")
	if err != nil {
		return monitorAddressRefused(err)
	}
	if c.id() == "" {
		return made(e)
	}
	return ok(e)
}

func (s *Server) claimMonitorEndpoint(c *call) (int, any, error) {
	var in monitor.EndpointInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	e, err := s.as(c).SaveMonitorEndpoint(c.r.Context(), "", in, c.id())
	if err != nil {
		return monitorAddressRefused(err)
	}
	return made(e)
}

// monitorAddressRefused answers an address that VERNIMP will not contact with
// its cause, so that the form can offer to allow it.
func monitorAddressRefused(err error) (int, any, error) {
	why := cause.Of(err)
	if why.Code != cause.MonitorAddressRefused {
		return failed(err)
	}
	return http.StatusBadRequest, map[string]any{"error": cause.Sentence(why, false), "cause": newCause(why, false, "warning")}, nil
}

func (s *Server) removeMonitorEndpoint(c *call) (int, any, error) {
	if err := s.as(c).RemoveMonitorEndpoint(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) probeMonitorEndpoint(c *call) (int, any, error) {
	job, err := s.as(c).ProbeMonitorEndpoint(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return http.StatusAccepted, map[string]string{"jobId": job.ID}, nil
}

type monitorPolicyInput struct {
	ExpiryDays []int `json:"expiryDays"`
}

func (s *Server) readMonitorPolicy(c *call) (int, any, error) {
	days, err := s.as(c).MonitorPolicy(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(monitorPolicyInput{days})
}

func (s *Server) saveMonitorPolicy(c *call) (int, any, error) {
	var in monitorPolicyInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SetMonitorPolicy(c.r.Context(), in.ExpiryDays); err != nil {
		return failed(err)
	}
	return s.readMonitorPolicy(c)
}

func (s *Server) createManualCertificate(c *call) (int, any, error) {
	var in monitor.ManualInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	cert, err := s.as(c).CreateManualCertificate(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return made(cert)
}

func (s *Server) readManualCertificate(c *call) (int, any, error) {
	cert, err := s.as(c).ManualCertificate(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(cert)
}

func (s *Server) downloadManualCSR(c *call) (int, any, error) {
	id := c.r.PathValue("requestId")
	csr, err := s.as(c).DownloadManualCSR(c.r.Context(), c.id(), id)
	if err != nil {
		return failed(err)
	}
	c.w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", id+".csr.pem"))
	return ok(rawBody{contentType: "application/x-pem-file", data: csr})
}

func (s *Server) generateManualCSR(c *call) (int, any, error) {
	req, err := s.as(c).GenerateManualCSR(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(req)
}

func (s *Server) cancelManualCSR(c *call) (int, any, error) {
	if err := s.as(c).CancelManualCSR(c.r.Context(), c.id(), c.r.PathValue("requestId")); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) uploadManualCertificate(c *call) (int, any, error) {
	var in struct {
		CertificatePEM       string `json:"certificatePem"`
		AcknowledgeUntrusted bool   `json:"acknowledgeUntrusted"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	v, err := s.as(c).UploadManualCertificate(c.r.Context(), c.id(), c.r.PathValue("requestId"), in.CertificatePEM, in.AcknowledgeUntrusted)
	if err != nil {
		return failed(err)
	}
	return made(v)
}

type bundleConfirmation struct {
	Action      string `json:"action"`
	Certificate string `json:"certificateId"`
	Version     string `json:"versionId"`
	monitor.ExportOptions
}

func bundleProof(c *call, opt monitor.ExportOptions) bundleConfirmation {
	return bundleConfirmation{approval.ActionExportKey, c.id(), c.r.PathValue("versionId"), opt}
}

func (s *Server) checkBundleConfirmation(c *call, typedName string) error {
	if c.token == "" || approval.IsMCP(c.r.Context()) {
		return approval.ErrExportKeyMCP
	}
	cert, err := store.GetCertificate(c.r.Context(), s.db(), c.id())
	if err != nil {
		return err
	}
	return requireTypedName(approval.ActionExportKey, typedName, cert.Name)
}

func (s *Server) reauthBundle(c *call) (int, any, error) {
	if approval.IsMCP(c.r.Context()) || c.token == "" {
		return failed(approval.ErrExportKeyMCP)
	}
	var in struct {
		monitor.ExportOptions
		typedConfirmation
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := in.Validate(); err != nil || !in.Private() {
		return failed(fmt.Errorf("%w: choose PEM private key or PKCS#12", errBadRequest))
	}
	if err := s.checkBundleConfirmation(c, in.TypedName); err != nil {
		return failed(err)
	}
	if _, err := s.Service.ScopeOf(c.r.Context(), lifecycle.ApprovalQuestion{
		Action: approval.ActionExportKey, CertificateID: c.id(), VersionID: c.r.PathValue("versionId"),
	}); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeAdministration, bundleProof(c, in.ExportOptions))
	return s.leaveToConfirm(c, departure, err)
}

func (s *Server) downloadBundle(c *call) (int, any, error) {
	var in struct {
		monitor.ExportOptions
		typedConfirmation
		Password    secretField `json:"password"`
		ReauthID    string      `json:"reauthId"`
		PFXPassword secretField `json:"pfxPassword"`
	}
	defer in.Password.value.Zero()
	defer in.PFXPassword.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	confirm := func(ctx context.Context) (context.Context, error) {
		if err := s.checkBundleConfirmation(c, in.TypedName); err != nil {
			return ctx, err
		}
		return s.actionConfirmation(c, in.Password, in.ReauthID, authn.PurposeAdministration, approval.ActionExportKey, bundleProof(c, in.ExportOptions))
	}
	out, err := s.as(c).DownloadCertificateBundle(c.r.Context(), c.id(), c.r.PathValue("versionId"), in.ExportOptions, in.PFXPassword.value, confirm)
	if err != nil {
		return failed(err)
	}
	c.w.Header().Set("Cache-Control", "no-store")
	if !out.GeneratedPassword.IsZero() {
		defer out.Zero()
		return bundleWithPassword(out)
	}
	c.w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", out.Filename))
	if in.ExportOptions.Private() {
		return secretDownload(out.ContentType, out.Data)
	}
	return ok(rawBody{contentType: out.ContentType, data: out.Data})
}

func secretDownload(contentType string, data []byte) (int, any, error) {
	return ok(reportBody{contentType: contentType, write: func(w io.Writer) error {
		defer clear(data)
		_, err := w.Write(data)
		return err
	}, logFailure: func() {}})
}

// Keep the generated password solely in the deliberate download body. It is
// not part of a URL, response header, durable token, or API object.
func bundleWithPassword(out monitor.Artifact) (int, any, error) {
	var body bytes.Buffer
	complete := false
	defer func() {
		if !complete {
			clear(body.Bytes())
		}
	}()
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("bundle", out.Filename)
	if err != nil {
		return failed(err)
	}
	if _, err := part.Write(out.Data); err != nil {
		return failed(err)
	}
	part, err = writer.CreateFormField("password")
	if err != nil {
		return failed(err)
	}
	if _, err := part.Write(out.GeneratedPassword.Reveal()); err != nil {
		return failed(err)
	}
	if err := writer.Close(); err != nil {
		return failed(err)
	}
	complete = true
	return secretDownload(writer.FormDataContentType(), body.Bytes())
}
