package httpapi

import (
	"encoding/base64"
	"net/http"
	"net/url"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/listing"
)

func (s *Server) enrollmentRoutes() []route {
	const profiles = "/api/v1/acme-profiles"
	const profile = profiles + "/{id}"
	return []route{
		{http.MethodGet, profiles, false, authz.Read, s.acmeProfiles, scopeTenant, viaSession},
		{http.MethodPost, profiles, false, authz.ManageEnrollment, s.createACMEProfile, scopeTenant, viaSession},
		{http.MethodPost, profile + "/cert-manager", false, authz.ManageEnrollment, s.previewCertManager, scopeTenant, viaSession},
		{http.MethodPost, profile + "/activate", false, authz.ManageEnrollment, s.activateACMEProfile, scopeTenant, viaSession},
		{http.MethodGet, profile + "/eab", false, authz.ManageEnrollment, s.acmeKeys, scopeTenant, viaSession},
		{http.MethodPost, profile + "/eab", false, authz.ManageEnrollment, s.createACMEKey, scopeTenant, viaSession},
		{http.MethodDelete, profile + "/eab/{key}", false, authz.ManageEnrollment, s.revokeACMEKey, scopeTenant, viaSession},
		{http.MethodGet, profile + "/accounts", false, authz.Read, s.acmeAccounts, scopeTenant, viaSession},
		{http.MethodPost, profile + "/accounts/{account}/deactivate", false, authz.ManageEnrollment, s.deactivateACMEAccount, scopeTenant, viaSession},
		{http.MethodPost, profile + "/accounts/{account}/renew-grant", false, authz.ManageEnrollment, s.renewACMEGrant, scopeTenant, viaSession},
		{http.MethodGet, profile + "/orders", false, authz.Read, s.acmeOrders, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/csr-requests", false, authz.SignCSR, s.prepareCSR, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/csr-requests/{id}", false, authz.Read, s.csrRequest, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/csr-requests/{id}/sign", false, authz.SignCSR, s.signCSR, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/csr-requests/{id}/certificate/{format}", false, authz.Read, s.downloadCSR, scopeTenant, viaSession},
	}
}

func (s *Server) activateACMEProfile(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	p, err := s.as(c).ActivateACMEProfile(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(p)
}

func (s *Server) acmeProfiles(c *call) (int, any, error) {
	items, err := s.as(c).ACMEProfiles(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"profiles": items})
}

func (s *Server) createACMEProfile(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in acmeserver.Profile
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, err := s.as(c).CreateACMEProfile(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return made(p)
}

func (s *Server) acmeKeys(c *call) (int, any, error) {
	keys, err := s.as(c).ACMEKeys(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"keys": keys})
}

func (s *Server) createACMEKey(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in struct {
		Label     string `json:"label"`
		GrantDays int    `json:"grantDays"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	key, secret, err := s.as(c).CreateACMEKey(c.r.Context(), c.id(), in.Label, in.GrantDays)
	if err != nil {
		return failed(err)
	}
	defer secret.Zero()
	c.w.Header().Set("Cache-Control", "no-store")
	return made(struct {
		acmeserver.EABKey
		HMAC string `json:"hmacKey"`
	}{key, base64.RawURLEncoding.EncodeToString(secret.Reveal())})
}

func (s *Server) revokeACMEKey(c *call) (int, any, error) {
	if err := s.as(c).RevokeACMEKey(c.r.Context(), c.id(), c.r.PathValue("key")); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) acmeAccounts(c *call) (int, any, error) {
	if values := c.r.URL.Query(); listing.Asked(values, "status") {
		return answer(pageOf("accounts", acmeserver.ParseAccounts, func(ask listing.Query) (acmeserver.ListPage[acmeserver.Account], error) {
			return s.as(c).ACMEAccountPage(c.r.Context(), c.id(), values.Get("status"), ask)
		})(values))
	}
	accounts, err := s.as(c).ACMEAccounts(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"accounts": accounts})
}

func (s *Server) deactivateACMEAccount(c *call) (int, any, error) {
	if err := s.as(c).DeactivateACMEAccount(c.r.Context(), c.id(), c.r.PathValue("account")); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) renewACMEGrant(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in struct {
		GrantDays int `json:"grantDays"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	account, err := s.as(c).RenewACMEGrant(c.r.Context(), c.id(), c.r.PathValue("account"), in.GrantDays)
	if err != nil {
		return failed(err)
	}
	return ok(account)
}

func pageOf[T any](field string, parse func(url.Values) (listing.Query, error), read func(listing.Query) (acmeserver.ListPage[T], error)) func(url.Values) (any, error) {
	return func(values url.Values) (any, error) {
		ask, err := parse(values)
		if err != nil {
			return nil, err
		}
		page, err := read(ask)
		if err != nil {
			return nil, err
		}
		return map[string]any{field: page.Items, "total": page.Total, "all": page.All, "next": page.Next}, nil
	}
}

func (s *Server) acmeOrders(c *call) (int, any, error) {
	if values := c.r.URL.Query(); listing.Asked(values, "status") {
		return answer(pageOf("orders", acmeserver.ParseOrders, func(ask listing.Query) (acmeserver.ListPage[acmeserver.Order], error) {
			return s.as(c).ACMEOrderPage(c.r.Context(), c.id(), values.Get("status"), ask)
		})(values))
	}
	orders, err := s.as(c).ACMEOrders(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"orders": orders})
}

func (s *Server) prepareCSR(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	var in acmeserver.CSRInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	preview, err := s.as(c).PrepareCSR(c.r.Context(), in)
	if err != nil {
		return failed(err)
	}
	return made(preview)
}

func (s *Server) signCSR(c *call) (int, any, error) {
	if c.token == "" {
		return failed(errForbidden)
	}
	out, err := s.as(c).SignCSR(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) csrRequest(c *call) (int, any, error) {
	out, err := s.as(c).CSRRequest(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) downloadCSR(c *call) (int, any, error) {
	format := c.r.PathValue("format")
	data, mime, err := s.as(c).DownloadCSR(c.r.Context(), c.id(), format)
	if err != nil {
		return failed(err)
	}
	c.w.Header().Set("Cache-Control", "no-store")
	c.w.Header().Set("Content-Disposition", "attachment; filename=certificate."+format)
	return ok(rawBody{contentType: mime, data: data})
}
