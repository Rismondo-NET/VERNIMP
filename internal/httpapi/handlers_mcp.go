package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/mcp"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (s *Server) mcpCredentials() mcp.Credentials {
	return mcp.Credentials{DB: s.Service.DB, Audit: s.Audit, Clock: s.Service.Clock, Addresses: s.Addresses}
}

// mcpEditor also knows which permissions a token can be given.
func (s *Server) mcpEditor() mcp.Credentials {
	c := s.mcpCredentials()
	c.Scopes = s.mcpScopes()
	return c
}

func (s *Server) mcpAdminRoutes() []route {
	return []route{
		{http.MethodGet, "/api/v1/settings/mcp", false, authz.Read, s.getMCPSettings, scopeTenant, viaSession},
		{http.MethodPut, "/api/v1/settings/mcp", false, authz.Manage, s.setMCPSettings, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/settings/mcp/reauth", false, authz.Manage, s.reauthMCPSettings, scopeTenant, viaSession},
		{http.MethodGet, "/api/v1/mcp/tokens", false, authz.Read, s.listMCPTokens, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/mcp/tokens", false, authz.Read, s.createMCPToken, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/mcp/tokens/reauth", false, authz.Read, s.reauthMCPToken, scopeTenant, viaSession},
		{http.MethodPut, "/api/v1/mcp/tokens/{id}/scopes", false, authz.Manage, s.setMCPTokenScopes, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/mcp/tokens/{id}/scopes/reauth", false, authz.Manage, s.reauthMCPTokenScopes, scopeTenant, viaSession},
		{http.MethodDelete, "/api/v1/mcp/tokens/{id}", false, authz.Read, s.revokeMCPToken, scopeTenant, viaSession},
		{http.MethodPost, "/api/v1/mcp/tokens/{id}/delete", false, authz.Read, s.deleteMCPToken, scopeTenant, viaSession},
	}
}

func (s *Server) consoleOrigin(r *http.Request) string {
	if s.PublicURL != "" {
		return strings.TrimRight(s.PublicURL, "/")
	}
	if r.TLS != nil {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}

type mcpSettingsView struct {
	store.MCPSettings
	Endpoint string `json:"endpoint"`
}

func (s *Server) getMCPSettings(c *call) (int, any, error) {
	settings, err := store.GetMCPSettings(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	return ok(mcpSettingsView{settings, s.consoleOrigin(c.r) + "/mcp"})
}

type mcpSettingsChange struct {
	store.MCPSettingsChange
}

func (in mcpSettingsChange) validate() error {
	if in.Empty() {
		return fmt.Errorf("%w: specify a setting to change", errBadRequest)
	}
	if days := in.DirectoryVerificationDays; days != nil && (*days < 1 || *days > 30) {
		return fmt.Errorf("%w: the directory re-verification window must be between 1 and 30 days", errBadRequest)
	}
	return nil
}

// Use the same confirmation purpose as account administration, with a
// distinct, value-bound payload for the single-use directory confirmation.
func (in mcpSettingsChange) confirmationRequest() any {
	return struct {
		Action string `json:"action"`
		store.MCPSettingsChange
	}{"mcp.change_settings", in.MCPSettingsChange}
}

func (s *Server) setMCPSettings(c *call) (int, any, error) {
	var in struct {
		mcpSettingsChange
		confirmation
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := in.validate(); err != nil {
		return failed(err)
	}
	ctx, err := s.personConfirmation(c, in.confirmation, "mcp.change_settings", in.confirmationRequest())
	if err != nil {
		return failed(err)
	}
	settings, err := s.mcpCredentials().ChangeSettings(ctx, c.user, in.MCPSettingsChange)
	if err != nil {
		return failed(err)
	}
	return ok(mcpSettingsView{settings, s.consoleOrigin(c.r) + "/mcp"})
}

func (s *Server) reauthMCPSettings(c *call) (int, any, error) {
	var in mcpSettingsChange
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := in.validate(); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeAdministration, in.confirmationRequest())
	return s.leaveToConfirm(c, departure, err)
}

type mcpTokenView struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	UserID                 string   `json:"userId"`
	UserName               string   `json:"userName"`
	Role                   string   `json:"role"`
	CreatedBy              string   `json:"createdBy"`
	CreatedByName          string   `json:"createdByName"`
	CreatedAt              *string  `json:"createdAt"`
	LastUsedAt             *string  `json:"lastUsedAt"`
	ExpiresAt              *string  `json:"expiresAt"`
	RevokedAt              *string  `json:"revokedAt"`
	Directory              bool     `json:"directory"`
	DirectoryVerifiedUntil *string  `json:"directoryVerifiedUntil"`
	Scopes                 []string `json:"scopes"` // none for a token from before permissions
	BeforeScopes           bool     `json:"beforeScopes"`
}

func viewMCPToken(t store.MCPToken) mcpTokenView {
	scopes := t.Scopes
	if t.BeforeScopes() {
		scopes = []string{}
	}
	return mcpTokenView{t.ID, t.Name, t.UserID, t.UserName, t.Role, t.CreatedBy, t.CreatedByName,
		stamp(t.Created), stamp(t.Used), stamp(t.Expires), stamp(t.Revoked), t.Directory, stamp(t.DirectoryVerifiedUntil),
		scopes, t.BeforeScopes()}
}

func (s *Server) listMCPTokens(c *call) (int, any, error) {
	tokens, err := s.mcpCredentials().List(c.r.Context(), c.user)
	if err != nil {
		return failed(err)
	}
	views := make([]mcpTokenView, 0, len(tokens))
	for _, token := range tokens {
		views = append(views, viewMCPToken(token))
	}
	return ok(map[string]any{"tokens": views})
}

func (s *Server) createMCPToken(c *call) (int, any, error) {
	var in struct {
		mcp.TokenRequest
		confirmation
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	ctx := c.r.Context()
	request := in.TokenRequest.ForUser(c.user.ID)
	if err := s.tokenOwner(c, request.UserID); err != nil {
		return failed(err)
	}
	if err := s.mcpEditor().CheckCreate(ctx, c.user, request); err != nil {
		return failed(mcpTokenError(err))
	}
	ctx, err := s.personConfirmation(c, in.confirmation, mcpTokenCreate, mcpTokenProof(request))
	if err != nil {
		return failed(err)
	}
	t, secret, err := s.mcpEditor().Create(ctx, c.user, request)
	if err != nil {
		return failed(mcpTokenError(err))
	}
	// This response is intentionally outside idempotentCreates so it is never
	// saved for replay. The list and the audit have no credential field.
	return made(struct {
		mcpTokenView
		Token string `json:"token"`
	}{viewMCPToken(t), secret})
}

// tokenOwner refuses in a tenant what a token could not do there: the MCP
// address of a tenant accepts tokens of local accounts only, because nothing
// verifies the groups of a directory account between its sign-ins. It also
// makes a local account known in the tenant that has not signed in there.
func (s *Server) tokenOwner(c *call, id string) error {
	if s.CellID == "" {
		return nil
	}
	ctx := c.r.Context()
	owner, err := store.GetUser(ctx, s.db(), id)
	if errors.Is(err, store.ErrNotFound) {
		return sessionRefusal(s.Auth.ProjectTenantMember(ctx, c.token, s.CellID, id, s.Service.DB, s.Audit))
	}
	if err == nil && owner.External() {
		return fmt.Errorf("%w: in a tenant, an MCP token belongs to a local account. An administrator can create one for a local account", errBadRequest)
	}
	return err
}

func mcpTokenError(err error) error {
	if errors.Is(err, mcp.ErrInvalidCredential) {
		return fmt.Errorf("%w: %w", errBadRequest, err)
	}
	if errors.Is(err, mcp.ErrScopesChanged) || errors.Is(err, mcp.ErrBeforeScopes) {
		return fmt.Errorf("%w: %w", store.ErrConflict, err)
	}
	return err
}

const mcpTokenCreate = "mcp.token_create"

func mcpTokenProof(request mcp.TokenRequest) any {
	return struct {
		Action string `json:"action"`
		mcp.TokenRequest
	}{mcpTokenCreate, request}
}

func (s *Server) reauthMCPToken(c *call) (int, any, error) {
	var request mcp.TokenRequest
	if err := decode(c, &request); err != nil {
		return failed(err)
	}
	ctx := c.r.Context()
	request = request.ForUser(c.user.ID)
	if err := s.tokenOwner(c, request.UserID); err != nil {
		return failed(err)
	}
	if err := s.mcpEditor().CheckCreate(ctx, c.user, request); err != nil {
		return failed(mcpTokenError(err))
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeAdministration, mcpTokenProof(request))
	return s.leaveToConfirm(c, departure, err)
}

const mcpTokenScopes = "mcp.token_scopes"

// mcpScopesProof binds a confirmation to the token, to the permissions that the
// person saw and to the new ones.
func mcpScopesProof(id string, change mcp.ScopeChange) any {
	return struct {
		Action  string `json:"action"`
		TokenID string `json:"tokenId"`
		mcp.ScopeChange
	}{mcpTokenScopes, id, change}
}

func (s *Server) setMCPTokenScopes(c *call) (int, any, error) {
	var in struct {
		mcp.ScopeChange
		confirmation
	}
	defer func() { in.OwnPassword.value.Zero() }()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	change := in.ScopeChange.Canonical()
	if err := s.mcpEditor().CheckScopes(c.r.Context(), c.user, c.id(), change); err != nil {
		return failed(mcpTokenError(err))
	}
	ctx, err := s.personConfirmation(c, in.confirmation, mcpTokenScopes, mcpScopesProof(c.id(), change))
	if err != nil {
		return failed(err)
	}
	if err := s.mcpEditor().ChangeScopes(ctx, c.user, c.id(), change); err != nil {
		return failed(mcpTokenError(err))
	}
	return nothing()
}

func (s *Server) reauthMCPTokenScopes(c *call) (int, any, error) {
	var change mcp.ScopeChange
	if err := decode(c, &change); err != nil {
		return failed(err)
	}
	change = change.Canonical()
	if err := s.mcpEditor().CheckScopes(c.r.Context(), c.user, c.id(), change); err != nil {
		return failed(mcpTokenError(err))
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeAdministration, mcpScopesProof(c.id(), change))
	return s.leaveToConfirm(c, departure, err)
}

// deleteMCPToken removes an ended token from the list. A valid one is revoked first.
func (s *Server) deleteMCPToken(c *call) (int, any, error) {
	err := s.mcpCredentials().Delete(c.r.Context(), c.user, c.id())
	if errors.Is(err, store.ErrMCPTokenActive) {
		return http.StatusConflict, map[string]string{"error": "the token is still valid. Revoke it first"}, nil
	}
	if err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) revokeMCPToken(c *call) (int, any, error) {
	if err := s.mcpCredentials().Revoke(c.r.Context(), c.user, c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}
