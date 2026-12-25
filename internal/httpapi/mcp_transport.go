package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/mcp"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Only an authenticated /mcp request creates this context value, and only on a
// fresh internal request for a tool's fixed API route.
type mcpCallerKey struct{}

func mcpCaller(r *http.Request) (store.User, bool) {
	user, ok := r.Context().Value(mcpCallerKey{}).(store.User)
	return user, ok
}

type mcpResponse struct {
	*httptest.ResponseRecorder
	code     string
	approval *approval.RequiredError
}

func setMCPApproval(w http.ResponseWriter, refused *approval.RequiredError) {
	if reply, ok := w.(*mcpResponse); ok {
		reply.approval = refused
	}
}

func (s *Server) mcpApprovalURL(r *http.Request, refused *approval.RequiredError) string {
	scope := refused.Scope
	query := url.Values{"approval": {scope.Action}}
	for key, id := range map[string]string{"certificateId": scope.Certificate, "consumerId": scope.Consumer, "jobId": scope.Job} {
		if id != "" {
			query.Set(key, id)
		}
	}
	for _, ref := range refused.Need.Named {
		query.Add("object", ref.Type+":"+ref.ID)
	}
	return s.consoleOrigin(r) + "/#settings/mcp?" + query.Encode()
}

func setMCPError(w http.ResponseWriter, code string) {
	if reply, ok := w.(*mcpResponse); ok {
		reply.code = code
	}
}

type mcpCatalogue struct {
	tools  []mcp.Tool
	byName map[string]mcpTool
	api    map[string]route
}

func (s *Server) mcpCatalogue(routes []route) mcpCatalogue {
	tools := s.mcpTools()
	catalogue := make([]mcp.Tool, 0, len(tools))
	byName := make(map[string]mcpTool, len(tools))
	api := make(map[string]route, len(routes))
	for _, rt := range routes {
		api[rt.method+" "+rt.path] = rt
	}
	for _, tool := range tools {
		if s.CellID != "" && (tool.mutates || !splitMCPRead(api[tool.route]) || tool.scope != scopeTenant || tool.via != viaMCPToken) {
			continue
		}
		catalogue = append(catalogue, tool.Tool)
		byName[tool.Name] = tool
	}
	return mcpCatalogue{catalogue, byName, api}
}

func (s *Server) mcpHandler(routes []route) http.Handler {
	catalogue := s.mcpCatalogue(routes)
	limiter := &ratelimit.Limiter{Burst: 20, Every: 100 * time.Millisecond}
	if s.Service != nil {
		limiter.Clock = s.Service.Clock
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if s.Service == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		ctx := r.Context()
		if s.SessionCell != nil {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			if origins := r.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || origins[0] != s.consoleOrigin(r)) {
				s.deny(w, r, "anonymous", http.StatusForbidden, "request origin is refused")
				return
			}
			digest, ok := mcp.BearerDigest(r.Header.Values("Authorization"))
			if !ok {
				s.refuseMCP(w, r, nil)
				return
			}
			cell := s.entryCell(ctx, "mcp_token", digest)
			if cell == nil {
				s.refuseMCP(w, r, nil)
				return
			}
			now := cell.Service.Clock.Now()
			identity, err := store.CellMCPRead(ctx, cell.Service.DB, digest, now)
			if err != nil || s.Auth.RestrictMCPRead(ctx, cell.CellID, cell.Service.DB.SQL(), &identity) != nil || !mcpReadable(identity.User) {
				s.refuseMCP(w, r, nil)
				return
			}
			// Both tool callbacks and API methods close over the selected cell.
			cell.serveMCP(w, r, limiter, identity, now, cell.mcpCatalogue(cell.routes()))
			return
		}
		settings, err := store.GetMCPSettings(ctx, s.db())
		if err != nil {
			s.fail(&call{w: w, r: r}, err)
			return
		}
		if !settings.Enabled {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if origins := r.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || origins[0] != s.consoleOrigin(r)) {
			s.deny(w, r, "anonymous", http.StatusForbidden, "request origin is refused")
			return
		}
		digest, ok := mcp.BearerDigest(r.Header.Values("Authorization"))
		if !ok {
			s.refuseMCP(w, r, nil)
			return
		}
		now := s.Service.Clock.Now()
		identity, err := store.ActiveMCPToken(ctx, s.db(), digest, now)
		if errors.Is(err, store.ErrNotFound) {
			s.refuseMCP(w, r, nil)
			return
		}
		if err == nil {
			err = authn.CheckMCPAccount(ctx, s.platformDB(), identity, settings.DirectoryVerificationDays, now)
		}
		if errors.Is(err, authn.ErrSession) {
			s.refuseMCP(w, r, nil)
			return
		}
		if errors.Is(err, authn.ErrMCPReverification) {
			s.refuseMCP(w, r, err)
			return
		}
		if err != nil {
			s.fail(&call{w: w, r: r}, err)
			return
		}
		if !mcpReadable(identity.User) {
			s.deny(w, r, identity.User.ID, http.StatusForbidden, "the MCP token has no current access")
			return
		}
		s.serveMCP(w, r, limiter, identity, now, catalogue)
	})
}

func mcpReadable(user store.User) bool {
	scope := authz.Scope{Global: authz.Role(user.Role), Teams: user.TeamGrants}
	return authz.Allow(scope.Global, authz.Read) || scope.MayUseTeamAction(authz.Read)
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request, limiter *ratelimit.Limiter, identity store.MCPIdentity, now time.Time, catalogue mcpCatalogue) {
	ctx := r.Context()
	tokenID, user := identity.TokenID, identity.User
	key := tokenID
	if s.CellID != "" {
		key = s.CellID + ":" + tokenID
	}
	if allowed, wait := limiter.Allow(key); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
		writeError(w, http.StatusTooManyRequests, "MCP token rate limit reached")
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "the request body must be application/json")
		return
	}
	if version := r.Header.Get("MCP-Protocol-Version"); version != "" && version != mcp.ProtocolVersion {
		writeError(w, http.StatusBadRequest, "unsupported MCP protocol version")
		return
	}
	if err := s.mcpCredentials().RecordUse(ctx, tokenID, now); err != nil {
		s.fail(&call{w: w, r: r, user: user}, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	shown := func(name string) bool { return identity.MayUse(name, catalogue.byName[name].needs) }
	mcp.Serve(w, r, s.Version, catalogue.tools, shown, func(name string, args mcp.Arguments) (json.RawMessage, bool) {
		tool := catalogue.byName[name]
		return s.invokeMCP(r, catalogue.api[tool.routeFor(args)], identity, tool, args)
	})
}

func (s *Server) refuseMCP(w http.ResponseWriter, r *http.Request, reverification error) {
	_, anonymous := s.limiters()
	if ok, wait := anonymous.Allow(ratelimit.SourceKey(source(r))); !ok {
		s.tooMany(w, r, wait)
		return
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	if reverification != nil {
		s.record(r, "anonymous", http.StatusUnauthorized)
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"code": "directory_reverification_required", "error": reverification.Error(),
		})
		return
	}
	s.deny(w, r, "anonymous", http.StatusUnauthorized, "a valid MCP bearer token is required")
}

func (s *Server) invokeMCP(outer *http.Request, rt route, identity store.MCPIdentity,
	tool mcpTool, args mcp.Arguments) (json.RawMessage, bool) {
	user, tokenID := identity.User, identity.TokenID
	ctx := authn.WithMCPTeamGrants(outer.Context(), user.TeamGrants)
	ctx = approval.WithMCPToken(context.WithValue(ctx, mcpCallerKey{}, user), tokenID, user.Role)
	ctx = approval.WithMCPTool(ctx, tool.Name, tool.needs)
	detail := map[string]any{"tool": tool.Name, "via": "mcp", "token_id": tokenID, "created_by": identity.CreatedBy}
	event := audit.Event{Actor: user.ID, ObjectType: "mcp_token", ObjectID: tokenID, Detail: detail}
	if !identity.MayUse(tool.Name, tool.needs) {
		event.Action, event.Outcome = "mcp.tool_called", audit.OutcomeDenied
		detail["status"], detail["code"] = http.StatusForbidden, "scope_required"
		if err := s.Audit.Append(ctx, event); err != nil {
			s.Log.Error("could not audit MCP tool outcome", "tool", tool.Name, "token_id", tokenID)
		}
		data, _ := json.Marshal(map[string]any{"code": "scope_required", "status": http.StatusForbidden, "scope": tool.needs,
			"error": "This token has no permission for " + tool.Name + ". An administrator can allow it in the console under Settings, MCP."})
		return data, true
	}
	// A fixed route template avoids routing on external input. The API handler
	// receives its path value separately, just as from net/http's ServeMux.
	r, err := http.NewRequestWithContext(ctx, rt.method, rt.path, http.NoBody)
	if err != nil || rt.public || rt.action == "" || rt.handle == nil {
		return json.RawMessage(`{"code":"internal_error","error":"tool route unavailable"}`), true
	}
	r.RemoteAddr = outer.RemoteAddr
	r.SetPathValue("id", args.String(tool.idArg))
	// Idempotency keys are supplied by the tool schema and validated by the
	// same API handler. Headers from the MCP transport are never copied.
	if key := args.String("idempotencyKey"); key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	reply := &mcpResponse{ResponseRecorder: httptest.NewRecorder()}
	handler := rt.handle
	rt.handle = func(c *call) (int, any, error) {
		if tool.mutates {
			intent := event
			intent.Action = "mcp.tool_requested"
			intent.Outcome = audit.OutcomeOK
			if err := s.Audit.Append(ctx, intent); err != nil {
				return failed(err)
			}
		}
		if tool.run != nil {
			return tool.run(c, handler, args)
		}
		return handler(c)
	}
	s.endpoint(rt).ServeHTTP(reply, r)

	isError := reply.Code >= 400
	var body map[string]any
	if err := json.Unmarshal(reply.Body.Bytes(), &body); err != nil || body == nil {
		body = map[string]any{"code": "internal_error", "error": "tool returned an invalid response"}
		isError = true
	}
	if isError {
		if reply.code == "" {
			reply.code = mcpStatusCode(reply.Code)
		}
		body["code"], body["status"] = reply.code, reply.Code
		if reply.code == "approval_required" {
			body["causeCode"] = cause.ApprovalMissing
			body["approvalMode"] = "approval_required"
			if reply.approval != nil {
				body["approvalUrl"] = s.mcpApprovalURL(outer, reply.approval)
			}
		}
	}
	if tool.mutates {
		if !isError {
			mode, id := s.mcpApprovalResult(ctx, body)
			body["approvalMode"], detail["approval_mode"] = mode, mode
			if id != "" {
				body["approvalId"], detail["approval_id"] = id, id
			}
		}
		event.Action, event.Outcome = "mcp.tool_called", audit.OutcomeOK
		detail["status"] = reply.Code
		if isError {
			event.Outcome = audit.OutcomeDenied
			if reply.Code >= http.StatusInternalServerError {
				event.Outcome = audit.OutcomeFailed
			}
			detail["code"] = reply.code
		}
		for _, key := range []string{"jobId", "deploymentId"} {
			if id, ok := body[key].(string); ok {
				detail[key] = id
			}
		}
		// Record the outcome even if the client disconnected after the
		// underlying handler committed. Its own audit remains authoritative.
		if err := s.Audit.Append(context.WithoutCancel(ctx), event); err != nil {
			s.Log.Error("could not audit MCP tool outcome", "tool", tool.Name, "token_id", tokenID)
		}
	}
	data, _ := json.Marshal(body)
	return data, isError
}

func (s *Server) mcpApprovalResult(ctx context.Context, body map[string]any) (mode, id string) {
	a := approval.MCPApproval(ctx)
	if a.ID == "" && body["created"] == false {
		// An idempotent replay never spends a second approval.
		jobID, _ := body["jobId"].(string)
		if job, err := s.Service.Engine.Job(ctx, jobID); err == nil && job.ApprovalID != "" {
			a, _ = s.Service.Approvals.Get(ctx, s.db(), job.ApprovalID)
		}
	}
	switch {
	case a.Auto:
		return "approved_automatically", a.ID
	case a.Kind == approval.Standing:
		return "standing_approval", a.ID
	case a.ID != "":
		return "console_approval", a.ID
	default:
		return "not_required", ""
	}
}

func mcpStatusCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "invalid_arguments"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusConflict:
		return "conflict"
	case http.StatusTooManyRequests:
		return "rate_limited"
	default:
		return "internal_error"
	}
}
