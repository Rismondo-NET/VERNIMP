package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/keyuse"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/monitor"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/secretstore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/windowscrl"
)

// CookieName is the session cookie. The __Host- prefix makes browsers require
// Secure, Path=/ and no Domain.
const CookieName = "__Host-vernimp_session"

// CSRFHeader carries the CSRF token on state-changing requests.
const CSRFHeader = "X-CSRF-Token"

const maxBody = 1 << 20

// maxFiles holds two lists of the largest size in base64. The time is for a
// slow connection, all other requests have the timeouts of the listener.
const (
	maxFiles  = 2*(windowscrl.MaxBytes+2)/3*4 + 4096
	filesTime = 5 * time.Minute
)

// secure applies the headers and the Host allowlist to every response.
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if !s.hostAllowed(r.Host) {
			const message = "this host name is not served here"
			if wantsPage(r) {
				// A person's browser gets a page that says what happened, not
				// JSON. The denial is recorded the same way, and nothing of the
				// request (the Host header, the path) is put into the page.
				s.record(r, "anonymous", http.StatusMisdirectedRequest)
				SetRefusalHeaders(h)
				w.WriteHeader(http.StatusMisdirectedRequest)
				if r.Method != http.MethodHead {
					_, _ = w.Write(s.refusal())
				}
				return
			}
			s.deny(w, r, "anonymous", http.StatusMisdirectedRequest, message)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// refusal is the page of a refused host name, rendered once.
func (s *Server) refusal() []byte {
	s.refusalOnce.Do(func() { s.refusalPage = RefusalPage(s.PublicURL) })
	return s.refusalPage
}

func (s *Server) hostAllowed(hostport string) bool {
	_, ok := s.MatchHost(hostport)
	return ok
}

// MatchHost says whether the host of a Host header (with or without a port,
// brackets or a trailing dot, in any case) is one of the allowed names, and
// returns that name as it is configured.
func (s *Server) MatchHost(hostport string) (string, bool) {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(strings.TrimSuffix(host, "."), "[]"))
	i := slices.IndexFunc(s.AllowedHosts, func(a string) bool { return strings.EqualFold(a, host) })
	if i < 0 {
		return "", false
	}
	return s.AllowedHosts[i], true
}

// record writes the audit row of a refused request. Only the method and the
// path are recorded: headers, query and body may hold credentials.
func (s *Server) record(r *http.Request, actor string, status int) {
	path := r.URL.Path
	if s.SessionCell != nil || s.CellID != "" {
		path = r.Pattern
	} // templates only; never record supplied object IDs
	if len(path) > 200 {
		path = path[:200]
	}
	if err := s.Audit.Aggregate(r.Context(), audit.Event{Actor: actor, Action: "request.denied", Outcome: audit.OutcomeDenied,
		Detail: map[string]any{"method": r.Method, "path": path, "status": status, "source": source(r)}}); err != nil {
		s.logAuditFailure("audit of a denied request failed", err)
	}
}

func (s *Server) logAuditFailure(message string, err error) {
	if s.SessionCell != nil || s.CellID != "" {
		s.Log.Error(message)
	} else {
		s.Log.Error(message, "error", err.Error())
	}
}

// deny answers and records a refused request.
func (s *Server) deny(w http.ResponseWriter, r *http.Request, actor string, status int, message string) {
	s.record(r, actor, status)
	writeError(w, status, message)
}

func source(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// endpoint wraps one route with origin, session, CSRF and role checks.
func (s *Server) endpoint(rt route) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Both are request-local. Never mutate the server or route captured by
		// the mux, even when two tabs dispatch concurrently.
		s, rt := s, rt
		w.Header().Set("Cache-Control", "no-store")
		child := s.CellID != "" || (s.Auth != nil && s.Auth.PlatformOnly() && s.SessionCell == nil)
		if (child && !s.internalMCPRead(w, r, rt)) || (s.SessionCell != nil && !splitRoute(rt) && !s.splitSAMLRoute(rt) && !s.convertedRoute(r.Context(), rt)) {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		changing := r.Method != http.MethodGet && r.Method != http.MethodHead
		browser := browserRoutes[rt.method+" "+rt.path]
		if browser && changing {
			r.Body = http.MaxBytesReader(w, r.Body, maxCallback)
		}
		if changing && !browser {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				s.deny(w, r, "anonymous", http.StatusForbidden, "cross-site requests are refused")
				return
			}
			if r.ContentLength != 0 {
				mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if err != nil || mt != "application/json" {
					writeError(w, http.StatusUnsupportedMediaType, "the request body must be application/json")
					return
				}
			}
			limit := int64(maxBody)
			if rt.method+" "+rt.path == uploadListRoute {
				limit = maxFiles
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		c := &call{w: w, r: r}
		signIns, anonymous := s.limiters()
		if rt.public && (changing || browser) && rt.method+" "+rt.path != passwordSignIn {
			// A source that keeps failing is stopped before any work. The
			// sign-in with a password counts for its account, see admitSignIn.
			if ok, wait := signIns.Allow(ratelimit.SourceKey(source(r))); !ok {
				if browser {
					// A person's browser gets the sign-in page, not JSON.
					s.record(r, "anonymous", http.StatusTooManyRequests)
					http.Redirect(w, r, "/?problem="+authn.ProblemBusy, http.StatusSeeOther)
					return
				}
				s.tooMany(w, r, wait)
				return
			}
			c.refund = func() { signIns.Refund(ratelimit.SourceKey(source(r))) }
		}
		if !rt.public {
			if principal, ok := mcpCaller(r); ok {
				c.user = principal
			} else {
				cookie, err := r.Cookie(CookieName)
				if err != nil {
					s.refuseAnonymous(w, r, anonymous)
					return
				}
				c.token = cookie.Value
				c.user, c.tenant, err = s.Auth.AuthenticateSession(r.Context(), c.token)
				if errors.Is(err, authn.ErrSession) {
					s.refuseAnonymous(w, r, anonymous)
					return
				}
				if err != nil {
					s.fail(c, err)
					return
				}
				if c.tenant.ActiveTenantID != "" && !s.checkTenantTab(c, rt) {
					return
				}
				if changing && !authn.CheckCSRF(c.token, r.Header.Get(CSRFHeader)) {
					s.deny(w, r, c.user.ID, http.StatusForbidden, "the CSRF token is missing or wrong; reload the page")
					return
				}
			}
			// An LDAP account and a converted directory account are authorized
			// like a local one: their role comes from the current verified
			// groups and mappings.
			external := s.SessionCell != nil && c.user.External() && !s.allowDirectory(c)
			if external && !s.allowSplitSAML(c, rt) {
				writeError(w, http.StatusForbidden, "your role does not allow this")
				return
			}
			if s.SessionCell != nil && rt.scope == scopeTenant {
				cell := s.boundCell(c)
				if cell == nil {
					status, body, err := s.tenantUnavailable(c, c.tenant.ActiveTenantID)
					if err != nil {
						s.fail(c, err)
						return
					}
					writeJSON(w, status, body)
					return
				}
				bound, ok := cell.sessionRoute(rt)
				if !ok {
					writeError(w, http.StatusNotFound, "not found")
					return
				}
				c.edge = s
				s, rt = cell, bound
				c.user.TeamGrants = nil
				if external {
					// Platform administration permits tenant selection only.
					// Certificate handlers must see viewer rights in every cell.
					c.user.Role = string(authz.Viewer)
				} else {
					if err := s.projectUser(c); err != nil {
						s.fail(c, err)
						return
					}
					grants, err := store.TeamGrants(r.Context(), s.db(), c.user)
					if err != nil {
						s.fail(c, err)
						return
					}
					c.user.TeamGrants = grants
				}
			}
			if rt.action != "" && !authz.Allow(authz.Role(c.user.Role), rt.action) && !allowTeamRoute(c, rt) {
				setMCPError(w, "role_forbidden")
				s.deny(w, r, c.user.ID, http.StatusForbidden, "your role does not allow this")
				return
			}
			if rt.method+" "+rt.path == uploadListRoute {
				// Only for somebody who may send files. Recorders have no deadline.
				until := s.Service.Clock.Now().Add(filesTime)
				_ = http.NewResponseController(w).SetReadDeadline(until)
				_ = http.NewResponseController(w).SetWriteDeadline(until)
			}
			// The key of a certificate may open for this person, see keyuse.
			_, token := mcpCaller(r)
			c.r = c.r.WithContext(keyuse.ByPerson(c.r.Context(), c.user.ID, token))
			if changing && s.SharedUse != nil {
				if err := s.checkSharedUse(c, rt); err != nil {
					s.fail(c, err)
					return
				}
			}
		}
		handle := rt.handle
		if idempotentCreates[rt.method+" "+rt.path] {
			handle = s.idempotently(rt, handle)
		}
		status, body, err := handle(c)
		if err != nil {
			s.fail(c, err)
			return
		}
		if body == nil {
			w.WriteHeader(status)
			return
		}
		writeJSON(w, status, body)
	})
}

// checkSharedUse passes on every text of the request, so that no route has to
// remember the question. The handler reads the body again.
func (s *Server) checkSharedUse(c *call, rt route) error {
	body, err := io.ReadAll(c.r.Body)
	if err != nil {
		return err
	}
	c.r.Body = io.NopCloser(bytes.NewReader(body))
	if onlyReads(rt, body) {
		return nil
	}
	var texts []string
	for d := json.NewDecoder(bytes.NewReader(body)); ; {
		token, err := d.Token()
		if err != nil {
			break // the end, or a body that its handler refuses
		}
		// A longer text is a file, which names nothing that is shared.
		if text, ok := token.(string); ok && len(text) <= maxBody {
			texts = append(texts, text)
		}
	}
	return s.SharedUse(c.r.Context(), c.user.ID, c.r.URL.Path+" "+c.r.URL.RawQuery, texts)
}

// onlyReads knows the two POST requests about a certificate that change nothing
// and hand out no key: the live check and the download of the public files.
func onlyReads(rt route, body []byte) bool {
	switch rt.path {
	case "/api/v1/consumers/{id}/bindings/{bindingId}/probe":
		return true
	case "/api/v1/certificates/{id}/versions/{versionId}/bundle":
		var o monitor.ExportOptions
		return json.Unmarshal(body, &o) == nil && o.Validate() == nil && !o.Private()
	}
	return false
}

// refuseAnonymous answers a request without a valid session. A source that
// makes many of them is told to slow down instead of being answered each time.
func (s *Server) refuseAnonymous(w http.ResponseWriter, r *http.Request, limiter *ratelimit.Limiter) {
	if ok, wait := limiter.Allow(ratelimit.SourceKey(source(r))); !ok {
		s.tooMany(w, r, wait)
		return
	}
	s.deny(w, r, "anonymous", http.StatusUnauthorized, "sign in required")
}

const passwordSignIn = http.MethodPost + " /api/v1/session"

// admitSignIn stops a sign-in before a password is hashed or a directory is
// asked. One account from one address has a tight limit. One address has a wide
// one, which an account that signed in from there before does not need: people
// behind a shared address do not lock each other out.
func (s *Server) admitSignIn(c *call, method, directory, username string) error {
	s.limiters()
	address := ratelimit.SourceKey(source(c.r))
	sum := sha256.Sum256([]byte(method + "\x00" + directory + "\x00" + strings.ToLower(strings.TrimSpace(username))))
	account := address + "\x00" + string(sum[:])
	known := s.accounts.Known(account)
	if !known {
		if ok, wait := s.addresses.Allow(address); !ok {
			return tooManyAttempts(c, wait)
		}
	}
	if ok, wait := s.accounts.Allow(account); !ok {
		return tooManyAttempts(c, wait)
	}
	c.refund = func() {
		s.accounts.Refund(account)
		if !known {
			s.addresses.Refund(address)
		}
	}
	return nil
}

// admitConfirmation limits the passwords that a signed-in person types to
// confirm an action. Neither failed sign-ins nor other people use it up.
func (s *Server) admitConfirmation(c *call) (refund func(), err error) {
	s.limiters()
	key := ratelimit.SourceKey(source(c.r)) + "\x00" + c.user.ID
	if ok, wait := s.confirms.Allow(key); !ok {
		return nil, tooManyAttempts(c, wait)
	}
	return func() { s.confirms.Refund(key) }, nil
}

func tooManyAttempts(c *call, wait time.Duration) error {
	c.w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
	return errTooManyRequests
}

// tooMany answers 429 with Retry-After and records the refusal in aggregate.
func (s *Server) tooMany(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
	s.deny(w, r, "anonymous", http.StatusTooManyRequests, "too many requests from this address; wait and try again")
}

// fail maps an error to a response. Unknown errors are logged and answered
// without detail.
func (s *Server) fail(c *call, err error) {
	actor := c.user.ID
	if actor == "" {
		actor = "anonymous"
	}
	var tooLarge *http.MaxBytesError
	if refused := (*deviceAddressRefusal)(nil); errors.As(err, &refused) {
		s.answerDeviceAddress(c, actor, refused)
		return
	}
	if why := cause.Of(err); why.Code == cause.HostInspectOnly || why.Code == cause.WorkerBindingShared ||
		why.Code == cause.IISPayloadRequired || why.Code == cause.HTTPSysAppPayloadRequired || why.Code == cause.ServiceTargetPayloadRequired || why.Code == cause.ServiceKeyType || why.Code == cause.FederationHostMissing || why.Code == cause.FederationNodeRestricted || why.Code == cause.DiscoveryImportRestricted ||
		why.Code == cause.RollbackOutcomeUnknown || why.Code == cause.PriorAtomicUploadUnresolved ||
		why.Code == cause.SetupChanged {
		writeJSON(c.w, http.StatusConflict, struct {
			Error string     `json:"error"`
			Cause *causeView `json:"cause"`
		}{err.Error(), newCause(why, false, "warning")})
		return
	}
	// These forms name the refusal so clients can act without parsing the message.
	if why := cause.Of(err); (why.Code == cause.CAEABRequired || why.Code == cause.CertificateEnvironmentTooLow || why.Code == cause.CAEnvironmentRequired ||
		why.Code == cause.CertificateTemplateRefused || why.Code == cause.CANamesNotAllowed) && errors.Is(err, lifecycle.ErrInvalid) {
		writeJSON(c.w, http.StatusBadRequest, struct {
			Error string     `json:"error"`
			Cause *causeView `json:"cause"`
		}{err.Error(), newCause(why, false, "warning")})
		return
	}
	if secretstore.Is(err) {
		why := newCause(cause.Of(err), false, "warning")
		writeJSON(c.w, http.StatusConflict, struct {
			Error string     `json:"error"`
			Cause *causeView `json:"cause"`
		}{why.Summary, why})
		return
	}
	if why := cause.Of(err); why.Code == cause.PlatformAdminNeeded {
		s.record(c.r, actor, http.StatusForbidden)
		writeJSON(c.w, http.StatusForbidden, struct {
			Error string     `json:"error"`
			Cause *causeView `json:"cause"`
		}{cause.Sentence(why, false), newCause(why, false, "warning")})
		return
	}
	if code, refused := authn.ProblemCode(err); refused {
		status := http.StatusConflict
		switch code {
		case authn.ProblemConfirmation:
			s.deny(c.w, c.r, actor, http.StatusForbidden, err.Error())
			return
		case authn.ProblemUnreachable, authn.ProblemKeysUnavailable:
			status = http.StatusBadGateway
		case authn.ProblemBusy:
			status = http.StatusTooManyRequests
		}
		writeError(c.w, status, err.Error())
		return
	}
	switch {
	case errors.Is(err, authn.ErrBreakGlassOnly):
		writeError(c.w, http.StatusForbidden, err.Error()) // audited by authn
	case errors.Is(err, authn.ErrSignInInvalid):
		writeError(c.w, http.StatusBadRequest, err.Error())
	case errors.Is(err, authn.ErrSignInConflict), errors.Is(err, authn.ErrLastAdmin):
		writeError(c.w, http.StatusConflict, err.Error())
	case errors.Is(err, approval.ErrRequired):
		setMCPError(c.w, "approval_required")
		var req *approval.RequiredError
		if errors.As(err, &req) {
			setMCPApproval(c.w, req)
			if aerr := s.Service.Approvals.Refused(c.r.Context(), actor, req); aerr != nil {
				s.logAuditFailure("audit of a refused production action failed", aerr)
			}
		}
		s.deny(c.w, c.r, actor, http.StatusForbidden, err.Error())
	case errors.As(err, new(confirmationNeeded)), errors.Is(err, authn.ErrConfirmAgain):
		writeJSON(c.w, http.StatusBadRequest, map[string]string{"code": "confirmation_needed", "error": err.Error()})
	case errors.Is(err, authz.ErrTeamGrantRequired):
		s.record(c.r, actor, http.StatusForbidden)
		writeJSON(c.w, http.StatusForbidden, map[string]string{"code": "team_grant_required", "error": err.Error()})
	case errors.Is(err, authz.ErrEnvironment), errors.Is(err, authz.ErrRole), errors.Is(err, errForbidden), errors.Is(err, errReauth), errors.Is(err, authn.ErrDirectoryDown):
		if errors.Is(err, authz.ErrRole) || errors.Is(err, errForbidden) {
			setMCPError(c.w, "role_forbidden")
		}
		s.deny(c.w, c.r, actor, http.StatusForbidden, err.Error())
	case errors.Is(err, errTooManyRequests):
		writeError(c.w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, approval.ErrUnavailable), errors.Is(err, approval.ErrTemplateVersionChanged):
		writeError(c.w, http.StatusConflict, err.Error())
	case errors.Is(err, approval.ErrInvalid):
		writeError(c.w, http.StatusBadRequest, err.Error())
	case errors.Is(err, authn.ErrCredentials):
		writeError(c.w, http.StatusUnauthorized, err.Error()) // audited by authn
	case errors.Is(err, authn.ErrBootstrap), errors.Is(err, authn.ErrRecovery):
		s.deny(c.w, c.r, actor, http.StatusForbidden, err.Error())
	case errors.As(err, &tooLarge):
		writeError(c.w, http.StatusRequestEntityTooLarge, "the request body is too large")
	case errors.Is(err, lifecycle.ErrInvalid), errors.Is(err, authn.ErrWeak), errors.Is(err, errBadRequest):
		writeError(c.w, http.StatusBadRequest, err.Error())
	case errors.Is(err, lifecycle.ErrConflict), errors.As(err, new(*store.RetiredError)):
		writeError(c.w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrConflict):
		text, said := strings.CutPrefix(err.Error(), store.ErrConflict.Error()+": ")
		if !said {
			text = "an object with these identifying values already exists"
		}
		writeError(c.w, http.StatusConflict, text)
	case errors.Is(err, store.ErrNotFound):
		writeError(c.w, http.StatusNotFound, "not found")
	case errors.Is(err, netguard.ErrRefused), errors.Is(err, netguard.ErrUntrusted):
		writeError(c.w, http.StatusBadGateway, err.Error())
	default:
		if e, ok := remote.As(err); ok {
			writeError(c.w, http.StatusBadGateway, plainRemote(e))
			return
		}
		if s.SessionCell != nil || s.CellID != "" {
			s.Log.Error("request failed", "route", c.r.Pattern)
		} else {
			s.Log.Error("request failed", "method", c.r.Method, "path", c.r.URL.Path, "error", err.Error())
		}
		writeError(c.w, http.StatusInternalServerError, "internal error")
	}
}

// plainRemote is the text of a remote failure without its internal class.
func plainRemote(e *remote.Error) string {
	return strings.TrimPrefix(e.Error(), fmt.Sprintf("%s: ", e.Kind))
}

// rawBody is an answer that is not JSON.
type rawBody struct {
	contentType string
	data        []byte
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	if report, ok := body.(reportBody); ok {
		report.send(w, status)
		return
	}
	if raw, ok := body.(rawBody); ok {
		w.Header().Set("Content-Type", raw.contentType)
		w.WriteHeader(status)
		_, _ = w.Write(raw.data)
		return
	}
	data, err := json.Marshal(body)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal error"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
