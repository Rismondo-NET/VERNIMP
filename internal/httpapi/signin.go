package httpapi

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The sign-in with the directory. The two routes a browser navigates to, and
// is sent back to by the provider, are not same-origin JSON requests: the
// binding cookie and the single-use state take that check's place.
var browserRoutes = map[string]bool{
	http.MethodGet + " " + authn.SignInStartPath:     true,
	http.MethodPost + " " + authn.SignInCallbackPath: true,
}

// maxCallback bounds the form the provider has the browser post.
const maxCallback = 256 << 10 // signed SAML forms can include group claims
const maxOIDCCallback = 64 << 10

// flowPage is where the console picks a finished test or confirmation up.
const flowPage = "/?flow="

func (s *Server) signInRoutes() []route {
	get, post, put, del := http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete
	return append([]route{
		{get, "/api/v1/auth/options", true, "", s.signInOptions, scopePlatform, viaNone},
		{get, authn.SignInStartPath, true, "", s.startSignIn, scopePlatform, viaNone},
		{post, authn.SignInCallbackPath, true, "", s.signInCallback, scopePlatform, viaNone},
		{get, "/api/v1/auth/flows/{id}", false, "", s.signInFlow, scopePlatform, viaNone},
		{get, authn.SignInRoot + "/config", false, authz.Manage, s.signInConfig, scopePlatform, viaNone},
		{put, authn.SignInRoot + "/config", false, authz.Manage, s.putSignInConfig, scopePlatform, viaNone},
		{get, authn.SignInRoot + "/credential", false, authz.Manage, s.signInCertificate, scopePlatform, viaNone},
		{post, authn.SignInRoot + "/credential/prepare", false, authz.Manage, s.prepareSignInCertificate, scopePlatform, viaNone},
		{get, authn.SignInRoot + "/credential/prepared", false, authz.Manage, s.preparedSignInCertificate, scopePlatform, viaNone},
		{del, authn.SignInRoot + "/credential/prepared", false, authz.Manage, s.discardSignInCertificate, scopePlatform, viaNone},
		{post, authn.SignInRoot + "/credential/test", false, authz.Manage, s.testSignIn, scopePlatform, viaNone},
		{post, authn.SignInRoot + "/credential/activate", false, authz.Manage, s.activateSignIn, scopePlatform, viaNone},
		{post, authn.SignInRoot + "/deactivate", false, authz.Manage, s.deactivateSignIn, scopePlatform, viaNone},
		{post, "/api/v1/auth/reauth", false, authz.Manage, s.reauthAdministration, scopePlatform, viaNone},
		{get, "/api/v1/users/{id}/approvals", false, authz.Manage, s.userApprovals, scopeTenant, viaSession},
		{post, "/api/v1/users/{id}/disable", false, authz.Manage, s.setUserDisabled(true), scopePlatform, viaNone},
		{post, "/api/v1/users/{id}/enable", false, authz.Manage, s.setUserDisabled(false), scopePlatform, viaNone},
		{post, "/api/v1/approvals/reauth", false, authz.Manage, s.reauthApproval, scopeTenant, viaSession},
		{post, "/api/v1/updates/install/reauth", false, authz.Manage, s.reauthInstall, scopePlatform, viaNone},
	}, s.ldapRoutes()...)
}

// federation refuses the configuration routes of a server built without the
// sign-in with a directory.
func (s *Server) federation() (*authn.Federation, error) {
	if s.SignIn == nil {
		return nil, store.ErrNotFound
	}
	return s.SignIn, nil
}

func redirect(c *call, to string) (int, any, error) {
	c.w.Header().Set("Location", to)
	return http.StatusSeeOther, nil, nil
}

// problemPage sends the browser to the sign-in page, which asks for the
// sentence of the code.
func problemPage(c *call, code string) (int, any, error) {
	return redirect(c, "/?problem="+url.QueryEscape(code))
}

// redirectProblem turns any failure of a browser route into the sign-in page.
func (s *Server) redirectProblem(c *call, err error) (int, any, error) {
	code, refused := authn.ProblemCode(err)
	if !refused {
		code = authn.ProblemInternal
		s.Log.Error("sign-in failed", "path", c.r.URL.Path, "error", err.Error())
	}
	return problemPage(c, code)
}

// authority normalises a Host header or URL host for comparison.
func authority(hostport string) string {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		host, port = strings.Trim(hostport, "[]"), "443"
	}
	return net.JoinHostPort(strings.ToLower(strings.TrimSuffix(host, ".")), port)
}

// registeredAddress is the origin the provider sends browsers back to.
func (s *Server) registeredAddress() (*url.URL, bool) {
	if s.SignIn == nil {
		return nil, false
	}
	u, err := url.Parse(s.SignIn.RedirectURI)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, false
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, true
}

// atRegisteredAddress refuses to start, from a request body, a flow whose
// cookie the provider's answer would not carry.
func (s *Server) atRegisteredAddress(c *call) error {
	u, ok := s.console(c).registeredAddress()
	if ok && authority(c.r.Host) == authority(u.Host) {
		return nil
	}
	address := ""
	if ok {
		address = " (" + u.String() + ")"
	}
	return fmt.Errorf("%w: %s%s", authn.ErrSignInConflict, authn.ProblemMessage(authn.ProblemWrongAddress), address)
}

func (s *Server) setBindingCookie(c *call, value string) {
	http.SetCookie(c.w, &http.Cookie{Name: authn.SignInCookie, Value: value, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteNoneMode, MaxAge: int(authn.SignInFlowLifetime.Seconds())})
}

type problemView struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func viewProblem(code string) *problemView {
	if message := authn.ProblemMessage(code); message != "" {
		return &problemView{code, message}
	}
	return nil
}

// signInOptions is what the sign-in page needs before anyone has signed in.
func (s *Server) signInOptions(c *call) (int, any, error) {
	out := struct {
		Protocol   string `json:"protocol,omitempty"`
		LoginLabel string `json:"loginLabel,omitempty"`
		Directory  bool   `json:"directory"`
		LDAP       bool   `json:"ldap"`
		// DirectoryCode: the LDAP form asks for the code of the directory.
		DirectoryCode bool `json:"directoryCode"`
		// DirectoryTenant answers the code in the request: the tenant whose
		// administrators chose the server that gets the password.
		DirectoryTenant string       `json:"directoryTenant,omitempty"`
		StartURL        string       `json:"startUrl"`
		LocalSignIn     string       `json:"localSignIn"`
		CanonicalOrigin string       `json:"canonicalOrigin"`
		Unreachable     bool         `json:"unreachable"`
		Problem         *problemView `json:"problem"`
	}{LocalSignIn: store.LocalSignInAll, Problem: viewProblem(c.r.URL.Query().Get("problem"))}
	// The same for every installation with tenants, so that the page never says
	// which directories exist.
	out.LDAP = s.SignIn != nil && s.splitEdge()
	out.DirectoryCode = out.LDAP
	if code := c.r.URL.Query().Get("directory"); code != "" && out.LDAP {
		name, err := s.SignIn.LDAPDirectoryTenant(c.r.Context(), code)
		if err != nil {
			return failed(err)
		}
		out.DirectoryTenant = name
	}
	// Without a converted Microsoft directory nothing else works there.
	if s.SignIn == nil || s.splitEdge() && !s.convertedReady(c.r.Context()) {
		return ok(out)
	}
	settings, err := s.SignIn.Settings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	if !s.splitEdge() {
		out.LDAP, _, err = store.GetLDAPSessionPolicy(c.r.Context(), s.platformDB(), store.LDAPIdentityTenant)
		if err != nil {
			return failed(err)
		}
	}
	if settings.Active {
		out.Directory, out.StartURL, out.LocalSignIn = true, authn.SignInStartPath, settings.LocalSignIn
		out.Protocol, out.LoginLabel = settings.Protocol, settings.LoginLabel
		out.Unreachable = settings.Protocol != store.SignInProtocolSAML && s.SignIn.Unreached()
		if u, found := s.registeredAddress(); found {
			out.CanonicalOrigin = u.String()
		}
	}
	return ok(out)
}

func (s *Server) startSignIn(c *call) (int, any, error) {
	address, found := s.registeredAddress()
	if !found {
		return problemPage(c, authn.ProblemNotConfigured)
	}
	if authority(c.r.Host) != authority(address.Host) {
		// The cookie of this sign-in has to be one the provider's answer
		// carries: move to the registered address first, once.
		if !s.hostAllowed(address.Host) {
			return problemPage(c, authn.ProblemAddressNotServed)
		}
		if c.r.URL.Query().Get("canonical") != "" {
			return problemPage(c, authn.ProblemWrongAddress)
		}
		return redirect(c, address.String()+authn.SignInStartPath+"?canonical=1")
	}
	start := s.SignIn.StartSignIn
	if s.splitEdge() {
		start = s.SignIn.StartSplitSAML
		if s.convertedReady(c.r.Context()) {
			start = s.SignIn.StartConvertedSignIn
		}
	}
	departure, err := start(c.r.Context())
	if err != nil {
		if s.splitEdge() {
			return problemPage(c, authn.ProblemNotConfigured)
		}
		return s.redirectProblem(c, err)
	}
	s.setBindingCookie(c, departure.Cookie)
	return redirect(c, departure.URL)
}

func (s *Server) signInCallback(c *call) (int, any, error) {
	if s.SignIn == nil {
		return problemPage(c, authn.ProblemNotConfigured)
	}
	media, _, err := mime.ParseMediaType(c.r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		return problemPage(c, authn.ProblemExpired)
	}
	body, err := io.ReadAll(c.r.Body) // bounded by maxCallback in endpoint
	if err != nil {
		return problemPage(c, authn.ProblemExpired)
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return problemPage(c, authn.ProblemExpired)
	}
	in := authn.Callback{Source: source(c.r)}
	if form.Has("SAMLResponse") || form.Has("RelayState") {
		if len(form["RelayState"]) != 1 || len(form["SAMLResponse"]) != 1 || form.Get("SAMLResponse") == "" || form.Has("code") || form.Has("state") || form.Has("error") {
			return problemPage(c, authn.ProblemExpired)
		}
		in.State, in.SAMLResponse = form.Get("RelayState"), form.Get("SAMLResponse")
	} else {
		if len(body) > maxOIDCCallback || len(form["state"]) != 1 || len(form["code"]) > 1 || len(form["error"]) > 1 {
			return problemPage(c, authn.ProblemExpired)
		}
		in.State, in.Code, in.Error, in.Description = form.Get("state"), form.Get("code"), form.Get("error"), form.Get("error_description")
	}
	// Two cookies of this name mean that something besides this server wrote
	// one, so neither is believed.
	if cookies := c.r.CookiesNamed(authn.SignInCookie); len(cookies) == 1 {
		in.Cookie = cookies[0].Value
	}
	complete := s.SignIn.Complete
	if s.splitEdge() && s.convertedReady(c.r.Context()) {
		if in.Cookie == "" || in.State == "" || c.r.URL.RawQuery != "" || s.atRegisteredAddress(c) != nil || (in.SAMLResponse != "" && len(form) != 2) {
			return problemPage(c, authn.ProblemExpired)
		}
		complete = func(ctx context.Context, in authn.Callback) (authn.Arrival, error) {
			if arrival, confirmed, err := s.SignIn.ConfirmConverted(ctx, in); confirmed {
				return arrival, err
			}
			return s.ConvertedSignIn(ctx, in)
		}
	} else if s.splitEdge() {
		if len(form) != 2 || in.Cookie == "" || in.SAMLResponse == "" || in.State == "" || c.r.URL.RawQuery != "" || s.atRegisteredAddress(c) != nil || s.SplitSAML == nil {
			return problemPage(c, authn.ProblemExpired)
		}
		complete = s.SplitSAML
	}
	arrival, err := complete(c.r.Context(), in)
	if err != nil {
		if s.splitEdge() {
			return problemPage(c, authn.ProblemExpired)
		}
		s.Log.Error("sign-in failed", "path", c.r.URL.Path, "error", err.Error())
		if arrival.Problem == "" {
			arrival.Problem = authn.ProblemInternal
		}
	}
	// A post from elsewhere that matches no flow leaves a sign-in under way as
	// it is.
	if arrival.FlowID != "" {
		http.SetCookie(c.w, &http.Cookie{Name: authn.SignInCookie, Value: "", Path: "/", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteNoneMode, MaxAge: -1})
	}
	if arrival.Problem == "" && c.refund != nil {
		c.refund()
		// Leaving for the provider took a token too, and the person has come
		// back: a sign-in that succeeds costs the source nothing.
		if arrival.Session != nil {
			c.refund()
		}
	}
	switch {
	case arrival.Session != nil && arrival.Problem == "":
		setSessionCookie(c, arrival.Session.Token)
		return redirect(c, "/")
	case arrival.FlowID != "" && arrival.Purpose != authn.PurposeSignIn:
		return redirect(c, flowPage+url.QueryEscape(arrival.FlowID))
	}
	return problemPage(c, arrival.Problem)
}

type flowView struct {
	ID             string          `json:"id"`
	Purpose        string          `json:"purpose"`
	Status         string          `json:"status"`
	Problem        *problemView    `json:"problem"`
	Request        json.RawMessage `json:"request"`
	Result         json.RawMessage `json:"result,omitempty"`
	ConfirmedUntil *string         `json:"confirmedUntil"`
}

func (s *Server) signInFlow(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	flow, err := f.Flow(c.r.Context(), c.id(), c.user, c.token)
	if err != nil {
		return failed(err)
	}
	out := flowView{ID: flow.ID, Purpose: flow.Purpose, Status: flow.Status, Problem: viewProblem(flow.Problem), ConfirmedUntil: stamp(flow.ConfirmedUntil)}
	if flow.Result != "" {
		out.Result = json.RawMessage(flow.Result)
	}
	if flow.Request != "" {
		out.Request = json.RawMessage(flow.Request)
	}
	return ok(out)
}

// ---- configuration ----

type signInCertificateView struct {
	// Thumbprint is the SHA-1 thumbprint as the app registration lists it.
	Thumbprint string  `json:"thumbprint"`
	SHA256     string  `json:"sha256"`
	NotAfter   *string `json:"notAfter"`
}

func viewCertificate(pem string) *signInCertificateView {
	certs, err := pki.ParseCertificatesPEM([]byte(pem))
	if pem == "" || err != nil || len(certs) != 1 {
		return nil
	}
	short, long := sha1.Sum(certs[0].Raw), sha256.Sum256(certs[0].Raw)
	return &signInCertificateView{Thumbprint: strings.ToUpper(hex.EncodeToString(short[:])), SHA256: hex.EncodeToString(long[:]), NotAfter: stamp(certs[0].NotAfter)}
}

type signInConfigView struct {
	authn.EntraOptions
	TenantID               string                 `json:"tenantId"`
	ClientID               string                 `json:"clientId"`
	LocalSignIn            string                 `json:"localSignIn"`
	Active                 bool                   `json:"active"`
	RedirectURI            string                 `json:"redirectUri"`
	RedirectURIIsIPAddress bool                   `json:"redirectUriIsIpAddress"`
	RedirectURIHostAllowed bool                   `json:"redirectUriHostAllowed"`
	SessionMinutes         int                    `json:"directorySessionMinutes"`
	Certificate            *signInCertificateView `json:"certificate"`
	Prepared               *signInCertificateView `json:"prepared"`
	TestedAt               *string                `json:"testedAt"`
	RoleSources            store.EntraRoles       `json:"roleSources"`
	CanActivate            bool                   `json:"canActivate"`
	// Unused is an OpenID Connect certificate prepared before a change to SAML.
	Unused *signInCertificateView `json:"unusedCertificate,omitempty"`
}

func (s *Server) signInConfig(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	settings, err := f.Settings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	out := signInConfigView{TenantID: settings.TenantID, ClientID: settings.ClientID, LocalSignIn: settings.LocalSignIn, Active: settings.Active,
		SessionMinutes: settings.SessionMinutes, RoleSources: authn.EntraRolePolicy(settings),
		RedirectURI: f.RedirectURI, Certificate: viewCertificate(settings.CertificatePEM), Prepared: viewCertificate(settings.PendingCertificatePEM),
		CanActivate: f.Tested(settings) && (!settings.Active || settings.PendingSecretID != "")}
	if u, found := s.registeredAddress(); found {
		out.RedirectURIIsIPAddress = net.ParseIP(u.Hostname()) != nil
		out.RedirectURIHostAllowed = s.hostAllowed(u.Host)
	}
	out.EntraOptions = authn.EntraOptions{Protocol: settings.Protocol, LoginLabel: &settings.LoginLabel, SAMLEntityID: settings.SAMLEntityID, SAMLSigningCertificate: settings.SAMLSigningCertificate}
	if settings.Protocol == store.SignInProtocolSAML {
		out.CanActivate = f.Tested(settings) && !settings.Active
		out.Unused = out.Prepared
		out.Certificate, out.Prepared = nil, nil
		if settings.Active {
			out.Certificate = viewCertificate(settings.SAMLSigningCertificate)
		} else {
			out.Prepared = viewCertificate(settings.SAMLSigningCertificate)
		}
	}
	out.TestedAt = stamp(f.LastTest(settings))
	return ok(out)
}

func (s *Server) putSignInConfig(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in struct {
		confirmation
		authn.EntraOptions
		TenantID       string            `json:"tenantId"`
		ClientID       string            `json:"clientId"`
		LocalSignIn    string            `json:"localSignIn"`
		SessionMinutes int               `json:"directorySessionMinutes"`
		RoleSources    *store.EntraRoles `json:"roleSources"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	change := administration{Action: configureSignIn, EntraOptions: in.EntraOptions, TenantID: in.TenantID, ClientID: in.ClientID, LocalSignIn: in.LocalSignIn, SessionMinutes: in.SessionMinutes, RoleSources: in.RoleSources}
	if err := s.confirmChange(c, in.confirmation, change); err != nil {
		return failed(err)
	}
	if err := f.Configure(c.r.Context(), c.user.ID, in.TenantID, in.ClientID, in.LocalSignIn, in.SessionMinutes, in.RoleSources, in.EntraOptions); err != nil {
		return failed(err)
	}
	return s.signInConfig(c)
}

// signInChange runs a confirmed change of the sign-in configuration and answers
// with the result.
func (s *Server) signInChange(c *call, action string, change func(*authn.Federation) error) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in confirmation
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.confirmChange(c, in, administration{Action: action}); err != nil {
		return failed(err)
	}
	if err := change(f); err != nil {
		return failed(err)
	}
	return s.signInConfig(c)
}

func (s *Server) prepareSignInCertificate(c *call) (int, any, error) {
	return s.signInChange(c, prepareCredential, func(f *authn.Federation) error { return f.Prepare(c.r.Context(), c.user.ID) })
}

func (s *Server) discardSignInCertificate(c *call) (int, any, error) {
	// Dropping a certificate that is not in use changes nobody's way in.
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	if err := f.Discard(c.r.Context(), c.user.ID); err != nil {
		return failed(err)
	}
	return s.signInConfig(c)
}

func (s *Server) activateSignIn(c *call) (int, any, error) {
	return s.signInChange(c, activateCredential, func(f *authn.Federation) error { return f.Activate(c.r.Context(), c.user.ID) })
}

func (s *Server) deactivateSignIn(c *call) (int, any, error) {
	return s.signInChange(c, deactivateSignIn, func(f *authn.Federation) error { return f.Deactivate(c.r.Context(), c.user.ID) })
}

func (s *Server) signInCertificate(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	settings, err := f.Settings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return certificateDownload(c, settings.CertificatePEM, "vernimp-sign-in.cer")
}

func (s *Server) preparedSignInCertificate(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	settings, err := f.Settings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return certificateDownload(c, settings.PendingCertificatePEM, "vernimp-sign-in-next.cer")
}

type departureView struct {
	FlowID string `json:"flowId"`
	URL    string `json:"url"`
}

type reauthView struct {
	ReauthID string `json:"reauthId"`
	URL      string `json:"url"`
}

// leave hands the browser's next address to the console and binds the flow to
// this browser.
func (s *Server) leave(c *call, departure authn.Departure, err error) (int, any, error) {
	if err != nil {
		return failed(err)
	}
	s.setBindingCookie(c, departure.Cookie)
	return ok(departureView{FlowID: departure.FlowID, URL: departure.URL})
}

// leaveToConfirm is leave for a confirmation, whose flow is the reauthId the
// action is posted with.
func (s *Server) leaveToConfirm(c *call, departure authn.Departure, err error) (int, any, error) {
	if err != nil {
		return failed(err)
	}
	s.setBindingCookie(c, departure.Cookie)
	return ok(reauthView{ReauthID: departure.FlowID, URL: departure.URL})
}

func (s *Server) testSignIn(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	departure, err := f.StartTest(c.r.Context(), c.user, c.token)
	return s.leave(c, departure, err)
}

// ---- changes of who can sign in ----

// The changes of accounts and of the sign-in. Each is confirmed like an
// approval: a stolen session alone makes none of them.
const (
	createAccount      = "user.create"
	disableAccount     = "user.disable"
	enableAccount      = "user.enable"
	changeAccess       = "access.configure"
	configureSignIn    = "sign_in.configure"
	prepareCredential  = "sign_in.prepare"
	activateCredential = "sign_in.activate"
	deactivateSignIn   = "sign_in.deactivate"
)

// confirmation is how a person shows that they are at the session: the own
// password of a local user, or a fresh sign-in of a user of the directory.
type confirmation struct {
	OwnPassword secretField `json:"ownPassword"`
	ReauthID    string      `json:"reauthId"`
}

// administration is one such change. A user of the directory signs in again for
// exactly this.
type administration struct {
	Revision     string `json:"revision,omitempty"`
	Name         string `json:"name,omitempty"`
	Acknowledged bool   `json:"acknowledged,omitempty"`
	authn.EntraOptions
	Action         string                  `json:"action"`
	RequestID      string                  `json:"requestId,omitempty"`
	UserID         string                  `json:"userId"`
	Username       string                  `json:"username"`
	Role           string                  `json:"role"`
	Policy         *lifecycle.AccessChange `json:"policy,omitempty"`
	TenantID       string                  `json:"tenantId"`
	ClientID       string                  `json:"clientId"`
	LocalSignIn    string                  `json:"localSignIn"`
	SessionMinutes int                     `json:"directorySessionMinutes"`
	RoleSources    *store.EntraRoles       `json:"roleSources,omitempty"`
	LDAPDirectory  *ldap.Config            `json:"ldapDirectory,omitempty"`
	LDAPVersion    int64                   `json:"ldapVersion,omitempty"`
	// TenantDirectory: the LDAP action is for the session's own tenant.
	TenantDirectory       bool `json:"tenantDirectory,omitempty"`
	ReplaceBindCredential bool `json:"replaceBindCredential,omitempty"`
	// SettingsRevision and ServerSettings are a change of the server settings.
	SettingsRevision int64                      `json:"settingsRevision,omitempty"`
	ServerSettings   map[string]json.RawMessage `json:"serverSettings,omitempty"`
	// ConfirmAgain is the new value; Installation says that it is not only for
	// the session's own tenant.
	ConfirmAgain string `json:"confirmAgain,omitempty"`
	Installation bool   `json:"installation,omitempty"`
}

// canonical keeps what the action is about, in one form.
func (a administration) canonical() (administration, bool) {
	out := administration{Action: a.Action}
	switch a.Action {
	case deleteTenantAction:
		out.TenantID, out.Name = a.TenantID, a.Name
	case approveCertificateRequest:
		out.RequestID = a.RequestID
		if out.RequestID == "" {
			return out, false
		}
	case approval.ConfirmAgainChange:
		out.ConfirmAgain, out.Installation = a.ConfirmAgain, a.Installation
	case createAccount:
		out.Username, out.Role = a.Username, a.Role
	case disableAccount, enableAccount:
		out.UserID = a.UserID
	case authn.ResetPassword, authn.RetireAccount, authn.DeleteAccount:
		out.UserID = a.UserID
	case authn.ChangeRole:
		out.UserID, out.Role = a.UserID, a.Role
	case changeAccess:
		if a.Policy == nil {
			return out, false
		}
		out.Policy = a.Policy
	case configureSignIn:
		out.EntraOptions = a.EntraOptions
		out.TenantID, out.ClientID = strings.ToLower(strings.TrimSpace(a.TenantID)), strings.ToLower(strings.TrimSpace(a.ClientID))
		out.LocalSignIn, out.SessionMinutes, out.RoleSources = a.LocalSignIn, a.SessionMinutes, a.RoleSources
	case configureLDAP:
		out.LDAPDirectory, out.SessionMinutes, out.ReplaceBindCredential = a.LDAPDirectory, a.SessionMinutes, a.ReplaceBindCredential
		out.LDAPVersion, out.TenantDirectory = a.LDAPVersion, a.TenantDirectory
	case activateLDAP, deactivateLDAP, removeLDAP:
		out.LDAPVersion, out.TenantDirectory = a.LDAPVersion, a.TenantDirectory
	case changeServerSettings:
		out.SettingsRevision, out.ServerSettings = a.SettingsRevision, compactValues(a.ServerSettings)
	case prepareCredential, activateCredential, deactivateSignIn:
	default:
		return out, false
	}
	return out, true
}

// refused says why a change could not be made. It is asked before the person
// confirms it, here and before the person is sent to the directory, so that a
// mistake costs neither the password nor a sign-in there. The change itself
// checks again when it is made.
func (s *Server) refused(c *call, change administration) error {
	ctx := c.r.Context()
	if account, ok := tenantAccountChange(change); ok && s.CellID != "" {
		_, _, err := s.Auth.CheckTenantAccount(ctx, s.platformDB(), s.db(), c.user, s.CellID, c.tenant.PlatformAdmin, account)
		if err != nil || account.Action != authn.DeleteAccount {
			return err
		}
		open, release := s.console(c).accountTenant(c, s, new(approval.Given))
		defer release()
		_, err = s.Auth.TenantsWithCopy(ctx, s.platformDB(), account.UserID, s.CellID, c.tenant.PlatformAdmin, open)
		return err
	}
	switch change.Action {
	case approval.ConfirmAgainChange:
		at := s
		if change.Installation {
			at = s.console(c)
		}
		own, err := at.ownsConfirmAgain(c)
		if err != nil {
			return err
		}
		have, err := at.readConfirmAgain(ctx, own)
		if err != nil {
			return err
		}
		return have.check(change.ConfirmAgain)
	case deleteTenantAction:
		return s.console(c).checkTenantDeletion(c, change)
	case authn.ResetPassword, authn.ChangeRole, authn.RetireAccount, authn.DeleteAccount:
		_, err := authn.CheckLocalChange(ctx, s.platformDB(), c.user, change.Action, change.UserID, change.Role)
		return err
	case changeAccess:
		_, err := s.as(c).AccessPolicy(ctx, change.Policy)
		return err
	case approveCertificateRequest:
		req, err := store.GetCertificateRequest(ctx, s.db(), change.RequestID)
		if err != nil {
			return err
		}
		if !req.Production || req.State != store.RequestSubmitted {
			return errBadRequest
		}
		return nil
	case createAccount:
		return s.Auth.CheckNewUser(ctx, change.Username, authz.Role(change.Role))
	case disableAccount, enableAccount:
		return s.Auth.CheckSetDisabled(ctx, change.UserID, change.Action == disableAccount)
	case changeServerSettings:
		server := s.console(c)
		if err := server.settingsAdmin(c); err != nil {
			return err
		}
		_, err := server.Settings.Review(ctx, serversettings.Change{Revision: change.SettingsRevision, Values: change.ServerSettings})
		return err
	}
	f, err := s.console(c).federation()
	if err != nil {
		return err
	}
	switch change.Action {
	case configureSignIn:
		return f.CheckConfigure(ctx, change.TenantID, change.ClientID, change.LocalSignIn, change.SessionMinutes, change.RoleSources, change.EntraOptions)
	case configureLDAP:
		if change.LDAPDirectory == nil {
			return fmt.Errorf("%w: LDAP directory settings are required", errBadRequest)
		}
		version := &change.LDAPVersion
		if *version == 0 && !s.Auth.PlatformOnly() {
			version = nil // an older client did not name one
		}
		return f.CheckConfigureLDAP(ctx, ldapAdmin(c, change.TenantDirectory), version, *change.LDAPDirectory, change.SessionMinutes, change.ReplaceBindCredential)
	case activateLDAP, deactivateLDAP:
		return f.CheckLDAPActive(ctx, ldapAdmin(c, change.TenantDirectory), change.LDAPVersion, change.Action == activateLDAP)
	case removeLDAP:
		return f.CheckRemoveLDAP(ctx, ldapAdmin(c, change.TenantDirectory), change.LDAPVersion)
	case prepareCredential:
		return f.CheckPrepare(ctx)
	case activateCredential:
		return f.CheckActivate(ctx)
	}
	return f.CheckDeactivate(ctx)
}

// confirmChange is changeConfirmation for a write that always asks and checks
// the session itself.
func (s *Server) confirmChange(c *call, by confirmation, change administration) error {
	_, err := s.changeConfirmation(c, by, change)
	return err
}

// changeConfirmation confirms a change of accounts, access or sign-in.
func (s *Server) changeConfirmation(c *call, by confirmation, change administration) (context.Context, error) {
	ctx := c.r.Context()
	request, known := change.canonical()
	if !known {
		by.OwnPassword.value.Zero()
		return ctx, fmt.Errorf("%w: unknown action", errBadRequest)
	}
	if err := s.refused(c, request); err != nil {
		by.OwnPassword.value.Zero()
		return ctx, err
	}
	return s.personConfirmation(c, by, request.Action, request)
}

// personConfirmation confirms one administrative request.
func (s *Server) personConfirmation(c *call, by confirmation, action string, request any) (context.Context, error) {
	return s.actionConfirmation(c, by.OwnPassword, by.ReauthID, authn.PurposeAdministration, action, request)
}

func (s *Server) reauthAdministration(c *call) (int, any, error) {
	if s.splitEdge() {
		return s.reauthTenantAdministration(c)
	}
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in administration
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Action == "convert_tenants" || in.Action == "sign_out_others" {
		if !s.canConvertTenant(c) || authn.UserSource(c.user) != authn.SourceDirectory || c.r.TLS == nil || s.atRegisteredAddress(c) != nil || s.TenantConversion == nil {
			return failed(errForbidden)
		}
		if in.Action == "sign_out_others" {
			ctx := c.r.Context()
			if s.TenantConversion(ctx, c.user, c.token, source(c.r), "", vault.Secret{}).Reason != ConversionOtherSessions {
				return failed(store.ErrConflict)
			}
			list, revision, err := s.Auth.OtherConversionSessions(ctx, c.user, c.token)
			if err != nil {
				return failed(err)
			}
			if len(list) == 0 || revision != in.Revision {
				return failed(store.ErrConflict)
			}
			departure, err := f.StartConfirmation(ctx, authn.PurposeAdministration, c.user, c.token, authn.SignOutOthersRequest(revision))
			return s.leaveToConfirm(c, departure, err)
		}
		if !in.Acknowledged || !tenantDisplayName.MatchString(in.Name) || strings.TrimSpace(in.Name) != in.Name {
			return failed(errBadRequest)
		}
		if check := s.TenantConversion(c.r.Context(), c.user, c.token, source(c.r), "", vault.Secret{}); check.Reason != ConversionReady {
			return conversionRefused(check)
		}
		departure, err := f.StartConfirmation(c.r.Context(), authn.PurposeAdministration, c.user, c.token, authn.TenantConversionRequest(in.Name))
		return s.leaveToConfirm(c, departure, err)
	}
	request, known := in.canonical()
	if !known {
		return failed(fmt.Errorf("%w: unknown action", errBadRequest))
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	if err := s.refused(c, request); err != nil {
		return failed(err)
	}
	departure, err := f.StartConfirmation(c.r.Context(), authn.PurposeAdministration, c.user, c.token, request)
	return s.leaveToConfirm(c, departure, err)
}

// confirmedChange is how ctx confirms the change of an account.
func (s *Server) confirmedChange(ctx context.Context, action string) authn.Confirmed {
	return authn.Confirmed{
		Check:  func(tx *sql.Tx) error { return approval.RequireConfirmation(ctx, tx, s.Auth.Clock.Now(), action) },
		Detail: func(detail map[string]any) { approval.ConfirmationDetail(ctx, detail) },
	}
}

func (s *Server) setUserDisabled(disabled bool) func(*call) (int, any, error) {
	action := enableAccount
	if disabled {
		action = disableAccount
	}
	return func(c *call) (int, any, error) {
		var in confirmation
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
		if s.splitEdge() {
			return s.changeTenantUser(c, in, administration{Action: action, UserID: c.id()}, vault.Secret{})
		}
		ctx, err := s.changeConfirmation(c, in, administration{Action: action, UserID: c.id()})
		if err != nil {
			return failed(err)
		}
		var given approval.Given
		u, err := s.Auth.SetDisabled(c.r.Context(), c.user.ID, c.id(), disabled, func(tx *sql.Tx, u store.User) error {
			var err error
			given, err = s.as(c).ApproverChanged(c.r.Context(), tx, u.ID, disabled)
			return err
		}, s.confirmedChange(ctx, action))
		if err != nil {
			return failed(err)
		}
		if !disabled {
			return ok(viewUser(u))
		}
		names, err := s.approvalNames(c, append(given.SingleUse, given.Standing...)...)
		if err != nil {
			return failed(err)
		}
		return ok(s.viewDisabled(u, given, names))
	}
}

// disabledUser is the answer of disabling: the user, and what became of the
// approvals the user gave.
type disabledUser struct {
	userView
	Revoked  []approvalView `json:"revokedApprovals"`
	Standing []approvalView `json:"standingApprovals"`
}

func (s *Server) viewDisabled(u store.User, given approval.Given, names map[string]string) disabledUser {
	return disabledUser{userView: viewUser(u), Revoked: s.viewApprovals(given.SingleUse, names), Standing: s.viewApprovals(given.Standing, names)}
}

func (s *Server) viewApprovals(all []approval.Approval, names map[string]string) []approvalView {
	out := make([]approvalView, 0, len(all))
	for _, a := range all {
		out = append(out, s.viewApproval(a, names))
	}
	return out
}

// userApprovals says what is in force of what a user gave, so that a person sees
// what disabling the user does before doing it.
func (s *Server) userApprovals(c *call) (int, any, error) {
	if err := s.accountHere(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	given, err := s.as(c).ApprovalsGivenBy(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	names, err := s.approvalNames(c, append(given.SingleUse, given.Standing...)...)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"singleUse": s.viewApprovals(given.SingleUse, names), "standing": s.viewApprovals(given.Standing, names)})
}

// ---- confirming with the directory ----

// An explicit null or empty ID must not widen a job grant to any renewal.
type renewalJobID string

func (id *renewalJobID) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil || value == "" || *id != "" {
		return errBadRequest
	}
	*id = renewalJobID(value)
	return nil
}

// approvalRequest is what a person confirms when they give an approval. Its
// canonical form is what a confirmation is bound to.
type approvalRequest struct {
	Kind             string         `json:"kind"`
	Action           string         `json:"action"`
	RenewalJobID     renewalJobID   `json:"renewalJobId,omitempty"`
	Objects          []approval.Ref `json:"objects"`
	CertificateID    string         `json:"certificateId"`
	ScopeHash        string         `json:"scopeHash,omitempty"`
	BindingIDs       []string       `json:"bindingIds"`
	Actions          []string       `json:"actions"`
	ExpiresInMinutes int            `json:"expiresInMinutes"`
	ExpiresAt        *time.Time     `json:"expiresAt,omitempty"`
	Reason           string         `json:"reason"`
	// PolicyVersion is the policyVersion of the preview: what the VERNIMP CA may
	// issue under this approval.
	PolicyVersion string `json:"policyVersion,omitempty"`
	// SetupID and Revision name an approval a setup waits for; see fromSetup.
	SetupID  string `json:"setupId,omitempty"`
	Revision string `json:"revision,omitempty"`
}

func (r approvalRequest) canonical() approvalRequest {
	r.Objects, r.BindingIDs, r.Actions = list(r.Objects), list(r.BindingIDs), list(r.Actions)
	return r
}

func (r approvalRequest) input() approval.CreateInput {
	in := approval.CreateInput{Kind: r.Kind, Reason: r.Reason, TTL: lifecycle.ApprovalTTL(r.ExpiresInMinutes),
		Action: r.Action, Objects: r.Objects, CertificateID: r.CertificateID, ScopeHash: r.ScopeHash, BindingIDs: r.BindingIDs, Actions: r.Actions}
	in.RenewalJobID, in.PolicyVersion = string(r.RenewalJobID), r.PolicyVersion
	if r.ExpiresAt != nil {
		in.End = *r.ExpiresAt
	}
	return in
}

func (r approvalRequest) check() error {
	if r.Kind == approval.Standing && r.ScopeHash == "" {
		return fmt.Errorf("%w: preview the standing approval and include its scope hash", errBadRequest)
	}
	// Absolute end dates are available beyond the representable time.Duration.
	const maxDurationMinutes = int64(1<<63-1) / int64(time.Minute)
	if r.ExpiresInMinutes < 0 || int64(r.ExpiresInMinutes) > maxDurationMinutes ||
		(r.Kind == approval.SingleUse && r.ExpiresInMinutes > int(approval.MaxSingleUseTTL.Minutes())) {
		return fmt.Errorf("%w: expiresInMinutes is outside the allowed lifetime", errBadRequest)
	}
	if r.ExpiresAt != nil && (r.Kind != approval.Standing || r.ExpiresInMinutes != 0 || r.ExpiresAt.IsZero()) {
		return fmt.Errorf("%w: expiresAt is an alternative to expiresInMinutes for a standing approval", errBadRequest)
	}
	return nil
}

type installRequest struct {
	Version   string `json:"version"`
	ReleaseID int64  `json:"releaseId"`
}

// actionConfirmation is the one way to an action that a person has to confirm.
// Their sign-in or last confirmation counts as long as the setting says, unless
// the rule of the action always asks. A password or reauthId that was sent is
// always checked, and then stands for later actions. The returned context
// carries the proof; the write checks it again in its own transaction.
func (s *Server) actionConfirmation(c *call, password secretField, reauthID, purpose, action string, request any) (context.Context, error) {
	ctx := c.r.Context()
	defer password.value.Zero()
	if c.token == "" || approval.IsMCP(ctx) {
		return ctx, errForbidden
	}
	if s.CellID != "" {
		return s.tenantConfirmation(c, password, reauthID, purpose, action, request)
	}
	if reauthID == "" && password.value.IsZero() && !approval.RuleFor(action).Fresh {
		proof, err := s.standingConfirmation(ctx, s.platformDB(), c)
		if err != nil {
			return ctx, err
		}
		if !proof.At.IsZero() && s.sameInDirectory(c) {
			return approval.WithConfirmation(ctx, proof, func(ctx context.Context, q store.Querier) error {
				current, err := s.standingConfirmation(ctx, q, c)
				if err == nil && current.At.IsZero() {
					return authn.ErrConfirmAgain
				}
				return err
			}), nil
		}
	}
	if err := s.verifyConfirmation(c, password, reauthID, purpose, request); err != nil {
		return ctx, err
	}
	method := "password"
	if source := authn.UserSource(c.user); source != authn.SourceLocal {
		method = source
	}
	proof, err := s.Auth.RememberConfirmation(ctx, c.token, c.user, method)
	if err != nil {
		return ctx, sessionRefusal(err)
	}
	return approval.WithConfirmation(ctx, proof, func(ctx context.Context, q store.Querier) error {
		valid, err := s.Auth.ConfirmationSessionValid(ctx, q, c.token, c.user)
		if err == nil && !valid {
			return errForbidden
		}
		return err
	}), nil
}

// confirmationNeeded refuses an action because the person has not confirmed it.
// Its code tells the console to ask for the proof and keep everything else.
type confirmationNeeded struct{ text string }

func (e confirmationNeeded) Error() string { return errBadRequest.Error() + ": " + e.text }
func (e confirmationNeeded) Unwrap() error { return errBadRequest }

func (s *Server) verifyConfirmation(c *call, password secretField, reauthID, purpose string, request any) error {
	if authn.UserSource(c.user) == authn.SourceLDAP {
		return s.confirmLDAPPassword(c, password, reauthID, purpose)
	}
	if !c.user.External() {
		if reauthID != "" {
			password.value.Zero()
			return fmt.Errorf("%w: a local user confirms with the password, not with reauthId", errBadRequest)
		}
		return s.reauthenticate(c, password)
	}
	defer password.value.Zero()
	if !password.value.IsZero() {
		return fmt.Errorf("%w: you sign in with Microsoft: confirm with Microsoft, not with a password", errBadRequest)
	}
	if reauthID == "" {
		return confirmationNeeded{"reauthId is required: confirm with Microsoft first"}
	}
	f, err := s.federation()
	if err != nil || c.token == "" {
		return errForbidden
	}
	return f.Confirm(c.r.Context(), purpose, reauthID, c.user, c.token, request, source(c.r))
}

func (s *Server) reauthApproval(c *call) (int, any, error) {
	f, err := s.console(c).federation()
	if err != nil {
		return failed(err)
	}
	var in approvalRequest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.fromSetup(c, &in); err != nil {
		return failed(err)
	}
	if err := in.check(); err != nil {
		return failed(err)
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	if err := s.Service.Approvals.CheckCreate(c.r.Context(), s.db(), c.user.ID, in.input()); err != nil {
		return failed(err)
	}
	departure, err := s.startConfirmation(c, f, authn.PurposeApproval, in.canonical())
	return s.leaveToConfirm(c, departure, err)
}

func (s *Server) reauthInstall(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in installRequest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if !updates.ValidVersion(in.Version) || in.ReleaseID <= 0 {
		return failed(fmt.Errorf("%w: select a valid release", errBadRequest))
	}
	if err := s.atRegisteredAddress(c); err != nil {
		return failed(err)
	}
	if err := s.Service.CheckUpdateRequest(c.r.Context(), "install", in.Version, in.ReleaseID); err != nil {
		return failed(err)
	}
	departure, err := f.StartConfirmation(c.r.Context(), authn.PurposeUpdateInstall, c.user, c.token, in)
	return s.leaveToConfirm(c, departure, err)
}
