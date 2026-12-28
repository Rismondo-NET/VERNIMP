// Package httpapi serves the JSON API under /api/v1 and the static console.
// api/openapi.yaml describes it; a test keeps the two together.
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/scep"
	"github.com/Rismondo-NET/VERNIMP/internal/serversettings"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/web"
)

// platformDB reads installation data through Auth, never the cell service.
// Rechecks inside a combined write use the caller's transaction instead.
func (s *Server) platformDB() store.Querier { return s.Auth.DB.SQL() }

// Server holds what the handlers need.
type Server struct {
	// PreparingTenants says that the first administrator must not be signed in.
	PreparingTenants bool
	TenantConversion func(context.Context, store.User, string, string, string, vault.Secret) ConversionCheck
	// SessionCell is set only on the split platform edge. A cell never has
	// a resolver and cannot traverse to a peer.
	SessionCell func(context.Context, string) *Server
	// PeerCell admits a second tenant to an account change; see admitPeer.
	PeerCell         func(context.Context, string) (*Server, func(), error)
	PrepareTenant    authn.TenantPreparer
	TenantTransition authn.TenantTransition
	// TenantControl is set on the split root only (tenant_state.go).
	TenantControl *TenantControl
	// ReviewTenantNetworks reads the effect of an assignment, for a new tenant
	// without an ID. ChangeTenantNetworks commits and applies a reviewed one.
	ReviewTenantNetworks func(ctx context.Context, id, base string, next store.TenantAssignment) (lifecycle.TenantNetworkReview, error)
	ChangeTenantNetworks func(ctx context.Context, id, revision string, next store.TenantAssignment, commit func() error) (restart bool, err error)
	TenantRestore        func(context.Context, string, string, string, string, string) (string, error)
	CheckpointStatus     func() string // supervised service only, never authorizes recovery
	SplitRequest         func(http.Handler) http.Handler
	MessageHint          func(string) (string, error) // platform only; never a routing source
	CellID               string
	Addresses            *store.TenantAddresses // of the tenant CellID; nil in a combined installation
	boundOnce            sync.Once
	bound                map[string]route
	UpdateDrained        func(context.Context) bool
	Auth                 *authn.Service
	// Installation answers for the platform database on the split edge: the
	// alerts about the server and their channels (installation.go).
	Installation *Server
	// Settings are the settings of the server itself. A tenant's server has none.
	Settings *serversettings.Service
	// SignIn is the sign-in with a directory.
	SignIn    *authn.Federation
	SplitSAML func(context.Context, authn.Callback) (authn.Arrival, error)
	// ConvertedSignIn finishes the Entra sign-in (OIDC or SAML) of a converted
	// multi-user installation on the bound edge. The owner of the live cells
	// wires it to SignIn.SignInConverted with its fence and cell checks.
	ConvertedSignIn func(context.Context, authn.Callback) (authn.Arrival, error)
	Service         *lifecycle.Service
	// RecoverAdmin redeems a one-use recovery code from the server.
	RecoverAdmin func(ctx context.Context, code vault.Secret, username string, password vault.Secret) error
	Audit        *audit.Writer
	Log          *slog.Logger
	// AllowedHosts are the host names the server answers to (without port).
	AllowedHosts []string
	Version      string
	// MetricsScrape authenticates the console's separate bearer-token endpoint.
	MetricsScrape http.Handler
	// Static is the console, Brand its assets; either may be nil.
	Static, Brand fs.FS
	// MigratedConsole serves only the compiled public files on a bound
	// platform. It grants no API or tenant access.
	MigratedConsole bool
	// Clock times the per-source limits. Limits override the defaults.
	Clock      clock.Clock
	Limits     Limits
	Enrollment http.Handler  // RFC 8555 listener on the console TLS port
	SCEP       *scep.Server  // RFC 8894 on the same port, and RFC 7030 on the EST listener
	Unmatched  scep.Attempts // listener failures without a tenant or profile
	// CAFiles answers the public /pki/ files of the issuing CAs.
	CAFiles func(*http.Request) *http.Response
	// InternalCA is the installation's own CA, when it has one: its certificate
	// is public (GET /api/v1/internal-ca) and its fingerprint is in the health
	// answer. Nothing of its key is reachable through this interface.
	InternalCA InternalCA
	// RequestDigest is a keyed digest of a request, under a key that is not in
	// the database (the vault's). The answers kept for Idempotency-Key repeats
	// are recognised by it. Without it no answer is kept: a plain hash of a body
	// that carries a token would let a stolen database test guesses of it.
	RequestDigest func(data []byte) (string, error)
	// PublicURL is the console's HTTPS origin as people open it (public_url),
	// offered as a link on the page of a refused host name. Empty: no link.
	PublicURL              string
	AgentIndex             *workerchan.AgentIndex // split edge only
	AgentRoots             *workerchan.AgentRoots // split edge only
	WorkerPort             string
	WorkerNames            func() []string
	WorkerAdoptionDisabled bool
	// WorkerUnassignedAdoptionDisabled refuses adoption requests from source
	// addresses in no configured environment.
	WorkerUnassignedAdoptionDisabled bool
	// SharedUse is asked before a signed-in person changes something: path is
	// the address of the request and body every text in it. It refuses what
	// belongs to a part of the server that all tenants use. Nil in every tenant
	// that owns no such part.
	SharedUse func(ctx context.Context, person, path string, body []string) error
	// SharedNames serves platform administrators. Set on Installation only.
	SharedNames SharedNames
	// ConsoleNames reports, for every name the console serves, which certificate
	// answers for it. Nil when the server does not serve TLS itself.
	ConsoleNames func(ctx context.Context) []ConsoleName

	refusalOnce sync.Once
	refusalPage []byte

	limitOnce                       sync.Once
	signIns                         *ratelimit.Limiter // codes, tokens and other public attempts of one address
	addresses                       *ratelimit.Limiter // password sign-ins of one address, whatever the account
	accounts                        *ratelimit.Limiter // password sign-ins of one account from one address
	confirms                        *ratelimit.Limiter // confirmations of one signed-in person from one address
	workerBootstrap, workerRequests *ratelimit.Limiter
	anonymous                       *ratelimit.Limiter // requests without a valid session, before the session lookup
	dnsPlans                        *ratelimit.Limiter // saved and draft DNS plans can do resolver I/O
	auditExports                    atomic.Int32
	caAddressTests                  caAddressTests
	setupDownloads                  atomic.Int32
	versions                        store.VersionIndex // fingerprints and serials for search
}

// Limits are the per-source limits applied before authentication. A zero field
// takes its default.
type Limits struct {
	SignInBurst    int           // failed sign-ins of one account from one address (default 10); six times as many from one address
	SignInEvery    time.Duration // time to regain one (default 6 seconds); a third of it for the address
	AnonymousBurst int           // requests without a valid session (default 120)
	AnonymousEvery time.Duration // (default 500 milliseconds)
	Sources        int           // sources tracked per limiter (default 4096)
}

// DefaultLimits are the limits of a server whose Limits are zero.
var DefaultLimits = Limits{SignInBurst: 10, SignInEvery: 6 * time.Second, AnonymousBurst: 120, AnonymousEvery: 500 * time.Millisecond, Sources: 4096}

// limiters returns the limit of public attempts that name no account, by
// address, and the one of requests without a session.
func (s *Server) limiters() (signIns, anonymous *ratelimit.Limiter) {
	s.limitOnce.Do(func() {
		l := s.Limits
		d := DefaultLimits
		pick := func(v, def int) int {
			if v > 0 {
				return v
			}
			return def
		}
		pickD := func(v, def time.Duration) time.Duration {
			if v > 0 {
				return v
			}
			return def
		}
		clk := s.Clock
		if clk == nil {
			clk = clock.Real()
		}
		burst, every := pick(l.SignInBurst, d.SignInBurst), pickD(l.SignInEvery, d.SignInEvery)
		s.signIns = &ratelimit.Limiter{Clock: clk, Burst: burst, Every: every, MaxKeys: pick(l.Sources, d.Sources)}
		s.addresses = &ratelimit.Limiter{Clock: clk, Burst: burst * 6, Every: every / 3, MaxKeys: pick(l.Sources, d.Sources)}
		s.accounts = &ratelimit.Limiter{Clock: clk, Burst: burst, Every: every, MaxKeys: pick(l.Sources, d.Sources)}
		s.confirms = &ratelimit.Limiter{Clock: clk, Burst: burst, Every: every, MaxKeys: pick(l.Sources, d.Sources)}
		s.anonymous = &ratelimit.Limiter{Clock: clk, Burst: pick(l.AnonymousBurst, d.AnonymousBurst), Every: pickD(l.AnonymousEvery, d.AnonymousEvery), MaxKeys: pick(l.Sources, d.Sources)}
		s.workerBootstrap = &ratelimit.Limiter{Clock: clk, Burst: workerBootstrapBurst, Every: workerBootstrapEvery, MaxKeys: d.Sources}
		s.workerRequests = &ratelimit.Limiter{Clock: clk, Burst: workerRequestsBurst, Every: workerRequestsEvery, MaxKeys: d.Sources}
		s.dnsPlans = &ratelimit.Limiter{Clock: clk, Burst: pick(l.AnonymousBurst, d.AnonymousBurst), Every: pickD(l.AnonymousEvery, d.AnonymousEvery), MaxKeys: pick(l.Sources, d.Sources)}
	})
	return s.signIns, s.anonymous
}

// InternalCA is what the API shows of the internal CA.
type InternalCA interface {
	CertificatePEM() []byte
	Fingerprint() string
}

var errBadRequest = errors.New("invalid request body")

// errForbidden refuses an action the role of the caller does not include.
var errForbidden = errors.New("your role does not allow this")

type call struct {
	w      http.ResponseWriter
	r      *http.Request
	user   store.User
	token  string
	tenant authn.TenantSession
	// refund gives back the sign-in token of this request when it succeeded.
	refund func()
	// edge is the server that admitted the request when s is a tenant's: it
	// owns the session, the sign-in and the registered address.
	edge *Server
	// scheduleOf is set by schedules.
	scheduleOf lifecycle.ScheduleReader
}

type route struct {
	method, path string
	public       bool
	action       authz.Action // empty: any signed-in user
	handle       func(*call) (int, any, error)
	// scope and via classify the data the route touches and how a tenant
	// would be selected for it (route_scope.go). Neither has a valid zero value.
	scope routeScope
	via   routeSource
}

// Route is a method and path template. Its classification is internal: it is
// not part of the API contract and appears in no response or log.
type Route struct {
	Method, Path string
	scope        routeScope
	via          routeSource
}

// Routes lists every API endpoint, in registration order. Listeners and console
// files outside the API contract are inventoried in nonAPIRoutes.
func Routes() []Route {
	var s Server
	out := []Route{
		// GET /mcp reads the MCP settings and answers 405 before it checks a
		// token (mcp_transport.go:93-100), so no token selects its tenant.
		// PR 12 settles which settings it reads and proves the order at run
		// time; until then it is classified like POST /mcp.
		{http.MethodGet, "/mcp", scopeTenant, viaMCPToken},
		{http.MethodPost, "/mcp", scopeTenant, viaMCPToken},
		// The scrape token selects no cell. Combined includes tenant inventory;
		// split serves only platform counts, never a per-cell scrape.
		{http.MethodGet, "/metrics", scopePlatform, viaNone},
	}
	for _, r := range s.routes() {
		out = append(out, Route{r.method, r.path, r.scope, r.via})
	}
	for _, r := range workerRoutes {
		out = append(out, Route{http.MethodPost, workerPrefix + r.action, r.scope, r.via})
	}
	// Every ACME endpoint, the directory and the nonce included, looks the
	// profile up before it answers (acmeserver.Server.ServeHTTP).
	const acme = "/acme/{profile}/"
	out = append(out,
		Route{http.MethodGet, acme + "directory", scopeTenant, viaACMEProfile},
		Route{http.MethodGet, acme + "new-nonce", scopeTenant, viaACMEProfile},
		Route{http.MethodHead, acme + "new-nonce", scopeTenant, viaACMEProfile})
	for _, path := range []string{"new-account", "account/{id}", "orders/{id}", "new-order", "order/{id}", "authz/{id}", "challenge/{id}", "finalize/{id}", "certificate/{id}", "revoke-cert", "key-change"} {
		out = append(out, Route{http.MethodPost, acme + path, scopeTenant, viaACMEProfile})
	}
	out = append(out,
		Route{http.MethodGet, "/scep/{profile}", scopeTenant, viaSCEPProfile},
		Route{http.MethodPost, "/scep/{profile}", scopeTenant, viaSCEPProfile},
		Route{http.MethodGet, "/.well-known/est/{profile}/cacerts", scopeTenant, viaESTProfile},
		Route{http.MethodGet, "/.well-known/est/{profile}/csrattrs", scopeTenant, viaESTProfile},
		Route{http.MethodPost, "/.well-known/est/{profile}/simpleenroll", scopeTenant, viaESTProfile},
		Route{http.MethodPost, "/.well-known/est/{profile}/simplereenroll", scopeTenant, viaESTProfile})
	for _, d := range workerDownloads {
		out = append(out, Route{http.MethodGet, workerPrefix + d.path + "{" + d.last + "}", d.route.scope, d.route.via})
	}
	return out
}

func (s *Server) routes() []route {
	get, post, put, del := http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete
	return append([]route{
		{get, "/api/v1/health", true, "", s.health, scopePlatform, viaNone},
		{get, "/api/v1/internal-ca", true, "", s.internalCA, scopePlatform, viaNone},
		{get, "/api/v1/console/names", false, authz.Read, s.consoleNames, scopePlatform, viaNone},
		{get, "/api/v1/settings/console-address", false, authz.Manage, s.getConsoleAddress, scopePlatform, viaNone},
		{get, "/api/v1/settings/device-addresses", false, authz.Manage, s.getDeviceAddresses, scopeTenant, viaSession},
		{post, "/api/v1/settings/device-addresses/check", false, authz.Manage, s.checkDeviceAddress, scopeTenant, viaSession},
		{post, "/api/v1/settings/device-addresses/review", false, authz.Manage, s.reviewDeviceAddresses, scopeTenant, viaSession},
		{post, "/api/v1/settings/device-addresses/reauth", false, authz.Manage, s.reauthDeviceAddresses, scopeTenant, viaSession},
		{put, "/api/v1/settings/device-addresses", false, authz.Manage, s.changeDeviceAddresses, scopeTenant, viaSession},
		{put, "/api/v1/settings/console-address", false, authz.Manage, s.setConsoleAddress, scopePlatform, viaNone},
		{post, "/api/v1/bootstrap", true, "", s.bootstrap, scopePlatform, viaNone},
		{post, "/api/v1/session", true, "", s.signIn, scopePlatform, viaNone},
		{post, recoverPath, true, "", s.recoverAdmin, scopePlatform, viaNone},
		{get, "/api/v1/session", false, "", s.session, scopePlatform, viaNone},
		{del, "/api/v1/session", false, "", s.signOut, scopePlatform, viaNone},
		{post, "/api/v1/session/switch", false, "", s.switchTenant, scopePlatform, viaNone},
		{get, conversionPath, false, "", s.convertTenant, scopePlatform, viaNone},
		{post, conversionPath, false, "", s.convertTenant, scopePlatform, viaNone},
		{post, conversionPath + "/sign-out-others", false, "", s.signOutOthers, scopePlatform, viaNone},
		{get, tenantsPath, false, "", s.listTenants, scopePlatform, viaNone},
		{get, tenantSAMLPath, false, "", s.configureTenantSAML, scopePlatform, viaNone},
		{post, tenantSAMLPath, false, "", s.configureTenantSAML, scopePlatform, viaNone},
		{post, createTenantPath, false, "", s.createTenant, scopePlatform, viaNone},
		{post, renameTenantPath, false, "", s.renameTenant, scopePlatform, viaNone},
		{post, retentionTenantPath, false, "", s.changeTenantRetention, scopePlatform, viaNone},
		{post, restoreTenantPath, false, "", s.restoreTenant, scopePlatform, viaNone},
		{post, reviewNetworksTenantPath, false, "", s.reviewTenantNetworks, scopePlatform, viaNone},
		{post, networksTenantPath, false, "", s.changeTenantNetworks, scopePlatform, viaNone},
		{post, stateTenantPath, false, "", s.changeTenantState, scopePlatform, viaNone},
		{post, "/api/v1/session/password", false, "", s.localChange(authn.ChangePassword), scopePlatform, viaNone},
		{get, "/api/v1/setup-guide", false, authz.Manage, s.readSetupGuide, scopeTenant, viaSession},
		{put, "/api/v1/setup-guide", false, authz.Manage, s.saveSetupGuide, scopeTenant, viaSession},
		{post, "/api/v1/setup-guide/finish", false, authz.Manage, s.finishSetupGuide, scopeTenant, viaSession},

		{get, "/api/v1/users", false, authz.Manage, s.listUsers, scopePlatform, viaNone},
		{post, "/api/v1/users", false, authz.Manage, s.createUser, scopePlatform, viaNone},
		{post, "/api/v1/users/{id}/reset-password", false, authz.Manage, s.localChange(authn.ResetPassword), scopePlatform, viaNone},
		{post, "/api/v1/users/{id}/role", false, authz.Manage, s.localChange(authn.ChangeRole), scopePlatform, viaNone},
		{post, "/api/v1/users/{id}/retire", false, authz.Manage, s.localChange(authn.RetireAccount), scopePlatform, viaNone},
		{post, "/api/v1/users/{id}/delete", false, authz.Manage, s.localChange(authn.DeleteAccount), scopePlatform, viaNone},
		{get, "/api/v1/settings/access-policy", false, authz.Manage, s.getAccessPolicy, scopeTenant, viaSession},
		{put, "/api/v1/settings/access-policy", false, authz.Manage, s.setAccessPolicy, scopeTenant, viaSession},
		{get, "/api/v1/teams", false, authz.Manage, s.listTeams, scopeTenant, viaSession},
		{get, "/api/v1/team-access", false, "", s.teamAccess, scopeTenant, viaSession},
		// Every signed-in user; search applies the rights of each list it covers.
		{get, "/api/v1/search", false, "", s.search, scopeTenant, viaSession},
		{post, "/api/v1/teams", false, authz.Manage, s.saveTeam, scopeTenant, viaSession},
		{put, "/api/v1/teams/{id}", false, authz.Manage, s.saveTeam, scopeTenant, viaSession},
		{post, "/api/v1/device-requests/options", true, "", s.deviceRequestOptions, scopeTenant, viaDeviceCode},
		{post, "/api/v1/device-requests", true, "", s.submitDeviceRequest, scopeTenant, viaDeviceCode},
		{get, "/api/v1/device-requests", false, authz.Manage, s.listDeviceRequests, scopeTenant, viaSession},
		{post, "/api/v1/device-requests/{id}/decision", false, authz.Manage, s.decideDeviceRequest, scopeTenant, viaSession},
		{get, "/api/v1/requests/options", false, authz.Requests, s.requestPortalOptions, scopeTenant, viaSession},
		{get, "/api/v1/requests", false, authz.Requests, s.listPortalRequests, scopeTenant, viaSession},
		{post, "/api/v1/requests", false, authz.Requests, s.submitPortalRequest, scopeTenant, viaSession},
		{get, "/api/v1/requests/{id}", false, authz.Requests, s.getPortalRequest, scopeTenant, viaSession},
		{post, "/api/v1/requests/{id}/approve", false, authz.Requests, s.approvePortalRequest, scopeTenant, viaSession},
		{post, "/api/v1/requests/{id}/reject", false, authz.Requests, s.rejectPortalRequest, scopeTenant, viaSession},
		{get, "/api/v1/requests/{id}/certificate-chain", false, authz.Requests, s.downloadPortalCertificate, scopeTenant, viaSession},

		{get, "/api/v1/ca-profiles", false, authz.Read, s.listCAProfiles, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles", false, authz.Manage, s.createCAProfile, scopeTenant, viaSession},
		{put, "/api/v1/ca-profiles/{id}", false, authz.Manage, s.updateCAProfile, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/test", false, authz.Manage, s.testCAProfile, scopeTenant, viaSession},
		{del, "/api/v1/ca-profiles/{id}", false, authz.Manage, s.deleteCAProfile, scopeTenant, viaSession},
		{get, "/api/v1/ca-profiles/{id}/retirement", false, authz.Manage, s.caProfileRetirement, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/retire", false, authz.Manage, s.retireCAProfile, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/adcs", false, authz.Manage, s.createADCSProfile, scopeTenant, viaSession},
		{put, "/api/v1/ca-profiles/{id}/adcs", false, authz.Manage, s.updateADCSProfile, scopeTenant, viaSession},
		{get, "/api/v1/ca-profiles/{id}/adcs/revocation-list", false, authz.Manage, s.adcsRevocationList, scopeTenant, viaSession},
		{put, "/api/v1/ca-profiles/{id}/adcs/revocation-list", false, authz.Manage, s.setADCSRevocationList, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/adcs/revocation-list/file", false, authz.Manage, s.uploadADCSRevocationList, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/reset", false, authz.Manage, s.resetCAProfile, scopeTenant, viaSession},
		{get, "/api/v1/ca-profiles/{id}/reissue", false, authz.Manage, s.caReissue, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/reissue", false, authz.Manage, s.startCAReissue, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/reissue/review", false, authz.Manage, s.reviewCAReissue, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/reissue/reauth", false, authz.Manage, s.reauthCAReissue, scopeTenant, viaSession},
		{get, "/api/v1/ca-reissues", false, authz.Read, s.listCAReissues, scopeTenant, viaSession},
		{post, "/api/v1/ca-reissues", false, authz.Manage, s.startCAReissue, scopeTenant, viaSession},
		{post, "/api/v1/ca-reissues/review", false, authz.Manage, s.reviewCAReissue, scopeTenant, viaSession},
		{post, "/api/v1/ca-reissues/reauth", false, authz.Manage, s.reauthCAReissue, scopeTenant, viaSession},
		{get, "/api/v1/ca-reissues/{id}", false, authz.Read, s.caReissueByID, scopeTenant, viaSession},
		{post, "/api/v1/ca-reissues/{id}/state", false, authz.Manage, s.setCAReissueState, scopeTenant, viaSession},
		{put, "/api/v1/ca-profiles/{id}/eab", false, authz.Manage, s.setCAProfileEAB, scopeTenant, viaSession},
		{get, "/api/v1/ca-profiles/{id}/templates", false, authz.Read, s.listCertificateTemplates, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/templates", false, authz.Manage, s.saveCertificateTemplate, scopeTenant, viaSession},
		{get, "/api/v1/ca-profiles/{id}/templates/{templateId}", false, authz.Read, s.getCertificateTemplate, scopeTenant, viaSession},
		{put, "/api/v1/ca-profiles/{id}/templates/{templateId}", false, authz.Manage, s.saveCertificateTemplate, scopeTenant, viaSession},
		{del, "/api/v1/ca-profiles/{id}/templates/{templateId}", false, authz.Manage, s.deleteCertificateTemplate, scopeTenant, viaSession},
		{get, "/api/v1/ca-profiles/{id}/trust", false, authz.Read, s.rootTrust, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/trust", false, authz.Manage, s.changeRootTrust, scopeTenant, viaSession},
		{post, "/api/v1/ca-profiles/{id}/template-assignments", false, authz.Manage, s.assignCertificateTemplates, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/{id}/template-logon", false, authz.Manage, s.enableCATemplateLogon, scopeTenant, viaSession},
		{get, "/api/v1/ca-catalogue", false, authz.Read, s.listCACatalogue, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas", false, authz.Manage, s.createIssuingRoot, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/subordinate", false, authz.Manage, s.createIssuingSubordinate, scopeTenant, viaSession},
		{get, "/api/v1/issuing-cas/{id}", false, authz.Read, s.issuingCA, scopeTenant, viaSession},
		{get, "/api/v1/issuing-cas/{id}/policy", false, authz.Read, s.caPolicy, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/{id}/policy/review", false, authz.Manage, s.reviewCAPolicy, scopeTenant, viaSession},
		{put, "/api/v1/issuing-cas/{id}/policy", false, authz.Manage, s.changeCAPolicy, scopeTenant, viaSession},
		{get, "/api/v1/issuing-cas/{id}/draft", false, authz.Manage, s.reviewIssuingDraft, scopeTenant, viaSession},
		{del, "/api/v1/issuing-cas/{id}/draft", false, authz.Manage, s.discardIssuingDraft, scopeTenant, viaSession},
		{get, "/api/v1/issuing-cas/{id}/change-plan", false, authz.Read, s.caChangePlan, scopeTenant, viaSession},
		{get, "/api/v1/issuing-cas/{id}/csr", false, authz.Read, s.issuingCACSR, scopeTenant, viaSession},
		{get, "/api/v1/issuing-cas/{id}/publications/{file}", false, authz.Read, s.downloadIssuingPublication, scopeTenant, viaSession},
		{put, "/api/v1/issuing-cas/{id}/signed-certificate", false, authz.Manage, s.putIssuingCACertificate, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/{id}/activate", false, authz.Manage, s.activateIssuingRoot, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/{id}/prepare-activation", false, authz.Manage, s.prepareIssuingRootActivation, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/{id}/retry-crl", false, authz.Manage, s.retryIssuingCRL, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/{id}/test-addresses", false, authz.Manage, s.testIssuingAddresses, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/{id}/renewal", false, authz.Manage, s.renewIssuingCA, scopeTenant, viaSession},
		{get, "/api/v1/issuing-cas/{id}/revocations", false, authz.Read, s.listIssuingRevocations, scopeTenant, viaSession},
		{post, "/api/v1/issuing-cas/{id}/revocations", false, authz.Manage, s.revokeIssuingVersion, scopeTenant, viaSession},
		{get, "/api/v1/dns-profiles", false, authz.Read, s.listDNSProfiles, scopeTenant, viaSession},
		{post, "/api/v1/dns-profiles", false, authz.Manage, s.createDNSProfile, scopeTenant, viaSession},
		{put, "/api/v1/dns-profiles/{id}/zones", false, authz.Manage, s.setDNSZones, scopeTenant, viaSession},
		{del, "/api/v1/dns-profiles/{id}", false, authz.Manage, s.deleteDNSProfile, scopeTenant, viaSession},
		{get, "/api/v1/dns-profiles/{id}/retirement", false, authz.Manage, s.dnsProfileRetirement, scopeTenant, viaSession},
		{post, "/api/v1/dns-profiles/{id}/retire", false, authz.Manage, s.retireDNSProfile, scopeTenant, viaSession},
		{post, "/api/v1/dns-profiles/{id}/replacement", false, authz.Manage, s.moveDNSCertificates, scopeTenant, viaSession},
		{get, "/api/v1/settings/issuance", false, authz.Manage, s.issuanceSettings, scopeTenant, viaSession},
		{put, "/api/v1/settings/issuance", false, authz.Manage, s.saveIssuanceSettings, scopeTenant, viaSession},
		{put, "/api/v1/dns-profiles/{id}/credential", false, authz.Manage, s.setDNSCredential, scopeTenant, viaSession},
		{post, "/api/v1/dns-profiles/{id}/test", false, authz.Manage, s.testDNSProfile, scopeTenant, viaSession},
		{post, "/api/v1/dns-profiles/{id}/test-cleanup", false, authz.Manage, s.acknowledgeDNSTestCleanup, scopeTenant, viaSession},
		{get, "/api/v1/dns-providers", false, authz.Read, s.listDNSProviders, scopeTenant, viaSession},
		{get, "/api/v1/connection-profiles", false, authz.Read, s.listConnectionProfiles, scopeTenant, viaSession},
		{post, "/api/v1/connection-profiles", false, authz.Manage, s.createConnectionProfile, scopeTenant, viaSession},
		{post, "/api/v1/connection-profiles/inspect-certificate", false, authz.Manage, s.inspectConnectionCertificate, scopeTenant, viaSession},
		{put, "/api/v1/connection-profiles/{id}/available-teams", false, authz.Manage, s.setConnectionTeams, scopeTenant, viaSession},
		{http.MethodPatch, "/api/v1/connection-profiles/{id}", false, authz.Manage, s.updateConnectionProfile, scopeTenant, viaSession},
		{del, "/api/v1/connection-profiles/{id}", false, authz.Manage, s.deleteConnectionProfile, scopeTenant, viaSession},
		{put, "/api/v1/connection-profiles/{id}/credential", false, authz.Manage, s.setConnectionCredential, scopeTenant, viaSession},
		{post, "/api/v1/connection-profiles/{id}/replacement", false, authz.Manage, s.replaceDevice, scopeTenant, viaSession},
		{get, "/api/v1/connection-profiles/{id}/credential-certificate", false, authz.Manage, s.connectionCertificate, scopeTenant, viaSession},
		{post, "/api/v1/connection-profiles/{id}/credential-certificate/prepare", false, authz.Manage, s.prepareConnectionCertificate, scopeTenant, viaSession},
		{get, "/api/v1/connection-profiles/{id}/credential-certificate/prepared", false, authz.Manage, s.preparedConnectionCertificate, scopeTenant, viaSession},
		{del, "/api/v1/connection-profiles/{id}/credential-certificate/prepared", false, authz.Manage, s.discardConnectionCertificate, scopeTenant, viaSession},
		{post, "/api/v1/connection-profiles/{id}/credential-certificate/activate", false, authz.Manage, s.activateConnectionCertificate, scopeTenant, viaSession},
		{post, "/api/v1/connection-profiles/{id}/test-connection", false, authz.Manage, s.testConnectionCertificate, scopeTenant, viaSession},
		{post, "/api/v1/connection-profiles/{id}/inventory", false, authz.Manage, s.connectionInventory, scopeTenant, viaSession},
		{get, "/api/v1/connection-profiles/{id}/pins", false, authz.Read, s.getConnectionPins, scopeTenant, viaSession},
		{put, "/api/v1/connection-profiles/{id}/pins", false, authz.Manage, s.putConnectionPins, scopeTenant, viaSession},
		{put, "/api/v1/connection-profiles/{id}/trusted-roots", false, authz.Manage, s.putTrustedRoots, scopeTenant, viaSession},
		{post, "/api/v1/connection-profiles/{id}/trusted-roots/review", false, authz.Manage, s.reviewTrustedRoots, scopeTenant, viaSession},
		{get, "/api/v1/adapters", false, authz.Read, s.listAdapters, scopeTenant, viaSession},

		{get, "/api/v1/certificates", false, authz.Read, s.listCertificates, scopeTenant, viaSession},
		{post, "/api/v1/certificates", false, authz.Manage, s.createCertificate, scopeTenant, viaSession},
		{get, "/api/v1/certificates/{id}", false, authz.Read, s.getCertificate, scopeTenant, viaSession},
		{put, "/api/v1/certificates/{id}/owner-team", false, authz.Manage, s.setCertificateOwnerTeam, scopeTenant, viaSession},
		{get, "/api/v1/certificates/{id}/dns-plan", false, authz.Read, s.getDNSPlan, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/dns-plan/caa", false, authz.Deploy, s.refreshCAA, scopeTenant, viaSession},
		{post, "/api/v1/dns-plan", false, authz.Deploy, s.previewDNSPlan, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/issue", false, authz.Issue, s.issue, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/force-renew", false, authz.ForceRenew, s.forceRenew, scopeTenant, viaSession},
		{put, "/api/v1/certificates/{id}/paused", false, authz.Manage, s.pauseCertificate, scopeTenant, viaSession},
		{put, "/api/v1/certificates/{id}/name", false, authz.Manage, s.renameCertificate, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/name/reauth", false, authz.Manage, s.reauthCertificateRename, scopeTenant, viaSession},
		{put, "/api/v1/certificates/{id}/renewal-timing", false, authz.Manage, s.setRenewalTiming, scopeTenant, viaSession},
		{put, "/api/v1/certificates/{id}/archived", false, authz.Manage, s.archiveCertificate, scopeTenant, viaSession},
		{get, "/api/v1/certificates/{id}/deletion", false, authz.Manage, s.certificateDeletion, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/deletion/reauth", false, authz.Manage, s.reauthCertificateDeletion, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/deletion", false, authz.Manage, s.deleteCertificate, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/expired-keys/erase", false, authz.Manage, s.eraseExpiredKeys, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/change/review", false, authz.Manage, s.reviewCertificateChange, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/change/reauth", false, authz.Manage, s.reauthCertificateChange, scopeTenant, viaSession},
		{post, "/api/v1/certificates/{id}/change", false, authz.Manage, s.changeCertificate, scopeTenant, viaSession},

		{put, "/api/v1/discovery/networks", false, authz.Manage, s.setDiscoveryNetworks, scopeTenant, viaSession},
		{get, "/api/v1/discovery/sources", false, authz.Read, s.discoverySources, scopeTenant, viaSession},
		{get, "/api/v1/discovery/ssh-hosts", false, authz.Read, s.sshHosts, scopeTenant, viaSession},
		{post, "/api/v1/discovery/ssh-hosts", false, authz.Manage, s.createSSH, scopeTenant, viaSession},
		{put, "/api/v1/discovery/ssh-hosts/{id}", false, authz.Manage, s.updateSSH, scopeTenant, viaSession},
		{del, "/api/v1/discovery/ssh-hosts/{id}", false, authz.Manage, s.deleteSSH, scopeTenant, viaSession},
		{post, "/api/v1/discovery/ssh-hosts/{id}/replace-key", false, authz.Manage, s.replaceSSH, scopeTenant, viaSession},
		{post, "/api/v1/discovery/ssh-hosts/{id}/run", false, authz.Deploy, s.runSSH, scopeTenant, viaSession},
		{get, "/api/v1/discovery/scan-jobs", false, authz.Read, s.discoveryScanJobs, scopeTenant, viaSession},
		{post, "/api/v1/discovery/scan-jobs", false, authz.Manage, s.createDiscoveryScan, scopeTenant, viaSession},
		{put, "/api/v1/discovery/scan-jobs/{id}", false, authz.Manage, s.updateDiscoveryScan, scopeTenant, viaSession},
		{del, "/api/v1/discovery/scan-jobs/{id}", false, authz.Manage, s.deleteDiscoveryScan, scopeTenant, viaSession},
		{post, "/api/v1/discovery/scan-jobs/{id}/run", false, authz.Deploy, s.runDiscoveryScan, scopeTenant, viaSession},
		{get, "/api/v1/discovery/scan-runs/{id}", false, authz.Read, s.discoveryScanRun, scopeTenant, viaSession},
		{get, "/api/v1/discovery/summary", false, authz.Read, s.discoverySummary, scopeTenant, viaSession},
		{get, "/api/v1/discovery/sightings", false, authz.Read, s.discoverySightings, scopeTenant, viaSession},
		{get, "/api/v1/discovery/sightings/{id}", false, authz.Read, s.discoverySighting, scopeTenant, viaSession},
		{post, "/api/v1/discovery/sightings/{id}/claim", false, authz.Manage, s.claimDiscovery, scopeTenant, viaSession},
		{del, "/api/v1/discovery/sightings/{id}/claim/draft", false, authz.Manage, s.removeDiscoveryDraft, scopeTenant, viaSession},
		{post, "/api/v1/discovery/sightings/{id}/import-key", false, authz.Manage, s.importDiscoveryKey, scopeTenant, viaSession},
		{get, "/api/v1/discovery/managed", false, authz.Read, s.discoveryManaged, scopeTenant, viaSession},
		{get, "/api/v1/discovery/policy", false, authz.Read, s.discoveryPolicy, scopeTenant, viaSession},
		{put, "/api/v1/discovery/policy", false, authz.Manage, s.setDiscoveryPolicy, scopeTenant, viaSession},
		{post, "/api/v1/discovery/ct-sources", false, authz.Manage, s.createCTSource, scopeTenant, viaSession},
		{put, "/api/v1/discovery/ct-sources/{id}", false, authz.Manage, s.updateCTSource, scopeTenant, viaSession},
		{get, "/api/v1/discovery/ct-watches", false, authz.Read, s.listCTWatches, scopeTenant, viaSession},
		{post, "/api/v1/discovery/ct-watches", false, authz.Manage, s.createCTWatch, scopeTenant, viaSession},
		{put, "/api/v1/discovery/ct-watches/{id}", false, authz.Manage, s.updateCTWatch, scopeTenant, viaSession},
		{del, "/api/v1/discovery/ct-watches/{id}", false, authz.Manage, s.deleteCTWatch, scopeTenant, viaSession},
		{post, "/api/v1/discovery/ct-watches/{id}/poll", false, authz.Deploy, s.pollCTWatch, scopeTenant, viaSession},
		{get, "/api/v1/discovery/ct-watches/{id}/issuances", false, authz.Read, s.getCTFindings, scopeTenant, viaSession},
		{put, "/api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement", false, authz.Manage, s.putCTAcknowledgement, scopeTenant, viaSession},
		{del, "/api/v1/discovery/ct-watches/{id}/issuances/{sightingId}/acknowledgement", false, authz.Manage, s.deleteCTAcknowledgement, scopeTenant, viaSession},

		{get, "/api/v1/consumers", false, authz.Read, s.listConsumers, scopeTenant, viaSession},
		{post, "/api/v1/consumers", false, authz.Manage, s.createConsumer, scopeTenant, viaSession},
		{get, "/api/v1/consumers/{id}", false, authz.Read, s.getConsumer, scopeTenant, viaSession},
		{del, "/api/v1/consumers/{id}", false, authz.Manage, s.removeConsumer, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/archive", false, authz.Manage, s.archiveConsumer, scopeTenant, viaSession},
		{put, "/api/v1/consumers/{id}/name", false, authz.Manage, s.renameConsumer, scopeTenant, viaSession},
		{get, "/api/v1/consumers/{id}/delivery-window", false, authz.Manage, s.previewDeliveryWindow, scopeTenant, viaSession},
		{put, "/api/v1/consumers/{id}/delivery-window", false, authz.Manage, s.setDeliveryWindow, scopeTenant, viaSession},
		{get, "/api/v1/secret-stores", false, authz.Manage, s.listSecretStores, scopeTenant, viaSession},
		{post, "/api/v1/secret-stores", false, authz.Manage, s.createSecretStore, scopeTenant, viaSession},
		{put, "/api/v1/secret-stores/{id}", false, authz.Manage, s.changeSecretStore, scopeTenant, viaSession},
		{del, "/api/v1/secret-stores/{id}", false, authz.Manage, s.deleteSecretStore, scopeTenant, viaSession},
		{post, "/api/v1/secret-stores/{id}/test", false, authz.Manage, s.testSecretStore, scopeTenant, viaSession},
		{post, "/api/v1/secret-stores/{id}/reauth", false, authz.Manage, s.reauthSecretStore, scopeTenant, viaSession},
		{get, "/api/v1/blackouts", false, authz.Read, s.listBlackouts, scopeTenant, viaSession},
		{post, "/api/v1/blackouts", false, authz.Manage, s.createBlackout, scopeTenant, viaSession},
		{post, "/api/v1/blackouts/preview", false, authz.Manage, s.previewBlackout, scopeTenant, viaSession},
		{put, "/api/v1/blackouts/{id}", false, authz.Manage, s.changeBlackout, scopeTenant, viaSession},
		{del, "/api/v1/blackouts/{id}", false, authz.Manage, s.deleteBlackout, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/move", false, authz.Manage, s.moveConsumer, scopeTenant, viaSession},
		{put, "/api/v1/consumers/{id}/owner-team", false, authz.Manage, s.setConsumerOwnerTeam, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/bindings/{bindingId}/switch-preview", false, authz.Manage, s.previewBindingSwitch, scopeTenant, viaSession},
		{put, "/api/v1/consumers/{id}/bindings/{bindingId}/certificate", false, authz.Manage, s.switchBinding, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/bindings", false, authz.Manage, s.createBinding, scopeTenant, viaSession},
		{put, "/api/v1/consumers/{id}/bindings/{bindingId}/endpoints", false, authz.Manage, s.setBindingEndpoints, scopeTenant, viaSession},
		{del, "/api/v1/consumers/{id}/bindings/{bindingId}", false, authz.Manage, s.removeBinding, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/bindings/{bindingId}/probe", false, authz.Deploy, s.probeBinding, scopeTenant, viaSession},
		// The first setup of one binding: global administrators only, never a
		// team role; the start needs a fresh confirmation (binding_initialization.go).
		{post, "/api/v1/consumers/{id}/bindings/{bindingId}/preflights", false, authz.Manage, s.preflightBinding, scopeTenant, viaSession},
		{get, "/api/v1/consumers/{id}/bindings/{bindingId}/preflights/{jobId}", false, authz.Read, s.bindingPreflight, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/bindings/{bindingId}/initialization/preview", false, authz.Manage, s.previewBindingInitialization, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/bindings/{bindingId}/initialization", false, authz.Manage, s.startBindingInitialization, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/bindings/{bindingId}/initialization/reauth", false, authz.Manage, s.reauthBindingInitialization, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/preview", false, authz.Deploy, s.preview, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/import", false, authz.Manage, s.importOnly, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/rollback", false, authz.Rollback, s.rollback, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/deploy", false, authz.Deploy, s.deployLatest, scopeTenant, viaSession},
		{post, "/api/v1/consumers/{id}/redeploy", false, authz.Deploy, s.redeploy, scopeTenant, viaSession},
		{put, "/api/v1/consumers/{id}/paused", false, authz.Manage, s.pauseConsumer, scopeTenant, viaSession},

		{get, "/api/v1/deployments", false, authz.Read, s.listDeployments, scopeTenant, viaSession},
		{get, "/api/v1/deployments/{id}", false, authz.Read, s.getDeployment, scopeTenant, viaSession},
		{post, "/api/v1/deployments/{id}/retry", false, authz.Deploy, s.retryDeployment, scopeTenant, viaSession},
		{post, "/api/v1/deployments/{id}/rollback", false, authz.Rollback, s.rollbackDeployment, scopeTenant, viaSession},
		{post, "/api/v1/deployments/{id}/retire", false, authz.Manage, s.retireDeployment, scopeTenant, viaSession},
		{post, "/api/v1/deployments/{id}/stop", false, authz.Manage, s.stopDeployment, scopeTenant, viaSession},
		{post, "/api/v1/deployments/{id}/upload-resolution", false, authz.Manage, s.resolveUpload, scopeTenant, viaSession},
		{get, "/api/v1/jobs", false, authz.Read, s.listJobs, scopeTenant, viaSession},
		{get, "/api/v1/jobs/{id}", false, authz.Read, s.getJob, scopeTenant, viaSession},
		{post, "/api/v1/jobs/{id}/retry", false, authz.Deploy, s.retryJob, scopeTenant, viaSession},
		{post, "/api/v1/jobs/{id}/run-now", false, authz.Deploy, s.runJobNow, scopeTenant, viaSession},
		{post, "/api/v1/jobs/{id}/close/review", false, authz.ForceRenew, s.reviewOrderClosure, scopeTenant, viaSession},
		{post, "/api/v1/jobs/{id}/close", false, authz.ForceRenew, s.closeOrder, scopeTenant, viaSession},
		{post, "/api/v1/jobs/{id}/adcs-recovery", false, authz.ForceRenew, s.recoverADCSRequest, scopeTenant, viaSession},

		{get, "/api/v1/policy", false, authz.Read, s.getPolicy, scopeTenant, viaSession},
		{put, "/api/v1/policy", false, authz.Manage, s.setPolicy, scopeTenant, viaSession},
		{get, "/api/v1/policy/renewal-default", false, authz.Manage, s.previewRenewalDefault, scopeTenant, viaSession},
		{put, "/api/v1/policy/renewal-default", false, authz.Manage, s.setRenewalDefault, scopeTenant, viaSession},
		{get, "/api/v1/retention", false, authz.Manage, s.retentionReport, scopeTenant, viaSession},
		{put, "/api/v1/retention", false, authz.Manage, s.setRetention, scopeTenant, viaSession},
		{get, "/api/v1/cleanup", false, authz.Manage, s.cleanupReport, scopeTenant, viaSession},
		{put, "/api/v1/cleanup", false, authz.Manage, s.setCleanup, scopeTenant, viaSession},
		{post, "/api/v1/cleanup/review", false, authz.Manage, s.reviewCleanup, scopeTenant, viaSession},
		{post, "/api/v1/cleanup/reauth", false, authz.Manage, s.reauthCleanup, scopeTenant, viaSession},

		{get, "/api/v1/approvals", false, authz.Read, s.listApprovals, scopeTenant, viaSession},
		{post, "/api/v1/approvals", false, authz.Manage, s.createApproval, scopeTenant, viaSession},
		{post, "/api/v1/approvals/preview", false, authz.Read, s.previewApproval, scopeTenant, viaSession},
		{post, "/api/v1/approvals/{id}/revoke", false, authz.Manage, s.revokeApproval, scopeTenant, viaSession},
		{post, "/api/v1/approvals/{id}/confirm", false, authz.Manage, s.confirmStandingApproval, scopeTenant, viaSession},
		{post, "/api/v1/approvals/{id}/confirm/reauth", false, authz.Manage, s.reauthStandingApproval, scopeTenant, viaSession},

		{get, "/api/v1/notification-channel-kinds", false, authz.Read, s.notificationKinds, scopeTenant, viaSession},
		{get, "/api/v1/notification-channels", false, authz.Read, s.notificationChannels, scopeTenant, viaSession},
		{post, "/api/v1/notification-channels", false, authz.Manage, s.createNotificationChannel, scopeTenant, viaSession},
		{get, "/api/v1/notification-channels/{id}", false, authz.Read, s.notificationChannel, scopeTenant, viaSession},
		{put, "/api/v1/notification-channels/{id}", false, authz.Manage, s.updateNotificationChannel, scopeTenant, viaSession},
		{del, "/api/v1/notification-channels/{id}", false, authz.Manage, s.deleteNotificationChannel, scopeTenant, viaSession},
		{post, "/api/v1/notification-channels/{id}/test", false, authz.Manage, s.testNotificationChannel, scopeTenant, viaSession},
		{get, "/api/v1/notification-rules", false, authz.Read, s.notificationRules, scopeTenant, viaSession},
		{post, "/api/v1/notification-rules", false, authz.Manage, s.createNotificationRule, scopeTenant, viaSession},
		{get, "/api/v1/notification-rules/{id}", false, authz.Read, s.notificationRule, scopeTenant, viaSession},
		{put, "/api/v1/notification-rules/{id}", false, authz.Manage, s.updateNotificationRule, scopeTenant, viaSession},
		{del, "/api/v1/notification-rules/{id}", false, authz.Manage, s.deleteNotificationRule, scopeTenant, viaSession},
		{get, "/api/v1/notification-outbox", false, authz.Read, s.notificationOutbox, scopeTenant, viaSession},
		{get, "/api/v1/overview-mail", false, authz.Read, s.overviewMail, scopeTenant, viaSession},
		{post, "/api/v1/overview-mail/send", false, authz.Manage, s.sendOverviewMail, scopeTenant, viaSession},

		{get, "/api/v1/incidents", false, authz.Read, s.listIncidents, scopeTenant, viaSession},
		{get, "/api/v1/repairs", false, authz.Read, s.readRepair, scopeTenant, viaSession},
		{post, "/api/v1/repairs", false, authz.Deploy, s.continueRepair, scopeTenant, viaSession},
		{get, "/api/v1/systems", false, authz.Read, s.listSystems, scopeTenant, viaSession},
		{get, "/api/v1/systems/{id}", false, authz.Read, s.getSystem, scopeTenant, viaSession},
		{get, "/api/v1/alerts", false, authz.Read, s.listAlerts, scopeTenant, viaSession},
		{post, "/api/v1/alerts/clear", false, authz.Read, s.clearAlerts, scopeTenant, viaSession},
		{get, "/api/v1/audit", false, authz.Read, s.listAudit, scopeTenant, viaSession},
		{get, "/api/v1/audit/verify", false, authz.Manage, s.verifyAudit, scopeTenant, viaSession},
		{get, "/api/v1/reports/certificates", false, authz.Read, s.reportCertificates, scopeTenant, viaSession},
		{get, "/api/v1/reports/expiry.ics", false, authz.Read, s.reportExpiry, scopeTenant, viaSession},
		{get, "/api/v1/reports/audit", false, authz.Read, s.reportAudit, scopeTenant, viaSession},
		{get, "/api/v1/system-setups", false, authz.Read, s.systemSetups, scopeTenant, viaSession},
		{post, "/api/v1/system-setups", false, authz.Manage, s.createSystemSetup, scopeTenant, viaSession},
		{post, "/api/v1/system-setups/check", false, authz.Manage, s.checkSystemSetup, scopeTenant, viaSession},
		{get, "/api/v1/system-setups/{id}", false, authz.Read, s.systemSetup, scopeTenant, viaSession},
		{put, "/api/v1/system-setups/{id}", false, authz.Manage, s.updateSystemSetup, scopeTenant, viaSession},
		{post, "/api/v1/system-setups/{id}/continue", false, authz.Manage, s.continueSystemSetup, scopeTenant, viaSession},
		{del, "/api/v1/system-setups/{id}", false, authz.Manage, s.removeSystemSetup, scopeTenant, viaSession},
		{get, "/api/v1/customer-reports", false, authz.Read, s.customerReports, scopeTenant, viaSession},
		{post, "/api/v1/customer-reports", false, authz.Manage, s.createCustomerReport, scopeTenant, viaSession},
		{put, "/api/v1/customer-reports/provider", false, authz.Manage, s.saveReportProvider, scopeTenant, viaSession},
		{put, "/api/v1/customer-reports/retention", false, authz.Manage, s.saveCustomerReportRetention, scopeTenant, viaSession},
		{put, "/api/v1/customer-reports/{id}", false, authz.Manage, s.updateCustomerReport, scopeTenant, viaSession},
		{del, "/api/v1/customer-reports/{id}", false, authz.Manage, s.deleteCustomerReport, scopeTenant, viaSession},
		{get, "/api/v1/customer-reports/{id}/report", false, authz.Read, s.customerReport, scopeTenant, viaSession},
		{post, "/api/v1/customer-reports/{id}/note", false, authz.Manage, s.saveCustomerReportNote, scopeTenant, viaSession},
		{post, "/api/v1/customer-reports/{id}/send", false, authz.Manage, s.sendCustomerReport, scopeTenant, viaSession},
		{get, "/api/v1/customer-reports/{id}/document", false, authz.Read, s.customerReportDocument, scopeTenant, viaSession},
		{get, "/api/v1/backup-status", false, authz.Read, s.backupStatus, scopeTenant, viaSession},
		{post, "/api/v1/backups", false, authz.Manage, s.createBackup, scopePlatform, viaNone},
		{get, "/api/v1/settings/monitoring", false, authz.Read, s.monitoringStatus, scopeTenant, viaSession},
		{put, "/api/v1/settings/heartbeat", false, authz.Manage, s.setHeartbeat, scopeTenant, viaSession},
		{put, "/api/v1/settings/metrics", false, authz.Manage, s.setMetricsSettings, scopeTenant, viaSession},
		{post, "/api/v1/settings/metrics-token", false, authz.Manage, s.rotateMetricsToken, scopeTenant, viaSession},
		{del, "/api/v1/settings/metrics-token", false, authz.Manage, s.revokeMetricsToken, scopeTenant, viaSession},
		{get, "/api/v1/updates", false, authz.Read, s.updateStatus, scopePlatform, viaNone},
		{get, "/api/v1/updates/expiry-warnings", false, authz.Read, s.heldExpiryWarnings, scopeTenant, viaSession},
		{put, "/api/v1/updates/policy", false, authz.Manage, s.updatePolicy, scopePlatform, viaNone},
		{post, "/api/v1/updates/check", false, authz.Manage, s.updateCheck, scopePlatform, viaNone},
		{post, "/api/v1/updates/prepare", false, authz.Manage, s.updateRequest("prepare"), scopePlatform, viaNone},
		{post, "/api/v1/updates/install", false, authz.Manage, s.updateRequest("install"), scopePlatform, viaNone},
		{post, "/api/v1/updates/cancel", false, authz.Manage, s.updateRequest("cancel"), scopePlatform, viaNone},
		{post, "/api/v1/restore/acknowledge", false, authz.Manage, s.acknowledgeRestore, scopeTenant, viaSession},
	}, slices.Concat(s.workerAdminRoutes(), s.signInRoutes(), s.mcpAdminRoutes(), s.monitorRoutes(), s.enrollmentRoutes(), s.scepRoutes(), s.installationRoutes(), s.serverSettingsRoutes(), s.confirmAgainRoutes(), s.tenantControlRoutes())...)
}

var causeBundle, causeBundleModified = web.MustCauseBundle()

// Handler builds the HTTP handler. The API and the console files have separate
// muxes, so no console path can shadow an API path.
func (s *Server) Handler() http.Handler {
	return s.wrapRequest(s.consoleHandler())
}

// ESTHandler answers the EST listener of internal/app. The console has no EST
// addresses, because it does not ask for client certificates.
func (s *Server) ESTHandler() http.Handler {
	return s.wrapRequest(s.secure(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server := s.SCEPFor(r)
		if server == nil {
			s.Unmatched.Missing(s.Clock.Now(), r.RemoteAddr, scep.ProtocolEST)
			scep.Missing(w)
			return
		}
		server.ServeESTAt(w, r, &s.Unmatched)
	})))
}

func (s *Server) wrapRequest(h http.Handler) http.Handler {
	if s.SplitRequest != nil {
		return s.SplitRequest(h)
	}
	return h
}

func (s *Server) consoleHandler() http.Handler {
	routes := s.routes()
	// Preserve the ordinary /api/ fallback, even for anonymous requests,
	// unless this listener is the split platform edge.
	if !s.splitEdge() {
		routes = slices.DeleteFunc(routes, func(rt route) bool {
			return installationRoute(rt) || tenantLDAPRoute(rt) || tenantControlRoute(rt) || rt.path == tenantsPath || rt.path == tenantSAMLPath || rt.path == createTenantPath || rt.path == renameTenantPath || rt.path == retentionTenantPath || rt.path == stateTenantPath || rt.path == networksTenantPath || rt.path == reviewNetworksTenantPath || rt.path == restoreTenantPath
		})
	}
	api, console := s.muxes(routes)
	mcp := s.mcpHandler(routes)
	return s.secure(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) != 0 {
			writeError(w, http.StatusUnauthorized, "client certificates are not accepted on the console")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			api.ServeHTTP(w, r)
			return
		}
		// Never expose a child listener or an unbound platform service.
		if s.CellID != "" || (s.Auth != nil && s.Auth.PlatformOnly() && s.SessionCell == nil) {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/pki/") && s.CAFiles != nil {
			s.serveCAFiles(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/acme/") && (s.SessionCell != nil || s.Enrollment != nil) {
			s.serveEnrollment(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/scep/") && (s.SessionCell != nil || s.SCEP != nil) {
			s.serveSCEP(w, r)
			return
		}
		if r.URL.Path == "/mcp" {
			mcp.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/metrics" {
			s.serveMetrics(w, r)
			return
		}
		if s.SessionCell != nil {
			if !s.MigratedConsole || !s.splitEdge() {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
		}
		console.ServeHTTP(w, r)
	}))
}

// muxes registers the API routes and the console files. Every pattern
// registered here is inventoried with a classification: the API routes in
// Routes, the rest in nonAPIRoutes (route_scope.go). The inventory test asks
// these muxes which pattern answers each inventoried path.
func (s *Server) muxes(routes []route) (api, console *http.ServeMux) {
	api = http.NewServeMux()
	for _, rt := range routes {
		api.Handle(rt.method+" "+rt.path, s.endpoint(rt))
	}
	api.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	console = http.NewServeMux()
	static, brand := s.Static, s.Brand
	if s.splitEdge() && s.MigratedConsole {
		static, brand = web.ConsoleFiles()
	}
	if brand != nil {
		console.Handle("GET /brand/", http.StripPrefix("/brand/", files(brand)))
	}
	if static != nil {
		const name = "cause-labels.js"
		console.HandleFunc("GET /"+name, func(w http.ResponseWriter, r *http.Request) {
			http.ServeContent(w, r, name, causeBundleModified, bytes.NewReader(causeBundle))
		})
		console.Handle("GET /legal/", legalPages(s.Version))
		console.Handle("GET /", files(static))
	}
	return api, console
}

// files serves a directory without listings or paths that start with an
// underscore or a dot (working material that is not part of the console).
func files(root fs.FS) http.Handler {
	server := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		for _, part := range strings.Split(path, "/") {
			if strings.HasPrefix(part, "_") || strings.HasPrefix(part, ".") {
				http.NotFound(w, r)
				return
			}
		}
		if path == "" {
			path = "."
		}
		info, err := fs.Stat(root, strings.TrimSuffix(path, "/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if info.IsDir() {
			if _, err := fs.Stat(root, strings.TrimPrefix(strings.TrimSuffix(path, "/")+"/index.html", "./")); err != nil {
				http.NotFound(w, r)
				return
			}
		}
		server.ServeHTTP(w, r)
	})
}

// decode reads one JSON object and refuses unknown fields.
func decode(c *call, into any) error {
	d := json.NewDecoder(c.r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return err
		}
		// The decoder's message can quote the body, which may hold a secret.
		return fmt.Errorf("%w: not the expected JSON object", errBadRequest)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data", errBadRequest)
	}
	return nil
}

// secretField reads a JSON string into a Secret without keeping it as a field
// of a type that could be logged or serialised.
type secretField struct{ value vault.Secret }

// UnmarshalJSON implements json.Unmarshaler.
func (f *secretField) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errBadRequest
	}
	f.value = vault.SecretString(s)
	return nil
}
