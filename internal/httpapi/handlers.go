package httpapi

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adcs"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/leafnames"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/reports"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/windowscrl"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

var idempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func (c *call) key() (string, error) {
	k := c.r.Header.Get("Idempotency-Key")
	if k != "" && !idempotencyKey.MatchString(k) {
		return "", fmt.Errorf("%w: Idempotency-Key must be 1 to 128 of A-Z, a-z, 0-9, dot, hyphen, underscore", errBadRequest)
	}
	return k, nil
}

func (c *call) id() string { return c.r.PathValue("id") }

func ok(body any) (int, any, error)   { return http.StatusOK, body, nil }
func made(body any) (int, any, error) { return http.StatusCreated, body, nil }
func nothing() (int, any, error)      { return http.StatusNoContent, nil, nil }
func failed(err error) (int, any, error) {
	if errors.Is(err, store.ErrSettingsChanged) {
		return http.StatusConflict, map[string]string{"code": "settings_changed", "error": store.ErrSettingsChanged.Error()}, nil
	}
	return 0, nil, err
}

// as is the service as the signed-in user may use it: every change goes through
// it, see lifecycle.Acting.
func (s *Server) as(c *call) lifecycle.Acting {
	return s.Service.As(lifecycle.Actor{ID: c.user.ID, Role: authz.Role(c.user.Role), Teams: c.user.TeamGrants})
}

func (s *Server) db() store.Querier { return s.Service.DB.SQL() }

// health is open to everyone. bootstrapRequired is true while no administrator
// exists, which is what lets a console offer the first-run page.
func (s *Server) health(c *call) (int, any, error) {
	n, err := store.CountAdmins(c.r.Context(), s.platformDB())
	if err != nil {
		return failed(err)
	}
	body := map[string]any{"status": "ok", "version": s.Version, "serverTime": stamp(s.Service.Clock.Now()), "bootstrapRequired": n == 0}
	if s.PreparingTenants && n == 0 {
		body["preparingTenants"] = true
	}
	if s.InternalCA != nil {
		body["internalCaFingerprint"] = s.InternalCA.Fingerprint()
	}
	if id, _, err := store.GetInstance(c.r.Context(), s.platformDB()); err == nil {
		body["instanceId"] = id
	}
	if s.SessionCell != nil {
		return ok(body)
	} // no customer health in platform readiness
	if offset, err := s.largestClockOffset(c.r.Context()); err != nil {
		return failed(err)
	} else if offset != nil {
		body["clockOffset"] = offset
	}
	if s.ConsoleNames != nil {
		// Names the console answers to but has no certificate for. Usually none.
		body["consoleNamesWithoutCertificate"] = uncoveredNames(s.ConsoleNames(c.r.Context()))
	}
	if s.UpdateDrained != nil {
		pending, err := s.Service.UpdatePending()
		if err != nil {
			return failed(err)
		}
		body["updatePending"] = pending
		body["updateDrained"] = s.UpdateDrained != nil && s.UpdateDrained(c.r.Context())
	}
	return ok(body)
}

// internalCA gives the certificate of the internal CA as PEM, to everyone: it
// is public, and a browser or a worker needs it before it can trust anything
// else this server says. Compare its fingerprint with the one `vernimpd init`
// printed. The key is not reachable from here. With tenants only a platform
// administrator gets it, so that no customer is led to trust the root of all.
func (s *Server) internalCA(c *call) (int, any, error) {
	if s.InternalCA == nil || !s.mayTrustInstallation(c) {
		return failed(store.ErrNotFound)
	}
	c.w.Header().Set("Content-Disposition", `attachment; filename="vernimp-internal-ca.pem"`)
	return http.StatusOK, rawBody{contentType: "application/x-pem-file", data: s.InternalCA.CertificatePEM()}, nil
}

type created struct {
	ID string `json:"id"`
}

type jobAccepted struct {
	JobID        string `json:"jobId"`
	DeploymentID string `json:"deploymentId,omitempty"`
	Created      bool   `json:"created"` // false: the request was already known
	// Only for "run now": whether that changed something, and what the job does now.
	Started bool   `json:"started,omitempty"`
	State   string `json:"state,omitempty"`
}

// ---- sessions and users ----

type userView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Role     string `json:"role"`
	Disabled bool   `json:"disabled"`
	// Source is how the user signs in: local, or through the directory.
	Source  string `json:"source"`
	Retired bool   `json:"retired,omitempty"`
	// Shared and ReadOnly are for the accounts of a tenant: the account also has
	// a role outside it, and only a platform administrator may change it.
	Shared   bool `json:"shared,omitempty"`
	ReadOnly bool `json:"readOnly,omitempty"`
	// EnableHeld: only a platform administrator may enable the account again.
	EnableHeld bool `json:"enableHeld,omitempty"`
}

type sessionView struct {
	LeafKeys       []leafKeyChoice `json:"leafKeys"`
	ActiveTenantID string          `json:"activeTenantId,omitempty"`
	TenantIDs      []string        `json:"tenantIds,omitempty"`
	// Tenants names the tenants of this person, and no others.
	Tenants                 []sessionTenant                      `json:"tenants,omitempty"`
	PlatformAdmin           bool                                 `json:"platformAdmin,omitempty"`
	TenantDirectoryReadOnly bool                                 `json:"tenantDirectoryReadOnly,omitempty"`
	LinkTenantID            string                               `json:"linkTenantId,omitempty"`
	ClosedTenants           []string                             `json:"closedTenants,omitempty"`
	User                    userView                             `json:"user"`
	CSRFToken               string                               `json:"csrfToken"`
	Version                 string                               `json:"version"`
	ServerTime              *string                              `json:"serverTime"`
	ConfirmationRules       map[string]approval.ConfirmationRule `json:"confirmationRules,omitempty"`
	RecentConfirmation      *recentConfirmationView              `json:"recentConfirmation,omitempty"`
}

type recentConfirmationView struct {
	Method      string  `json:"method"`
	ConfirmedAt *string `json:"confirmedAt"`
	// SignIn: the person proved it by signing in, not by confirming something.
	SignIn    bool    `json:"signIn,omitempty"`
	ExpiresAt *string `json:"expiresAt"`
}

func viewUser(u store.User) userView {
	return userView{ID: u.ID, Name: u.Name(), Role: u.Role, Disabled: u.Disabled, Source: authn.UserSource(u), Retired: u.Retired}
}

func (s *Server) sessionView(ctx context.Context, u store.User, token string, tenant authn.TenantSession) sessionView {
	return sessionView{User: viewUser(u), CSRFToken: authn.CSRFToken(token), Version: s.Version, ServerTime: stamp(s.Service.Clock.Now()),
		LeafKeys:                leafKeys(),
		PlatformAdmin:           s.splitEdge() && tenant.PlatformAdmin,
		TenantDirectoryReadOnly: s.splitEdge() && authn.IsSplitSAMLUser(u),
		ClosedTenants:           s.closedTenantIDs(ctx, tenant),
		Tenants:                 s.sessionTenants(ctx, tenant),
		ActiveTenantID:          tenant.ActiveTenantID, TenantIDs: tenant.TenantIDs}
}

func (s *Server) bootstrap(c *call) (int, any, error) {
	var in struct {
		Token    secretField `json:"token"`
		Username string      `json:"username"`
		Password secretField `json:"password"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	u, err := s.Auth.Bootstrap(c.r.Context(), in.Token.value, in.Username, in.Password.value)
	if err != nil {
		return failed(err)
	}
	if c.refund != nil {
		c.refund()
	}
	return made(viewUser(u))
}

func (s *Server) signIn(c *call) (int, any, error) {
	var in struct {
		Username  string      `json:"username"`
		Password  secretField `json:"password"`
		Source    string      `json:"source"`
		Directory string      `json:"directory"`
		// Accepted and ignored: every sign-in counts for later actions now.
		OrderInstallConfirm bool `json:"orderInstallConfirm"`
		RenewalConfirm      bool `json:"renewalConfirm"`
		HostAdoptionConfirm bool `json:"hostAdoptionConfirm"`
	}
	defer in.Password.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	// What the sign-in really uses, so that one account has one limit however
	// the request is written.
	method, directory := in.Source, ""
	if method == "" {
		method = authn.SourceLocal
	}
	if method == authn.SourceLDAP && s.splitEdge() {
		directory = in.Directory
	}
	if err := s.admitSignIn(c, method, directory, in.Username); err != nil {
		return failed(err)
	}
	var sess authn.Session
	var err error
	switch in.Source {
	case "", authn.SourceLocal:
		sess, err = s.Auth.Login(c.r.Context(), in.Username, in.Password.value, source(c.r))
	case authn.SourceLDAP:
		if s.SignIn == nil {
			return failed(authn.ErrCredentials)
		}
		if s.splitEdge() {
			sess, err = s.SignIn.LoginTenantLDAP(c.r.Context(), in.Directory, in.Username, in.Password.value, source(c.r))
			break
		}
		sess, err = s.SignIn.LoginLDAP(c.r.Context(), in.Username, in.Password.value, source(c.r))
	default:
		return failed(fmt.Errorf("%w: unknown password sign-in source", errBadRequest))
	}
	if s.splitEdge() && errors.Is(err, store.ErrConflict) {
		// The password is right, but no tenant of this person is open.
		return http.StatusServiceUnavailable, map[string]string{"error": "Your tenant is not available. Try again later or contact a platform administrator."}, nil
	}
	if err != nil {
		return failed(err)
	}
	if c.refund != nil {
		c.refund()
	}
	view := s.sessionView(c.r.Context(), sess.User, sess.Token, sess.TenantSession)
	setSessionCookie(c, sess.Token)
	return ok(view)
}

func setSessionCookie(c *call, token string) {
	http.SetCookie(c.w, &http.Cookie{Name: CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(authn.SessionLifetime.Seconds())})
}

func (s *Server) session(c *call) (int, any, error) {
	out := s.sessionView(c.r.Context(), c.user, c.token, c.tenant)
	// Only match hints against this authenticated user's current assignments.
	// No registry lookup or session change; switching still requires CSRF.
	if hints, present := c.r.URL.Query()["linkHint"]; s.SessionCell != nil && present {
		if len(hints) != 1 || len(hints[0]) != 64 || s.MessageHint == nil {
			return failed(store.ErrNotFound)
		}
		for _, id := range c.tenant.TenantIDs {
			hint, err := s.MessageHint(id)
			if err == nil && hint == hints[0] {
				out.LinkTenantID = id
				break
			}
		}
		if out.LinkTenantID == "" {
			return failed(store.ErrNotFound)
		}
	}
	out.ConfirmationRules = approval.ConfirmationRules()
	from := s
	if s.splitEdge() {
		if from = s.boundCell(c); from == nil {
			return ok(out)
		}
	}
	proof, err := from.standingConfirmation(c.r.Context(), s.platformDB(), c)
	if err != nil {
		return failed(err)
	}
	if !proof.At.IsZero() {
		if proof.Method == authn.SourceDirectory {
			proof.Method = "directory" // its name in the API
		}
		out.RecentConfirmation = &recentConfirmationView{proof.Method, stamp(proof.At), proof.SignIn, stamp(proof.Until)}
	}
	return ok(out)
}

func (s *Server) signOut(c *call) (int, any, error) {
	if err := s.Auth.Logout(c.r.Context(), c.token, c.user.ID); err != nil {
		return failed(err)
	}
	http.SetCookie(c.w, &http.Cookie{Name: CookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	return nothing()
}

func (s *Server) listUsers(c *call) (int, any, error) {
	if s.splitEdge() {
		return s.listTenantUsers(c)
	}
	users, err := store.ListUsers(c.r.Context(), s.platformDB())
	if err != nil {
		return failed(err)
	}
	out := []userView{}
	for _, u := range users {
		if !u.Deleted() {
			out = append(out, viewUser(u))
		}
	}
	return ok(map[string]any{"users": out})
}

func (s *Server) createUser(c *call) (int, any, error) {
	var in struct {
		confirmation
		Username string      `json:"username"`
		Password secretField `json:"password"`
		Role     string      `json:"role"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	defer in.Password.value.Zero()
	defer in.OwnPassword.value.Zero()
	if err := authn.CheckPassword(in.Password.value); err != nil {
		return failed(err)
	}
	if s.splitEdge() {
		return s.changeTenantUser(c, in.confirmation, administration{Action: createAccount, Username: in.Username, Role: in.Role}, in.Password.value)
	}
	if err := s.confirmChange(c, in.confirmation, administration{Action: createAccount, Username: in.Username, Role: in.Role}); err != nil {
		return failed(err)
	}
	u, err := s.Auth.CreateUser(c.r.Context(), c.user.ID, in.Username, in.Password.value, authz.Role(in.Role))
	if err != nil {
		return failed(err)
	}
	return made(viewUser(u))
}

// ---- profiles ----

type caProfileView struct {
	KeyHint *directoryKeyHint `json:"keyHint,omitempty"`
	// ACMEEdit contains public, normalized trust anchors for administrators.
	ACMEEdit *lifecycle.ACMEEdit `json:"acmeEdit,omitempty"`

	// HasHistory says that records refer to the profile: it can be retired but
	// not deleted.
	HasHistory bool `json:"hasHistory,omitempty"`
	// Draft says what of a VERNIMP CA was never active: ca or renewal.
	Draft            string           `json:"draft,omitempty"`
	PrivateDirectory bool             `json:"privateDirectory,omitempty"`
	ADCS             *adcsProfileView `json:"adcs,omitempty"`
	IssuerRootsPEM   string           `json:"issuerRootsPem,omitempty"`
	ID               string           `json:"id"`
	Source           string           `json:"source"`
	Name             string           `json:"name"`
	DirectoryURL     string           `json:"directoryUrl"`
	Environment      string           `json:"environment"`
	ContactEmail     string           `json:"contactEmail"`
	AllowLoopback    bool             `json:"allowLoopback"`
	Status           string           `json:"status"`
	StatusDetail     string           `json:"statusDetail,omitempty"`
	AbandonedOrders  int              `json:"abandonedOrders"`
	CatalogueID      string           `json:"catalogueId,omitempty"`
	// EABKid is the public key ID of the External Account Binding credential. The
	// HMAC key is write-only: EABConfigured says that there is one.
	EABKid        string `json:"eabKid,omitempty"`
	EABConfigured bool   `json:"eabConfigured"`
	// EABRejected says that the CA refused that credential: a reset is refused,
	// and only another credential helps.
	EABRejected bool `json:"eabRejected"`
	// AccountRegistered says that the CA has an account for this profile.
	AccountRegistered bool `json:"accountRegistered"`
	// ClockOffset is how far this server's clock is from this CA's, absent until
	// the CA has been heard from.
	ClockOffset *clockOffsetView `json:"clockOffset,omitempty"`
}

type clockOffsetView struct {
	// Seconds is this server's clock minus the CA's: positive is ahead.
	Seconds            int64   `json:"seconds"`
	UncertaintySeconds int64   `json:"uncertaintySeconds"`
	ObservedAt         *string `json:"observedAt"`
	// NotUsed is why renewal does not follow this reading, if it does not.
	NotUsed string `json:"notUsed,omitempty"`
}

func (s *Server) clockOffset(ctx context.Context, caProfileID string) (*clockOffsetView, error) {
	e, measured, err := acme.ReadClock(ctx, s.db(), caProfileID, s.Service.Clock.Now())
	if err != nil || !measured {
		return nil, err
	}
	return &clockOffsetView{Seconds: int64(e.Offset().Round(time.Second) / time.Second),
		UncertaintySeconds: int64((e.Uncertainty() + time.Second - 1) / time.Second), ObservedAt: stamp(e.At), NotUsed: e.Distrust}, nil
}

// largestClockOffset is the difference health reports: the largest among the
// CAs, without naming one to a caller who has not signed in.
func (s *Server) largestClockOffset(ctx context.Context) (*clockOffsetView, error) {
	all, err := store.ListCAProfiles(ctx, s.db())
	if err != nil {
		return nil, err
	}
	var out *clockOffsetView
	for _, p := range all {
		v, err := s.clockOffset(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		if v != nil && (out == nil || max(v.Seconds, -v.Seconds) > max(out.Seconds, -out.Seconds)) {
			out = v
		}
	}
	return out, nil
}

type dnsProfileView struct {
	CredentialRevision string                `json:"credentialRevision"`
	TestCleanup        *store.DNSTestCleanup `json:"testCleanup,omitempty"`
	ID                 string                `json:"id"`
	Name               string                `json:"name"`
	Provider           string                `json:"provider"`
	Challenge          string                `json:"challenge,omitempty"`
	Environment        string                `json:"environment"`
	Zones              []string              `json:"zones"`
	AllowLoopback      bool                  `json:"allowLoopback"`
	Status             string                `json:"status"`
	StatusDetail       string                `json:"statusDetail,omitempty"`
	// HasHistory says that records refer to the profile: it can be retired but
	// not deleted.
	HasHistory bool `json:"hasHistory,omitempty"`
	// FromStore is where the credential is read from; absent for a typed one.
	FromStore *storedInView `json:"fromStore,omitempty"`
}

type connectionProfileView struct {
	FromStore                     *storedInView               `json:"fromStore,omitempty"`
	StoppedDeliveries             []lifecycle.StoppedDelivery `json:"stoppedDeliveries,omitempty"`
	AvailableTeamIDs              *[]string                   `json:"availableTeamIds,omitempty"`
	Config                        map[string]string           `json:"config,omitempty"`
	CredentialCertificateNotAfter *string                     `json:"credentialCertificateNotAfter,omitempty"`
	CredentialCertificatePrepared bool                        `json:"credentialCertificatePrepared,omitempty"`
	ID                            string                      `json:"id"`
	Name                          string                      `json:"name"`
	Adapter                       string                      `json:"adapter"`
	Host                          string                      `json:"host"`
	Port                          int                         `json:"port"`
	Environment                   string                      `json:"environment"`
	Pins                          []string                    `json:"pins"`
	AllowLoopback                 bool                        `json:"allowLoopback"`
	Status                        string                      `json:"status"`
	StatusDetail                  string                      `json:"statusDetail,omitempty"`
	// DeviceIdentity is what the device said it is at first contact; absent
	// until there has been one.
	DeviceIdentity string `json:"deviceIdentity,omitempty"`
	// AnotherDeviceAnswers is true while the address answers as another device
	// than the recorded one.
	AnotherDeviceAnswers     bool `json:"anotherDeviceAnswers,omitempty"`
	NotContactedSinceRestore bool `json:"notContactedSinceRestore,omitempty"`
	InUse                    bool `json:"inUse,omitempty"`
	EnvironmentLocked        bool `json:"environmentLocked,omitempty"`
}

func (s *Server) listCAProfiles(c *call) (int, any, error) {
	all, err := store.ListCAProfiles(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	past, err := store.ProfilesWithHistory(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	drafts, err := store.IssuingCADraftKinds(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	out, retired := []caProfileView{}, []retiredProfileView{}
	for _, p := range all {
		if !p.Retired.IsZero() {
			retired = append(retired, retiredProfileView{ID: p.ID, Name: p.Name, Environment: p.Environment, Type: p.Source, Scope: list(present(p.DirectoryURL)), RetiredAt: stamp(p.Retired)})
			if p.Source == store.CASourceVernimp {
				end, err := store.GetIssuingCAEnd(c.r.Context(), s.db(), p.ID, s.Service.Clock.Now())
				if err != nil {
					return failed(err)
				}
				retired[len(retired)-1].ValidUntil = stamp(end.PublishedUntil)
			}
			continue
		}
		offset, err := s.clockOffset(c.r.Context(), p.ID)
		if err != nil {
			return failed(err)
		}
		out = append(out, caProfileView{ID: p.ID, Source: p.Source, Name: p.Name, DirectoryURL: p.DirectoryURL, Environment: p.Environment, ContactEmail: p.ContactEmail,
			AllowLoopback: p.AllowLoopback, Status: p.Status, StatusDetail: p.StatusDetail, AbandonedOrders: p.AbandonedOrders, ClockOffset: offset,
			CatalogueID: p.CatalogueID, PrivateDirectory: p.PrivateDirectory, EABConfigured: p.EABSecretID != "", EABRejected: acme.EABRejected(p),
			AccountRegistered: p.AccountURL != "", HasHistory: past[p.ID], Draft: drafts[p.ID]})
		if authz.Allow(authz.Role(c.user.Role), authz.Manage) {
			out[len(out)-1].EABKid = p.EABKid
			if p.Source == store.CASourceACME {
				edit, err := lifecycle.ACMEEditSnapshot(p)
				if err != nil {
					return failed(err)
				}
				out[len(out)-1].ACMEEdit = &edit
			}
		}
		if p.Source == store.CASourceADCS {
			profile, err := store.GetADCSProfile(c.r.Context(), s.db(), p.ID)
			if err != nil {
				return failed(err)
			}
			if out[len(out)-1].ADCS, err = s.viewADCSProfile(c.r.Context(), p, profile); err != nil {
				return failed(err)
			}
			if authz.Allow(authz.Role(c.user.Role), authz.Manage) && p.Retired.IsZero() {
				if out[len(out)-1].ADCS.RevocationList, err = windowscrl.Summarize(c.r.Context(), s.db(), p.ID, s.Service.Clock.Now()); err != nil {
					return failed(err)
				}
			}
			if authz.Allow(authz.Role(c.user.Role), authz.Manage) && s.Service.Workers != nil {
				view := out[len(out)-1].ADCS
				view.RootCheck = s.rootWarning(c.r.Context(), view, p.IssuerRootsPEM)
			}
			if out[len(out)-1].KeyHint, err = s.directoryKeyHint(c.r.Context(), profile); err != nil {
				return failed(err)
			}
			out[len(out)-1].IssuerRootsPEM = p.IssuerRootsPEM
		}
	}
	return ok(map[string]any{"caProfiles": out, "retired": retired})
}

func (s *Server) createCAProfile(c *call) (int, any, error) {
	var in struct {
		Name           string `json:"name"`
		DirectoryURL   string `json:"directoryUrl"`
		Environment    string `json:"environment"`
		TLSRootsPEM    string `json:"tlsRootsPem"`
		IssuerRootsPEM string `json:"issuerRootsPem"`
		ContactEmail   string `json:"contactEmail"`
		AllowLoopback  bool   `json:"allowLoopback"`
		CatalogueID    string `json:"catalogueId"`
		EABKid         string `json:"eabKid"`
		// Write-only: no view has a field for it.
		EABHMACKey secretField `json:"eabHmacKey"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, err := s.as(c).CreateCAProfile(c.r.Context(), lifecycle.CAProfileInput{Name: in.Name, DirectoryURL: in.DirectoryURL,
		Environment: in.Environment, TLSRootsPEM: in.TLSRootsPEM, IssuerRootsPEM: in.IssuerRootsPEM, ContactEmail: in.ContactEmail, AllowLoopback: in.AllowLoopback,
		CatalogueID: in.CatalogueID, EABKid: in.EABKid, EABHMACKey: in.EABHMACKey.value})
	if err != nil {
		return failed(err)
	}
	return made(created{p.ID})
}

func (s *Server) resetCAProfile(c *call) (int, any, error) {
	if err := s.as(c).ResetCAProfile(c.r.Context(), c.id()); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) setCAProfileEAB(c *call) (int, any, error) {
	var in struct {
		EABKid     string      `json:"eabKid"`
		EABHMACKey secretField `json:"eabHmacKey"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).SetCAProfileEAB(c.r.Context(), c.id(), in.EABKid, in.EABHMACKey.value); err != nil {
		return failed(err)
	}
	return nothing()
}

type catalogueEntryView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// DirectoryURL is empty where the operator has to enter it.
	DirectoryURL string `json:"directoryUrl"`
	EAB          string `json:"eab"`
	Environment  string `json:"environment"`
	DocsURL      string `json:"docsUrl"`
	EABHelp      string `json:"eabHelp"`
	Notes        string `json:"notes"`
}

func (s *Server) listCACatalogue(c *call) (int, any, error) {
	catalogue, err := s.as(c).CACatalogue()
	if err != nil {
		return failed(err)
	}
	out := []catalogueEntryView{}
	for _, e := range catalogue.Entries {
		out = append(out, catalogueEntryView{ID: e.ID, Name: e.Name, DirectoryURL: e.DirectoryURL, EAB: e.EAB, Environment: e.Environment,
			DocsURL: e.DocsURL, EABHelp: e.EABHelp, Notes: e.Notes})
	}
	response := map[string]any{"entries": out}
	if catalogue.PublicationOrigin != nil {
		response["publicationOrigin"] = *catalogue.PublicationOrigin
	}
	return ok(response)
}

func (s *Server) listDNSProfiles(c *call) (int, any, error) {
	all, err := store.ListDNSProfiles(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	challenges := map[string]string{}
	for _, d := range s.Service.DNS.Definitions() {
		challenges[d.ID] = d.Challenge
	}
	past, err := store.ProfilesWithHistory(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	stored, err := s.storedIn(c)
	if err != nil {
		return failed(err)
	}
	out, retired := []dnsProfileView{}, []retiredProfileView{}
	for _, p := range all {
		if !p.Retired.IsZero() {
			retired = append(retired, retiredProfileView{ID: p.ID, Name: p.Name, Environment: p.Environment, Type: p.Provider, Scope: list(p.Zones), RetiredAt: stamp(p.Retired)})
			continue
		}
		var pending *store.DNSTestCleanup
		if authz.Allow(authz.Role(c.user.Role), authz.Manage) && !approval.IsMCP(c.r.Context()) {
			pending, _, err = store.DNSProfileTestHold(c.r.Context(), s.db(), p.ID)
			if err != nil {
				return failed(err)
			}
		}
		out = append(out, dnsProfileView{CredentialRevision: store.EditRevision(p.ID, p.CredentialSecretID), ID: p.ID, Name: p.Name, Provider: p.Provider, Challenge: challenges[p.Provider], Environment: p.Environment, Zones: list(p.Zones), TestCleanup: pending,
			AllowLoopback: p.AllowLoopback, Status: p.Status, StatusDetail: p.StatusDetail, HasHistory: past[p.ID], FromStore: viewStoredIn(stored, p.ID)})
	}
	return ok(map[string]any{"dnsProfiles": out, "retired": retired})
}

// credentialField accepts a provider credential as a JSON object or a string
// and holds it only as a Secret.
type credentialField struct{ value vault.Secret }

// UnmarshalJSON implements json.Unmarshaler.
func (f *credentialField) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err == nil {
		f.value = vault.SecretString(text)
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err != nil {
		return errBadRequest
	}
	f.value = vault.NewSecret(b)
	return nil
}

func (s *Server) createDNSProfile(c *call) (int, any, error) {
	var in struct {
		Name          string                 `json:"name"`
		Provider      string                 `json:"provider"`
		Environment   string                 `json:"environment"`
		Zones         []string               `json:"zones"`
		Credential    credentialField        `json:"credential"`
		FromStore     *lifecycle.StoreChoice `json:"fromStore"`
		AllowLoopback bool                   `json:"allowLoopback"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, err := s.as(c).CreateDNSProfile(c.r.Context(), lifecycle.DNSProfileInput{Name: in.Name, Provider: in.Provider,
		Environment: in.Environment, Zones: in.Zones, Credential: lifecycle.Credential{Typed: in.Credential.value, From: in.FromStore}, AllowLoopback: in.AllowLoopback})
	if err != nil {
		return failed(err)
	}
	return made(created{p.ID})
}

func (s *Server) setDNSCredential(c *call) (int, any, error) {
	var in struct {
		Revision   *string                `json:"revision,omitempty"`
		Credential credentialField        `json:"credential"`
		FromStore  *lifecycle.StoreChoice `json:"fromStore"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	next, err := s.as(c).SetDNSCredential(c.r.Context(), c.id(), lifecycle.Credential{Typed: in.Credential.value, From: in.FromStore}, in.Revision)
	if err != nil {
		return failed(err)
	}
	c.w.Header().Set("Credential-Revision", next)
	return nothing()
}

type providerFieldView struct {
	Name        string                      `json:"name"`
	Description string                      `json:"description"`
	Placeholder string                      `json:"placeholder,omitempty"`
	Secret      bool                        `json:"secret"`
	Required    bool                        `json:"required"`
	Multiline   bool                        `json:"multiline,omitempty"`
	Choices     *[]dnsprovider.Choice       `json:"choices,omitempty"`
	Default     string                      `json:"default,omitempty"`
	Hint        string                      `json:"hint,omitempty"`
	EmptyHint   string                      `json:"emptyHint,omitempty"`
	Number      *dnsprovider.NumberRange    `json:"number,omitempty"`
	ShowWhen    *dnsprovider.FieldCondition `json:"showWhen,omitempty"`
}

type providerView struct {
	Help          string              `json:"help,omitempty"`
	Tested        string              `json:"tested,omitempty"`
	ID            string              `json:"id"`
	DisplayName   string              `json:"displayName"`
	SingleZone    bool                `json:"singleZone,omitempty"`
	Common        bool                `json:"common,omitempty"`
	LabOnly       bool                `json:"labOnly"`
	JournaledOnly bool                `json:"journaledOnly,omitempty"`
	Challenge     string              `json:"challenge,omitempty"`
	Problem       string              `json:"problem,omitempty"`
	Fields        []providerFieldView `json:"fields"`
}

// listDNSProviders lists the provider types a DNS profile can be made for, with
// the fields of each one's credential, so that a form can be drawn from data.
// Widely used services come first, the others by name, lab servers last.
func (s *Server) listDNSProviders(c *call) (int, any, error) {
	out := []providerView{}
	definitions := s.Service.DNS.Definitions()
	slices.SortFunc(definitions, dnsprovider.ListOrder)
	for _, d := range definitions {
		v := providerView{ID: d.ID, Common: d.Rank > 0, Help: d.Help, Tested: d.Tested, DisplayName: d.DisplayName, SingleZone: d.SingleZone, LabOnly: d.LabOnly, JournaledOnly: d.JournaledOnly, Challenge: d.Challenge, Problem: d.Problem, Fields: []providerFieldView{}}
		if v.DisplayName == "" {
			v.DisplayName = d.ID
		}
		for _, f := range d.Fields {
			field := providerFieldView{Name: f.Name, Description: f.Description, Placeholder: f.Placeholder, Secret: f.Secret, Required: f.Required,
				Multiline: f.Multiline, Default: f.Default, Hint: f.Hint, EmptyHint: f.EmptyHint, Number: f.Number, ShowWhen: f.ShowWhen}
			if f.Choices != nil {
				choices, err := f.Choices(c.r.Context())
				if err != nil {
					return failed(err)
				}
				field.Choices = &choices
			}
			v.Fields = append(v.Fields, field)
		}
		out = append(out, v)
	}
	return ok(map[string]any{"providers": out})
}

type dnsTestView struct {
	CleanupPending bool              `json:"cleanupPending"`
	OK             bool              `json:"ok"`
	Zone           string            `json:"zone"`
	Record         string            `json:"record"`
	Steps          []dnsTestStepView `json:"steps"`
}

type dnsTestStepView struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// testDNSProfile writes and removes one TXT record under _acme-challenge of a
// zone of the profile and reports each step.
func (s *Server) testDNSProfile(c *call) (int, any, error) {
	var in struct {
		Zone string `json:"zone"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	res, err := s.as(c).TestDNSProfile(c.r.Context(), c.id(), in.Zone)
	if err != nil {
		return failed(err)
	}
	out := dnsTestView{OK: res.OK, Zone: res.Zone, Record: res.Record, Steps: []dnsTestStepView{}, CleanupPending: res.CleanupPending}
	for _, st := range res.Steps {
		out.Steps = append(out.Steps, dnsTestStepView{Name: st.Name, OK: st.OK, Detail: st.Detail})
	}
	return ok(out)
}

func (s *Server) acknowledgeDNSTestCleanup(c *call) (int, any, error) {
	var in struct {
		store.DNSTestCleanup
		ConfirmedAbsent bool `json:"confirmedAbsent"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).AcknowledgeDNSTestCleanup(c.r.Context(), c.id(), in.DNSTestCleanup, in.ConfirmedAbsent); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) listConnectionProfiles(c *call) (int, any, error) {
	all, err := store.ListConnectionProfiles(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	uncontacted, err := backup.NotContactedProfiles(c.r.Context(), s.db())
	if err != nil {
		return failed(err)
	}
	exchanged, err := store.OpenAlertObjects(c.r.Context(), s.db(), "connection_profile", deploy.ConditionDeviceIdentity)
	if err != nil {
		return failed(err)
	}
	stored, err := s.storedIn(c)
	if err != nil {
		return failed(err)
	}
	out := []connectionProfileView{}
	var stopped map[string][]lifecycle.StoppedDelivery
	if authz.Allow(authz.Role(c.user.Role), authz.Manage) {
		stopped, err = lifecycle.StoppedDeliveries(c.r.Context(), s.db())
		if err != nil {
			return failed(err)
		}
	}
	for _, p := range all {
		use, err := store.GetConnectionUse(c.r.Context(), s.db(), p)
		if err != nil {
			return failed(err)
		}
		view := connectionProfileView{ID: p.ID, Name: p.Name, Adapter: p.Adapter, Host: p.Host, Port: p.Port, Environment: p.Environment,
			StoppedDeliveries: stopped[p.ID], AnotherDeviceAnswers: p.DeviceIdentity != "" && exchanged[p.ID],
			Pins: list(p.Pins), AllowLoopback: p.AllowLoopback, Status: p.Status, StatusDetail: p.StatusDetail, DeviceIdentity: p.DeviceIdentity, NotContactedSinceRestore: uncontacted[p.ID], Config: p.Config,
			InUse: use.Consumers || use.EnrolledHost, EnvironmentLocked: use.EnrolledHost || use.Production, FromStore: viewStoredIn(stored, p.ID)}
		if authz.Allow(authz.Role(c.user.Role), authz.Manage) {
			teams, err := store.ConnectionTeamIDs(c.r.Context(), s.db(), p.ID)
			if err != nil {
				return failed(err)
			}
			view.AvailableTeamIDs = &teams
		}
		if p.CredentialCertificatePEM != "" {
			view.Host, view.Port = "", 0
			if p.StatusDetail == cause.CertificateRegistrationUnconfirmed {
				view.Status = "needs_attention"
				view.StatusDetail = cause.Sentence(cause.Cause{Code: cause.CertificateRegistrationUnconfirmed}, false)
			}
			if _, err := s.Service.ConnectionPreparedCertificate(c.r.Context(), p.ID); err == nil {
				view.CredentialCertificatePrepared = true
			} else if !errors.Is(err, store.ErrNotFound) {
				return failed(err)
			}
			if certs, err := pki.ParseCertificatesPEM([]byte(p.CredentialCertificatePEM)); err == nil && len(certs) == 1 {
				view.CredentialCertificateNotAfter = stamp(certs[0].NotAfter)
			}
		}
		out = append(out, view)
	}
	return ok(map[string]any{"connectionProfiles": out})
}

func (s *Server) createConnectionProfile(c *call) (int, any, error) {
	var in struct {
		Config          map[string]string      `json:"config"`
		Name            string                 `json:"name"`
		Adapter         string                 `json:"adapter"`
		Host            string                 `json:"host"`
		Port            int                    `json:"port"`
		Environment     string                 `json:"environment"`
		Pins            []string               `json:"pins"`
		TrustedRootsPEM string                 `json:"trustedRootsPem"`
		Token           secretField            `json:"token"`
		FromStore       *lifecycle.StoreChoice `json:"fromStore"`
		AllowLoopback   bool                   `json:"allowLoopback"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	p, err := s.as(c).CreateConnectionProfile(c.r.Context(), lifecycle.ConnectionProfileInput{Name: in.Name, Adapter: in.Adapter,
		Host: in.Host, Port: in.Port, Environment: in.Environment, Pins: in.Pins, TrustedRootsPEM: in.TrustedRootsPEM, Token: lifecycle.Credential{Typed: in.Token.value, From: in.FromStore}, AllowLoopback: in.AllowLoopback, Config: in.Config})
	if err != nil {
		return failed(deviceAddressRefused(err))
	}
	return made(created{p.ID})
}

func (s *Server) inspectConnectionCertificate(c *call) (int, any, error) {
	var in lifecycle.ConnectionInspection
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	view, err := s.as(c).InspectConnectionCertificate(c.r.Context(), in)
	if err != nil {
		return failed(deviceAddressRefused(err))
	}
	return ok(view)
}

// deviceAddressRefusal is a management host that the device address policy
// refused. It is answered with the rule as a cause, so that a console can point
// at the field or the configuration to correct. Neither the text nor the
// evidence holds the addresses the name resolved to or the configured lists.
//
// It travels as an error, never as a body: idempotently keeps only answers, so
// a refused create is not replayed under its Idempotency-Key. Once DNS or the
// configuration is corrected, the same key and body are checked again and can
// create the connection.
type deviceAddressRefusal struct{ err error }

func (r *deviceAddressRefusal) Error() string { return r.err.Error() }
func (r *deviceAddressRefusal) Unwrap() error { return r.err }

// deviceAddressRefused marks err as a device address refusal when it is one,
// and returns every other error unchanged.
func deviceAddressRefused(err error) error {
	if cause.IsDeviceAddress(cause.Of(err).Code) && errors.Is(err, authz.ErrEnvironment) {
		return &deviceAddressRefusal{err}
	}
	return err
}

// answerDeviceAddress writes a device address refusal. A name that did not
// resolve is a problem with the input, not a denial; every other refusal stays
// a recorded 403, as before.
func (s *Server) answerDeviceAddress(c *call, actor string, refused *deviceAddressRefusal) {
	why := cause.Of(refused.err)
	status := http.StatusBadRequest
	if why.Code != cause.DeviceNameUnresolved {
		status = http.StatusForbidden
		s.record(c.r, actor, status)
	}
	writeJSON(c.w, status, struct {
		Error string     `json:"error"`
		Cause *causeView `json:"cause"`
	}{refused.Error(), newCause(why, false, "warning")})
}

func (s *Server) updateConnectionProfile(c *call) (int, any, error) {
	var in struct {
		Name        *string `json:"name"`
		Environment *string `json:"environment"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).UpdateConnectionProfile(c.r.Context(), c.id(), in.Name, in.Environment); err != nil {
		if cause.IsDeviceAddress(cause.Of(err).Code) {
			return failed(deviceAddressRefused(err))
		}
		return connectionEnvironmentRefused(err)
	}
	return http.StatusNoContent, nil, nil
}

func connectionEnvironmentRefused(err error) (int, any, error) {
	why := cause.Of(err)
	var status int
	switch why.Code {
	case cause.ConsumerEnvironmentMismatch:
		status = http.StatusBadRequest
	case cause.ConnectionChanged, cause.ConnectionInUseByHigherEnvironment:
		status = http.StatusConflict
	default:
		return failed(err)
	}
	return status, map[string]any{"error": err.Error(), "cause": newCause(why, false, "warning")}, nil
}

func (s *Server) deleteConnectionProfile(c *call) (int, any, error) {
	var in struct {
		ConfirmName string `json:"confirmName"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).DeleteConnectionProfile(c.r.Context(), c.id(), in.ConfirmName); err != nil {
		return failed(err)
	}
	return http.StatusNoContent, nil, nil
}

func (s *Server) setConnectionCredential(c *call) (int, any, error) {
	var in struct {
		PortChange *lifecycle.DevicePortChange `json:"portChange"`
		Token      secretField                 `json:"token"`
		FromStore  *lifecycle.StoreChoice      `json:"fromStore"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	token := lifecycle.Credential{Typed: in.Token.value, From: in.FromStore}
	if in.PortChange != nil {
		if err := s.as(c).ChangeDevicePort(c.r.Context(), c.id(), *in.PortChange, token); err != nil {
			return failed(err)
		}
		return nothing()
	}
	if err := s.as(c).SetConnectionCredential(c.r.Context(), c.id(), token); err != nil {
		return failed(err)
	}
	return nothing()
}

type replacementPlaceView struct {
	BindingID string            `json:"bindingId"`
	Kind      string            `json:"kind"`
	Params    map[string]string `json:"params"`
	Problem   *causeView        `json:"problem"`
	Held      bool              `json:"held"`
}

// replaceDevice checks the new device of a connection, and connects it when the
// request names the device and key that the check showed.
func (s *Server) replaceDevice(c *call) (int, any, error) {
	var in struct {
		Host            string                 `json:"host"`
		Port            int                    `json:"port"`
		Pins            []string               `json:"pins"`
		TrustedRootsPEM string                 `json:"trustedRootsPem"`
		Token           secretField            `json:"token"`
		FromStore       *lifecycle.StoreChoice `json:"fromStore"`
		Device          string                 `json:"device"`
		Key             string                 `json:"key"`
		Recorded        string                 `json:"recorded"`
		RecordedAddress string                 `json:"recordedAddress"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	out, err := s.as(c).ReplaceDevice(c.r.Context(), c.id(), lifecycle.DeviceReplacement{Host: in.Host, Port: in.Port, Pins: in.Pins,
		TrustedRootsPEM: in.TrustedRootsPEM, Device: in.Device, Key: in.Key, Recorded: in.Recorded, Address: in.RecordedAddress}, lifecycle.Credential{Typed: in.Token.value, From: in.FromStore})
	if why := cause.Of(err); why.Code == cause.DeviceRateLimited { // the console names the time to check again
		return http.StatusConflict, map[string]any{"error": err.Error(), "cause": newCause(why, false, "warning")}, nil
	} else if err != nil {
		return failed(deviceAddressRefused(err))
	}
	places := []replacementPlaceView{}
	for _, p := range out.Places {
		v := replacementPlaceView{BindingID: p.Binding.ID, Kind: p.Binding.Kind, Params: p.Binding.Params, Held: p.Held}
		if p.Problem != nil {
			v.Problem = newCause(cause.Of(p.Problem), false, "warning")
		}
		places = append(places, v)
	}
	return ok(map[string]any{"recorded": out.Recorded, "recordedAddress": out.Address, "device": out.Device, "key": out.Key, "certificate": out.Certificate, "roots": append([]string{}, out.Roots...), "places": places, "connected": out.Connected})
}

func (s *Server) connectionCertificate(c *call) (int, any, error) {
	p, err := store.GetConnectionProfile(c.r.Context(), s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	return certificateDownload(c, p.CredentialCertificatePEM, "vernimp-connection.cer")
}

func (s *Server) preparedConnectionCertificate(c *call) (int, any, error) {
	pem, err := s.Service.ConnectionPreparedCertificate(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return certificateDownload(c, pem, "vernimp-connection-prepared.cer")
}

func certificateDownload(c *call, pem, filename string) (int, any, error) {
	if pem == "" {
		return failed(store.ErrNotFound)
	}
	certs, err := pki.ParseCertificatesPEM([]byte(pem))
	if err != nil || len(certs) != 1 {
		return failed(errors.New("stored public connection certificate is invalid"))
	}
	c.w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	return http.StatusOK, rawBody{contentType: "application/pkix-cert", data: certs[0].Raw}, nil
}

func (s *Server) prepareConnectionCertificate(c *call) (int, any, error) {
	return fixedCredentialResult(s.as(c).PrepareConnectionCertificate(c.r.Context(), c.id()))
}

func (s *Server) activateConnectionCertificate(c *call) (int, any, error) {
	return fixedCredentialResult(s.as(c).ActivateConnectionCertificate(c.r.Context(), c.id()))
}

func (s *Server) testConnectionCertificate(c *call) (int, any, error) {
	return fixedCredentialResult(s.as(c).TestConnectionCertificate(c.r.Context(), c.id()))
}

func (s *Server) discardConnectionCertificate(c *call) (int, any, error) {
	return fixedCredentialResult(s.as(c).DiscardConnectionCertificate(c.r.Context(), c.id()))
}

func fixedCredentialResult(err error) (int, any, error) {
	if err == nil {
		return nothing()
	}
	if _, ok := remote.As(err); ok {
		return http.StatusBadGateway, map[string]any{"error": err.Error(), "cause": newCause(cause.Of(err), false, "warning")}, nil
	}
	return failed(err)
}

func (s *Server) connectionInventory(c *call) (int, any, error) {
	out, err := s.as(c).ConnectionInventory(c.r.Context(), c.id())
	if err != nil && len(out.Places) == 0 {
		return fixedCredentialResult(err)
	}
	var fingerprints []string
	for _, o := range out.Objects {
		fingerprints = append(fingerprints, o.Fingerprint)
	}
	for _, p := range out.Places {
		fingerprints = append(fingerprints, p.Thumbprint)
	}
	known, kerr := s.as(c).KnownCertificates(c.r.Context(), fingerprints)
	if kerr != nil {
		return failed(kerr)
	}
	body := map[string]any{"inventory": out, "partial": err != nil, "known": known}
	if err != nil {
		body["cause"] = newCause(cause.Of(err), false, "warning")
	}
	return ok(body)
}

// pinsView is what a connection profile accepts as the device's key, and what
// replacing it would need.
type pinsView struct {
	Pins         []string                       `json:"pins"`
	TrustedRoots bool                           `json:"trustedRoots"`
	Trusted      []lifecycle.TrustedCertificate `json:"trustedCertificates"`
	Approval     needView                       `json:"approval"`
}

func (s *Server) pins(c *call, id string) (pinsView, error) {
	ctx := c.r.Context()
	p, err := s.Service.ConnectionPins(ctx, id)
	if err != nil {
		return pinsView{}, err
	}
	sc, n, err := s.Service.WhatApproval(ctx, lifecycle.ApprovalQuestion{Action: approval.ActionPinChange, ConnectionID: id})
	if err != nil {
		return pinsView{}, err
	}
	return pinsView{Pins: list(p.Pins), TrustedRoots: p.TrustedRoots, Trusted: list(p.Trusted), Approval: viewNeed(sc, n)}, nil
}

func (s *Server) getConnectionPins(c *call) (int, any, error) {
	v, err := s.pins(c, c.id())
	if err != nil {
		return failed(err)
	}
	return ok(v)
}

func (s *Server) putConnectionPins(c *call) (int, any, error) {
	var in struct {
		Pins []string `json:"pins"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if _, err := s.as(c).ReplaceConnectionPins(c.r.Context(), c.id(), in.Pins); err != nil {
		return failed(err)
	}
	v, err := s.pins(c, c.id())
	if err != nil {
		return failed(err)
	}
	return ok(v)
}

type trustedRootsInput struct {
	TrustedRootsPEM string `json:"trustedRootsPem"`
}

// reviewTrustedRoots names CA certificates for comparison before they are saved.
func (s *Server) reviewTrustedRoots(c *call) (int, any, error) {
	var in trustedRootsInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	certs, err := s.as(c).ReviewTrustedRoots(c.r.Context(), c.id(), in.TrustedRootsPEM)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"trustedCertificates": certs})
}

func (s *Server) putTrustedRoots(c *call) (int, any, error) {
	var in trustedRootsInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if err := s.as(c).ReplaceConnectionTrustedRoots(c.r.Context(), c.id(), in.TrustedRootsPEM); err != nil {
		return failed(err)
	}
	v, err := s.pins(c, c.id())
	if err != nil {
		return failed(err)
	}
	return ok(v)
}

func (s *Server) listAdapters(*call) (int, any, error) {
	type kindView struct {
		adapters.BindingKind
		KeyRefusals map[string]string `json:"keyRefusals,omitempty"`
	}
	type view struct {
		adapters.Manifest
		BindingKinds []kindView `json:"binding_kinds"`
		// StoreFields are the parts of the credential that a secret store can fill.
		StoreFields []string `json:"storeFields,omitempty"`
	}
	out := []view{}
	for _, m := range s.Service.Adapters.Manifests() {
		names, _ := lifecycle.CredentialParts(m)
		adapter, err := s.Service.Adapters.Get(m.Type)
		if err != nil {
			return failed(err)
		}
		v := view{Manifest: m, StoreFields: names}
		for _, kind := range m.BindingKinds {
			v.BindingKinds = append(v.BindingKinds, kindView{kind, placeKeyRefusals(adapter, adapters.Binding{Kind: kind.Kind})})
		}
		out = append(out, v)
	}
	return ok(map[string]any{"adapters": out})
}

// ---- certificates ----

func (s *Server) listCertificates(c *call) (int, any, error) {
	ctx := c.r.Context()
	include := c.r.URL.Query().Get("include")
	includeBindingIDs := include == "binding_ids"
	if include == "archived" && (c.user.Role != string(authz.Admin) || approval.IsMCP(ctx)) {
		return failed(errForbidden)
	}
	category := store.Category(c.r.URL.Query().Get("category"))
	if category != "" && category != store.Services && category != store.Devices {
		return failed(fmt.Errorf("%w: category is services or devices", errBadRequest))
	}
	f, all, err := s.certificateViews(c, include == "archived", includeBindingIDs)
	if err != nil {
		return failed(err)
	}
	answer := map[string]any{"certificates": all, "counts": countCertificates(all, f.now)}
	if category != "" {
		out, devices := []certificateView{}, []deviceRow{}
		for _, v := range all {
			if v.Category != category {
				continue
			}
			if category == store.Devices {
				devices = append(devices, deviceRowOf(v))
			} else {
				out = append(out, v)
			}
		}
		if answer["certificates"] = out; category == store.Devices {
			answer["devices"] = devices
		}
	}
	return ok(answer)
}

// certificateViews are the certificates the caller may see, and what they were
// judged by.
func (s *Server) certificateViews(c *call, archived, includeBindingIDs bool) (*fleet, []certificateView, error) {
	ctx := c.r.Context()
	sn, certs, err := s.certificateSnapshot(ctx, s.db(), archived, includeBindingIDs)
	if err != nil {
		return nil, nil, err
	}
	sn.scheduleOf = s.schedules(c) // as the fleet below
	teams, err := store.TeamNames(ctx, s.db())
	if err != nil {
		return nil, nil, err
	}
	f, err := s.loadFleet(c)
	if err != nil {
		return nil, nil, err
	}
	sn.leaked = f.leaked
	out := make([]certificateView, 0, len(certs))
	for _, cert := range certs {
		v, err := s.certificateView(ctx, sn, cert, includeBindingIDs)
		if err != nil {
			return nil, nil, err
		}
		v.OwnerTeamName, v.Serial = teams[cert.OwnerTeamID], sn.heads[cert.ID].Version.Serial
		f.describe(&v, sn.facts.enrolled)
		out = append(out, v)
	}
	return f, out, nil
}

func (s *Server) getCertificate(c *call) (int, any, error) {
	ctx := c.r.Context()
	cert, err := store.GetCertificate(ctx, s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	if !authz.VisibleOwner(ctx, cert.OwnerTeamID) {
		return failed(store.ErrNotFound)
	}
	sn := s.newSnapshot(ctx)
	sn.scheduleOf = s.schedules(c) // as the fleet below
	if err := sn.addCertificate(ctx, s.db(), cert); err != nil {
		return failed(err)
	}
	if sn.revoked, err = reports.RevokedFingerprints(ctx, s.db()); err != nil {
		return failed(err)
	}
	if sn.acmeHolds, err = store.ACMERevocations(ctx, s.db()); err != nil {
		return failed(err)
	}
	if err := sn.loadConsumers(ctx, s.db(), cert.ID); err != nil {
		return failed(err)
	}
	if err := s.loadCertificateFacts(ctx, sn, []store.Certificate{cert}); err != nil {
		return failed(err)
	}
	v, err := s.certificateView(ctx, sn, cert, false)
	if err != nil {
		return failed(err)
	}
	f, err := s.loadFleet(c)
	if err != nil {
		return failed(err)
	}
	f.describe(&v, sn.facts.enrolled)
	out := certificateDetail{certificateView: v, Versions: sn.versionViews(cert.ID), Deployments: []deploymentView{}, Places: f.usedPlaces(f.placesOf[cert.ID])}
	if out.PlatformAdminNeeded, err = s.platformAdminNeeded(c); err != nil {
		return failed(err)
	}
	if c.user.Role == string(authz.Admin) && !approval.IsMCP(ctx) {
		out.RevisionLinks, err = store.CertificateRevisionLinks(ctx, s.db(), cert.ID)
		if err != nil {
			return failed(err)
		}
	}
	uses := f.uses(cert.ID)
	for i, ver := range sn.versions[cert.ID] {
		out.Versions[i].Use = uses[ver.ID]
		if leaf := versionLeaf(ver); leaf != nil {
			out.Versions[i].KeyFingerprint = pki.SPKIFingerprint(leaf)
		}
		if id := ver.IssuedBy(cert); id != cert.CAProfileID {
			ca, err := store.GetCAProfile(ctx, s.db(), id)
			if err != nil {
				return failed(err)
			}
			out.Versions[i].CAProfileID, out.Versions[i].CAProfile = ca.ID, ca.Name
		}
	}
	leaked, err := store.LeakedVersions(ctx, s.db(), cert.ID, sn.now)
	if err != nil {
		return failed(err)
	}
	for _, l := range leaked {
		for i := range out.Versions {
			if out.Versions[i].ID == l.VersionID {
				out.Versions[i].KeyLeaked = &keyLeakedView{At: stamp(l.Reported), By: l.Name}
			}
		}
	}
	if len(out.Versions) > 0 && c.user.Role == string(authz.Admin) {
		owned, err := store.OwnedACMEVersions(ctx, s.db(), cert.ID)
		if err != nil {
			return failed(err)
		}
		for i := range out.Versions {
			out.Versions[i].OwnedACME = owned[out.Versions[i].ID]
		}
	}
	devices, err := store.ADCSDeviceVersions(ctx, s.db(), cert.ID)
	if err != nil {
		return failed(err)
	}
	for i := range out.Versions {
		out.Versions[i].ADCSDevice = devices[out.Versions[i].ID]
	}
	if c.r.URL.Query().Get("include") == "destinations" {
		if err := sn.loadConsumerAlerts(ctx, s.db()); err != nil {
			return failed(err)
		}
		destinations, err := s.certificateDestinations(c, sn, cert.ID)
		if err != nil {
			return failed(err)
		}
		out.Destinations = &destinations
		// The global Jobs feed is bounded. An older parked order may still
		// be the only safe way to finish renewing this certificate.
		job, err := s.Service.CurrentIssueJob(ctx, cert.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return failed(err)
		}
		if err == nil && job.SubjectType == "certificate" {
			visible, err := s.visibleTeamResource(c, job.SubjectType, job.SubjectID)
			if err != nil {
				return failed(err)
			}
			if visible {
				views, err := s.jobViews(ctx, []engine.Job{job})
				if err != nil {
					return failed(err)
				}
				out.LatestIssueJob = &views[0]
			}
		}
	}
	if request, err := adcs.Status(ctx, s.db(), cert.ID); err == nil {
		out.ADCSRequest = request
	} else if !errors.Is(err, store.ErrNotFound) {
		return failed(err)
	}
	if out.PendingChange, err = lifecycle.PendingChangeOf(ctx, s.db(), cert.ID); err != nil {
		return failed(err)
	}
	if versions := sn.versions[cert.ID]; len(versions) != 0 {
		delivery, err := s.Service.Approvals.DeliveryAfterReissue(ctx, s.db(), versions[0])
		if err != nil {
			return failed(err)
		}
		switch {
		case delivery.Changed:
			out.ReissueDelivery = "scope_changed"
		case delivery.Choice == approval.ReissueLater:
			out.ReissueDelivery = "later"
			// Only correlate the already visible job. A different or still
			// outstanding order must not be mistaken for this version's origin.
			if out.LatestIssueJob != nil && out.LatestIssueJob.ID == delivery.IssueJob {
				out.ReissueJobID = delivery.IssueJob
			}
		}
	}
	history, err := store.ListCertificateDeployments(ctx, s.db(), cert.ID)
	if err != nil {
		return failed(err)
	}
	if out.Deployments, err = s.deploymentViews(ctx, sn, history); err != nil {
		return failed(err)
	}
	_, issuePermission := c.scope().AuthorizeCertificateOrder(ctx, s.db(), authz.Issue, cert.ID)
	_, renewalPermission := c.scope().AuthorizeCertificateOrder(ctx, s.db(), authz.ForceRenew, cert.ID)
	valid := len(sn.versions[cert.ID]) > 0 && s.Service.Clock.Now().Before(sn.versions[cert.ID][0].NotAfter)
	renewalReason := "Only an administrator can force a renewal."
	issueReason := "Only an administrator can issue, and only while no valid version exists."
	if c.user.Role == string(authz.Scoped) {
		renewalReason = "Renewal requires Manage access to the certificate and its delivery targets."
		issueReason = "Issuance requires Manage access to the certificate and its delivery targets, and no valid version."
		if _, made := sn.facts.keyComputers[cert.ID]; made {
			renewalReason = "Renewal requires Manage access to the certificate and its delivery targets, and the team needs the computer that makes the private key."
			issueReason = "Issuance requires Manage access to the certificate and its delivery targets, the computer that makes the private key, and no valid version."
		}
	}
	out.Actions = map[string]allowedView{
		"forceRenew": allowed(renewalPermission == nil, renewalReason),
		"retryOrder": allowed(renewalPermission == nil, renewalReason),
		"issue":      allowed(issuePermission == nil && !valid, issueReason),
	}
	if cert.Deleted {
		for action := range out.Actions {
			out.Actions[action] = allowed(false, "This certificate was deleted permanently. Only its history is left.")
		}
	} else if cert.Archived {
		for action := range out.Actions {
			out.Actions[action] = allowed(false, "Restore this certificate before ordering another version.")
		}
	} else if v.Source != "" {
		for action := range out.Actions {
			out.Actions[action] = allowed(false, "Renew this certificate through its ACME, SCEP or EST client or by submitting a new CSR.")
		}
	} else if custody, err := store.CertificateKeyCustody(ctx, s.db(), cert.ID); err != nil {
		return failed(err)
	} else if held, err := store.LeakedRequest(ctx, s.db(), cert.ID); err != nil {
		return failed(err)
	} else {
		out.RequesterKey = custody.Elsewhere
		for action := range out.Actions {
			if held {
				out.Actions[action] = allowed(false, cause.KeyLeakedReason())
			}
		}
	}
	// What is on its way comes first. That holds a new order, not the retry of the last one.
	if out.Actions["forceRenew"].Allowed {
		hold, err := s.Service.RenewalHold(ctx, s.db(), cert.ID, "")
		if err != nil {
			return failed(err)
		}
		out.Actions["forceRenew"] = allowed(hold == "", hold)
	}
	return ok(out)
}

func (s *Server) createCertificate(c *call) (int, any, error) {
	var in struct {
		RegistrationOnly      bool         `json:"registrationOnly"`
		RequestID             string       `json:"requestId"`
		RequestConsumerID     string       `json:"requestConsumerId"`
		Name                  string       `json:"name"`
		Names                 []string     `json:"names"`
		CAProfileID           string       `json:"caProfileId"`
		DNSProfileID          string       `json:"dnsProfileId"`
		DNSProfileIDs         []string     `json:"dnsProfileIds"`
		ACMEPreauthorizedOnly bool         `json:"acmePreauthorizedOnly"`
		KeyPolicy             string       `json:"keyPolicy"`
		KeyConnectionID       string       `json:"keyConnectionId"`
		RenewBeforeDays       int          `json:"renewBeforeDays"`
		Environment           string       `json:"environment"`
		OwnerTeamID           string       `json:"ownerTeamId"`
		TemplateID            string       `json:"templateId"`
		TemplateVersionID     string       `json:"templateVersionId"`
		CommonName            *string      `json:"commonName"`
		Subject               *pki.Subject `json:"subject"`
		SANs                  []pki.SAN    `json:"sans"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	// dnsProfileId is the single-profile form of the first version of the API.
	if in.DNSProfileID != "" && len(in.DNSProfileIDs) > 0 {
		return failed(fmt.Errorf("%w: give dnsProfileIds, or dnsProfileId, not both", lifecycle.ErrInvalid))
	}
	if in.DNSProfileID != "" {
		in.DNSProfileIDs = []string{in.DNSProfileID}
	}
	var identity *pki.Identity
	if in.CommonName != nil || in.Subject != nil || in.SANs != nil {
		identity = &pki.Identity{SANs: in.SANs}
		if in.CommonName != nil {
			identity.CommonName = *in.CommonName
		}
		if in.Subject != nil {
			identity.Subject = *in.Subject
		}
	}
	cert, err := s.as(c).CreateCertificate(c.r.Context(), lifecycle.CertificateInput{RequestID: in.RequestID, RequestConsumerID: in.RequestConsumerID, Name: in.Name, Names: in.Names,
		RegistrationOnly: in.RegistrationOnly,
		TemplateID:       in.TemplateID, TemplateVersionID: in.TemplateVersionID, Identity: identity,
		CAProfileID: in.CAProfileID, DNSProfileIDs: in.DNSProfileIDs, KeyPolicy: in.KeyPolicy, RenewBeforeDays: in.RenewBeforeDays,
		ACMEPreauthorizedOnly: in.ACMEPreauthorizedOnly, KeyConnectionID: in.KeyConnectionID,
		Environment: in.Environment, OwnerTeamID: in.OwnerTeamID})
	if err != nil {
		return failed(err)
	}
	return made(created{cert.ID})
}

// dnsPlanView is which DNS profile answers which name of a certificate, as it
// stands now.
type dnsPlanView struct {
	ACMEPreauthorizedOnly bool            `json:"acmePreauthorizedOnly,omitempty"`
	CNAMEsChecked         bool            `json:"cnamesChecked"`
	Domains               []dnsDomainView `json:"domains"`
	Problem               string          `json:"problem"`
	acme.CAAObservation
}

type dnsDomainView struct {
	Domain    string   `json:"domain"`
	Names     []string `json:"names"`
	Method    string   `json:"method"`
	Challenge string   `json:"challenge"`
	Record    string   `json:"record"`
	ViaCNAME  bool     `json:"viaCname"`
	// WildcardCNAME: a wildcard CNAME answers for the challenge name; it is not
	// followed. Empty when there is none.
	WildcardCNAME string `json:"wildcardCname"`
	ProfileID     string `json:"profileId"`
	Profile       string `json:"profile"`
	ProfileStatus string `json:"profileStatus"`
	Zone          string `json:"zone"`
	// Check says how issuance waits for the record: authoritative, resolvers or
	// delay; DelaySeconds is the fixed wait of the last.
	Check        string `json:"check"`
	DelaySeconds int    `json:"delaySeconds"`
}

func (s *Server) previewDNSPlan(c *call) (int, any, error) {
	var in struct {
		Names                 []string `json:"names"`
		DNSProfileIDs         []string `json:"dnsProfileIds"`
		ACMEPreauthorizedOnly bool     `json:"acmePreauthorizedOnly"`
		CAProfileID           string   `json:"caProfileId"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	cert, err := s.Service.DNSDraft(in.Names, in.DNSProfileIDs, in.CAProfileID, in.ACMEPreauthorizedOnly)
	if err != nil {
		return failed(err)
	}
	return s.dnsPlan(c, cert)
}

func (s *Server) getDNSPlan(c *call) (int, any, error) {
	cert, err := store.GetCertificate(c.r.Context(), s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	if !authz.VisibleOwner(c.r.Context(), cert.OwnerTeamID) {
		return failed(store.ErrNotFound)
	}
	return s.dnsPlan(c, cert)
}

func (s *Server) dnsPlanLimit(c *call) error {
	s.limiters()
	if ok, wait := s.dnsPlans.Allow(source(c.r)); !ok {
		c.w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		return errTooManyRequests
	}
	return nil
}

func (s *Server) refreshCAA(c *call) (int, any, error) {
	if err := s.dnsPlanLimit(c); err != nil {
		return failed(err)
	}
	out, err := s.as(c).RefreshCAA(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) dnsPlan(c *call, cert store.Certificate) (int, any, error) {
	if err := s.dnsPlanLimit(c); err != nil {
		return failed(err)
	}
	ctx := c.r.Context()
	plan, checked, err := s.Service.PlanDNS(ctx, cert)
	out := dnsPlanView{ACMEPreauthorizedOnly: cert.ACMEPreauthorizedOnly, CNAMEsChecked: checked, Domains: []dnsDomainView{}}
	var refusal *dnsplan.Error
	switch {
	case errors.As(err, &refusal):
		out.Problem = refusal.Msg
	case err != nil:
		return failed(err)
	}
	if cert.ID == "" {
		out.CAA, err = s.as(c).CheckCAA(ctx, cert.Names, cert.CAProfileID)
	} else {
		out.CAAObservation, err = s.as(c).CachedCAA(ctx, cert.ID)
	}
	if err != nil {
		return failed(err)
	}
	for _, a := range plan {
		mode, delay := s.Service.DNSCheck(ctx, a)
		out.Domains = append(out.Domains, dnsDomainView{Domain: a.Domain, Names: list(a.Names), Method: cmp.Or(a.Method, "dns-01"), Challenge: strings.TrimSuffix(a.Challenge, "."),
			Record: strings.TrimSuffix(a.Record, "."), ViaCNAME: a.ViaCNAME, WildcardCNAME: strings.TrimSuffix(a.WildcardCNAME, "."), ProfileID: a.Profile.ID, Profile: a.Profile.Name, ProfileStatus: a.Profile.Status, Zone: a.Zone,
			Check: mode, DelaySeconds: int(delay / time.Second)})
	}
	return ok(out)
}

func accepted(j engine.Job, deploymentID string, isNew bool) (int, any, error) {
	return http.StatusAccepted, jobAccepted{JobID: j.ID, DeploymentID: deploymentID, Created: isNew}, nil
}

func (s *Server) issue(c *call) (int, any, error) {
	j, isNew, err := s.as(c).Issue(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return accepted(j, "", isNew)
}

func (s *Server) forceRenew(c *call) (int, any, error) {
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	var choice lifecycle.ReissueChoice
	if c.r.ContentLength != 0 {
		if err := decode(c, &choice); err != nil {
			return failed(err)
		}
	}
	j, isNew, err := s.as(c).Reissue(c.r.Context(), c.id(), key, choice)
	if err != nil {
		return failed(err)
	}
	return accepted(j, "", isNew)
}

func (s *Server) setPaused(c *call, objectType string) (int, any, error) {
	var in struct {
		Paused *bool `json:"paused"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Paused == nil {
		return failed(fmt.Errorf("%w: paused is required", errBadRequest))
	}
	if err := s.as(c).SetPaused(c.r.Context(), objectType, c.id(), *in.Paused); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) pauseCertificate(c *call) (int, any, error) { return s.setPaused(c, "certificate") }
func (s *Server) pauseConsumer(c *call) (int, any, error)    { return s.setPaused(c, "consumer") }

// ---- consumers ----

func (s *Server) listConsumers(c *call) (int, any, error) {
	ctx := c.r.Context()
	sn := s.newSnapshot(ctx)
	if err := sn.loadConsumerAlerts(ctx, s.db()); err != nil {
		return failed(err)
	}
	all, err := store.ListConsumers(ctx, s.db())
	if err != nil {
		return failed(err)
	}
	teams, err := store.TeamNames(ctx, s.db())
	if err != nil {
		return failed(err)
	}
	delivered, err := store.LastDeliveries(ctx, s.db(), func(owner string) bool { return authz.VisibleOwner(ctx, owner) })
	if err != nil {
		return failed(err)
	}
	out := []consumerView{}
	for _, consumer := range all {
		if !authz.VisibleOwner(ctx, consumer.OwnerTeamID) {
			continue
		}
		v, err := s.consumerView(ctx, sn, consumer)
		if err != nil {
			return failed(err)
		}
		v.OwnerTeamName, v.LastDeliveryAt = teams[consumer.OwnerTeamID], stamp(delivered[consumer.ID])
		out = append(out, v)
	}
	return ok(map[string]any{"consumers": out})
}

// platformAdminNeeded says beforehand what SharedUse answers to a change of the
// object in the path.
func (s *Server) platformAdminNeeded(c *call) (bool, error) {
	if s.SharedUse == nil {
		return false, nil
	}
	err := s.SharedUse(c.r.Context(), c.user.ID, c.r.URL.Path, nil)
	if cause.Of(err).Code == cause.PlatformAdminNeeded {
		return true, nil
	}
	return false, err
}

func (s *Server) getConsumer(c *call) (int, any, error) {
	ctx := c.r.Context()
	consumer, err := store.GetConsumer(ctx, s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	if !authz.VisibleOwner(ctx, consumer.OwnerTeamID) {
		return failed(store.ErrNotFound)
	}
	// Read pending first deliveries before the jobs. An admission between
	// reads may still show "requested", never a released binding without its job.
	bindings, err := store.ListConsumerBindings(ctx, s.db(), consumer.ID)
	if err != nil {
		return failed(err)
	}
	sn, err := s.consumerSnapshot(ctx, bindings)
	if err != nil {
		return failed(err)
	}
	sn.consumers[consumer.ID] = consumer
	out, err := s.describeConsumer(c, sn, consumer, bindings)
	if err != nil {
		return failed(err)
	}
	// Only the detail of one consumer says whether it can be removed: the
	// lists that reuse describeConsumer do not run this check for every row.
	if out.Actions["remove"], out.RetireDeliveryID, err = s.consumerRemoval(c, consumer, &out); err != nil {
		return failed(err)
	}
	if out.PlatformAdminNeeded, err = s.platformAdminNeeded(c); err != nil {
		return failed(err)
	}
	// A move keeps the ID. Even a retired attempt must stay associated
	// with its original connection, unlike an unused consumer's removal.
	if authz.Allow(authz.Role(c.user.Role), authz.Manage) && authz.VisibleOwner(ctx, "") {
		direct := out.Actions["remove"].Allowed
		if direct {
			history, err := store.ConsumerHasDeliveryHistory(ctx, s.db(), consumer.ID)
			if err != nil {
				return failed(err)
			}
			direct = !history
		}
		out.Actions["move"] = allowed(direct, "Keep this consumer on its original connection. Prepare a replacement for another destination.")
	}
	return ok(out)
}

// certificateDestinations uses the same visibility-filtered snapshot and
// connection redaction as getConsumer. Start from current bindings, since
// deployments alone miss newly added services and include former ones.
func (s *Server) certificateDestinations(c *call, sn *snapshot, id string) ([]consumerDetail, error) {
	bindings, err := store.ListCertificateBindings(c.r.Context(), s.db(), id)
	if err != nil {
		return nil, err
	}
	out := []consumerDetail{}
	// ListCertificateBindings orders by consumer, kind and binding ID.
	for len(bindings) > 0 {
		consumerID := bindings[0].ConsumerID
		end := 1
		for end < len(bindings) && bindings[end].ConsumerID == consumerID {
			end++
		}
		group := bindings[:end]
		bindings = bindings[end:]
		if consumer, visible := sn.consumers[consumerID]; visible {
			detail, err := s.describeConsumer(c, sn, consumer, group)
			if err != nil {
				return nil, err
			}
			out = append(out, detail)
		}
	}
	slices.SortFunc(out, func(a, b consumerDetail) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func (s *Server) describeConsumer(c *call, sn *snapshot, consumer store.Consumer, bindings []store.Binding) (consumerDetail, error) {
	ctx := c.r.Context()
	v, err := s.consumerView(ctx, sn, consumer)
	if err != nil {
		return consumerDetail{}, err
	}
	out := consumerDetail{consumerView: v, Bindings: []bindingView{}}
	role := authz.Role(c.user.Role)
	adapter, err := s.Service.Adapters.Get(consumer.Adapter)
	if err != nil {
		return consumerDetail{}, err
	}
	switches, err := store.BindingSwitches(ctx, s.db(), consumer.ID, "")
	if err != nil {
		return consumerDetail{}, err
	}
	delivered, err := store.DeliveredBindings(ctx, s.db(), consumer.ID, deploy.ModeImport)
	if err != nil {
		return consumerDetail{}, err
	}
	deliverable, retryable, rollbackable := false, false, false
	latest := map[string]*deploymentView{}
	redeliveries := map[string]map[string]*redeliveryView{} // by certificate and binding
	revoked, err := s.revokedInUse(ctx, bindings)
	if err != nil {
		return consumerDetail{}, err
	}
	marked, err := store.LeakedVersions(ctx, s.db(), "", sn.now)
	if err != nil {
		return consumerDetail{}, err
	}
	leaked := map[string]bool{} // not offered for delivery
	for _, l := range marked {
		leaked[l.VersionID] = true
	}
	windows, err := sn.placeWindows(consumer, bindings)
	if err != nil {
		return consumerDetail{}, err
	}
	for _, b := range bindings {
		if _, ok := sn.certificates[b.CertificateID]; !ok {
			continue
		}
		selection, err := lifecycle.PlaceForKeyCheck(ctx, s.db(), adapter, b)
		if err != nil {
			return consumerDetail{}, err
		}
		bv := bindingView{FirstDelivery: b.FirstDelivery, ID: b.ID, Kind: b.Kind, Label: b.Kind, CertificateID: b.CertificateID, CertificateName: sn.certificates[b.CertificateID].Name,
			KeyRefusals:   placeKeyRefusals(adapter, selection),
			ReviewToken:   deploy.BindingReview(b),
			SwitchPending: switches[b.ID],
			Delivered:     delivered[b.ID],
			Versions:      []versionView{},
			ForceRenew:    allowed(authz.Allow(role, authz.ForceRenew), "Only an administrator can force a renewal."),
			Rollback:      allowed(false, rollbackReason(role))}
		window := windows[b.CertificateID]
		bv.DeliveryWindow, bv.DeliveriesHeld, bv.DeliveryWindowReview = window.own, window.held, window.review
		if b.FirstDelivery == store.FirstDeliveryHold {
			missing, err := store.MissingOnDevice(ctx, s.db(), consumer.ConnectionProfileID)
			if err != nil {
				return consumerDetail{}, err
			}
			bv.NotOnNewDevice = slices.Contains(missing, b.ID)
		}
		kind, known := adapter.Manifest().KindAt(b.Kind, b.Params)
		if known {
			bv.Label = kind.Description
		}
		bv.Params = b.Params
		if adapter.Manifest().Capabilities.EventuallyConsistentReadBack {
			place := adapters.Binding{Kind: b.Kind, Params: b.Params}
			hold, err := deploy.UnresolvedAtomicWrite(ctx, s.db(), consumer.ConnectionProfileID, []adapters.Binding{place}, "", "")
			if err != nil {
				return consumerDetail{}, err
			}
			if hold != nil {
				bv.UnresolvedImport = newCause(hold.Cause(), false, "warning")
			}
		}
		if bv.PlaceProblem, err = s.placeProblem(ctx, adapter, consumer, b, sn.certificates[b.CertificateID]); err != nil {
			return consumerDetail{}, err
		}
		if kind.ReadBackOnly {
			bv.InactiveEndpoints = b.Endpoints
		}
		if bv.Endpoints, bv.Verification, err = bindingEndpoints(ctx, s.db(), b, kind); err != nil {
			return consumerDetail{}, err
		}
		versions := sn.versionViews(b.CertificateID)
		for index, ver := range sn.versions[b.CertificateID] {
			if sn.revoked[ver.Fingerprint] || leaked[ver.ID] || versions[index].ACMERevocation != nil {
				continue
			}
			if ver.ImportRestriction != "" {
				if ver.ImportBindingID != b.ID {
					continue
				}
				pairings := slices.DeleteFunc(slices.Clone(bindings), func(candidate store.Binding) bool {
					return candidate.CertificateID != ver.CertificateID
				})
				if err := store.CheckImportedVersionPlacement(ctx, s.db(), ver, pairings, nil); errors.Is(err, store.ErrDiscoveryImportPlacement) {
					continue
				} else if err != nil {
					return consumerDetail{}, err
				}
			}
			if sn.now.Before(ver.NotAfter) || ver.ImportRestriction == store.DiscoveryImportExpired {
				bv.Versions = append(bv.Versions, versions[index])
				deliverable = true
			}
		}
		bv.RevokedInUse = revoked[b.ID]
		if newest := sn.versions[b.CertificateID]; !bv.Delivered && len(newest) > 0 {
			if bv.Imported, err = store.ImportedFrom(ctx, s.db(), newest[0].ID, b); err != nil {
				return consumerDetail{}, err
			}
		}
		if newest := sn.versions[b.CertificateID]; b.FirstDelivery == store.FirstDeliveryAutomatic && len(newest) > 0 && sn.now.Before(newest[0].NotAfter) {
			covered, err := s.Service.DeliveryApproved(ctx, consumer, newest[0])
			if err != nil {
				return consumerDetail{}, err
			}
			bv.ApprovalNeeded = !covered
		}
		if bv.Waiting, err = s.Service.FirstDeliveryStep(ctx, b, sn.scheduleOf); err != nil {
			return consumerDetail{}, err
		}
		var view *deploymentView
		if b.FirstDelivery == "" {
			view, err = s.latestDeliveryView(ctx, sn, b, latest)
			if err != nil {
				return consumerDetail{}, err
			}
		}
		if view != nil {
			dv := *view
			retryable = retryable || dv.State == "failed" || dv.State == "needs_attention"
			canRollback := authz.Allow(role, authz.Rollback) && s.Service.RollbackAvailable(ctx, b)
			bv.Rollback = allowed(canRollback, rollbackReason(role))
			rollbackable = rollbackable || canRollback
			mine := []endpointView{}
			for _, e := range dv.Endpoints {
				if e.BindingID == b.ID {
					mine = append(mine, e)
				}
			}
			dv.Endpoints = mine
			bv.Deployment = &dv
			if newest := sn.versions[b.CertificateID]; len(newest) > 0 && dv.VersionNumber < newest[0].Number && sn.now.Before(newest[0].NotAfter) {
				byItself, byPerson, err := s.Service.RenewalApproved(ctx, consumer, newest[0], b.ID)
				if err != nil {
					return consumerDetail{}, err
				}
				bv.ApprovalNeeded, bv.StartedByPerson = !byItself && !byPerson, !byItself
			}
			if _, read := redeliveries[b.CertificateID]; !read {
				if redeliveries[b.CertificateID], err = s.redeliveryViews(ctx, sn, consumer, b.CertificateID); err != nil {
					return consumerDetail{}, err
				}
			}
			bv.Redelivery = redeliveries[b.CertificateID][b.ID]
		}
		out.Bindings = append(out.Bindings, bv)
	}
	may := authz.Allow(role, authz.Deploy)
	reason := func(other string) string {
		if !may {
			return "Your role does not allow this."
		}
		return other
	}
	out.Actions = map[string]allowedView{
		"preview":  allowed(may && deliverable, reason("There is no valid version to deliver yet.")),
		"deploy":   allowed(may && deliverable, reason("There is no valid version to deliver yet.")),
		"redeploy": allowed(may && deliverable, reason("There is no valid version to deliver yet.")),
		"retry":    allowed(may && retryable, reason("No step has failed.")),
		"rollback": allowed(rollbackable, rollbackReason(role)),
	}
	return out, nil
}

func rollbackReason(role authz.Role) string {
	if !authz.Allow(role, authz.Rollback) {
		return "Only an administrator can roll a delivery back."
	}
	return "No delivery is currently eligible for rollback."
}

func (s *Server) createConsumer(c *call) (int, any, error) {
	var in struct {
		Name                string          `json:"name"`
		Adapter             string          `json:"adapter"`
		ConnectionProfileID string          `json:"connectionProfileId"`
		Environment         string          `json:"environment"`
		Config              json.RawMessage `json:"config"`
		OwnerTeamID         string          `json:"ownerTeamId"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	consumer, err := s.as(c).CreateConsumer(c.r.Context(), lifecycle.ConsumerInput{Name: in.Name, Adapter: in.Adapter,
		ConnectionProfileID: in.ConnectionProfileID, Environment: in.Environment, Config: in.Config, OwnerTeamID: in.OwnerTeamID})
	if err != nil {
		return connectionEnvironmentRefused(err)
	}
	return made(created{consumer.ID})
}

func (s *Server) createBinding(c *call) (int, any, error) {
	var in struct {
		FirstDelivery json.RawMessage `json:"firstDelivery"`
		// ConfirmReplaced is the token of a certificate that this place loses for
		// good, from the refusal of a request without it.
		ConfirmReplaced string   `json:"confirmReplaced"`
		RequestID       string   `json:"requestId"`
		RequestVersion  *int     `json:"requestVersion"`
		OtherPlaces     []string `json:"otherPlaces"`
		// DeliveryWindow is the revision of the certificate's own window on this
		// system that the person was shown, "system" if there was none.
		DeliveryWindow string            `json:"deliveryWindow"`
		CertificateID  string            `json:"certificateId"`
		Kind           string            `json:"kind"`
		Params         map[string]string `json:"params"`
		Endpoints      []struct {
			Host string `json:"host"`
			Port int    `json:"port"`
			SNI  string `json:"sni"`
		} `json:"endpoints"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	// An omitted choice is the legacy API. Never interpret an explicitly
	// empty or null choice as consent to automatic delivery.
	var choice string
	if in.FirstDelivery != nil && (json.Unmarshal(in.FirstDelivery, &choice) != nil || choice == "") {
		return failed(fmt.Errorf("%w: choose hold or automatic for firstDelivery", errBadRequest))
	}
	var eps []store.Endpoint
	for _, e := range in.Endpoints {
		eps = append(eps, store.Endpoint{Host: e.Host, Port: e.Port, SNI: e.SNI})
	}
	b, err := s.as(c).CreateBinding(c.r.Context(), lifecycle.BindingInput{FirstDelivery: choice, ConfirmReplaced: in.ConfirmReplaced, RequestID: in.RequestID, RequestVersion: in.RequestVersion, ConsumerID: c.id(), CertificateID: in.CertificateID, Kind: in.Kind, Params: in.Params, Endpoints: eps, OtherPlaces: in.OtherPlaces, Window: in.DeliveryWindow})
	if err != nil {
		return bindingRefused(err)
	}
	return made(created{b.ID})
}

// bindingEndpoints are the endpoints a binding is verified on now, with what
// was last seen at each for the newest delivery that holds the binding. A
// delivery keeps the endpoints it was verified on; they can be others.
func bindingEndpoints(ctx context.Context, q store.Querier, b store.Binding, kind adapters.BindingKind) ([]endpointView, string, error) {
	if kind.ReadBackOnly {
		return []endpointView{}, "none", nil
	}
	dep, place, found, err := currentBindingPlace(ctx, q, b)
	if err != nil {
		return nil, "", err
	}
	return placeEndpoints(ctx, q, b, kind, dep, place, found)
}

func placeEndpoints(ctx context.Context, q store.Querier, b store.Binding, kind adapters.BindingKind, dep store.Deployment, place store.DeploymentBinding, found bool) ([]endpointView, string, error) {
	if kind.ReadBackOnly {
		return []endpointView{}, "none", nil
	}
	configured := b.Endpoints
	var observations []store.Observation
	var read *store.DeploymentBinding
	if found {
		var err error
		if observations, err = store.DeploymentViewObservations(ctx, q, []string{dep.ID}); err != nil {
			return nil, "", err
		}
		read = &place
		if kind.EndpointFromTarget {
			configured = place.Endpoints
		}
	}
	verification := "none"
	if kind.EndpointFromTarget || len(configured) > 0 {
		verification = "probe"
	}
	return endpoints(b.ID, configured, observations, "deploy", read), verification, nil
}

// bindingRefused answers a refusal about a binding's endpoints with its cause
// next to the text.
func bindingRefused(err error) (int, any, error) {
	why := cause.Of(err)
	switch why.Code {
	case cause.BindingEndpointRequired, cause.BindingReadBackOnly, cause.EndpointNotAllowed, cause.BindingWithoutEndpoint, cause.BindingNotDelivered,
		cause.LDAPSHostMismatch, cause.LDAPSHostNameUnknown, cause.LDAPSCertificateName, cause.BindingNeedsOwnConsumer,
		cause.LossyRollbackAcknowledgementRequired:
	default:
		return failed(err)
	}
	status := http.StatusBadRequest
	if errors.Is(err, lifecycle.ErrConflict) {
		status = http.StatusConflict
	}
	return status, struct {
		Error string     `json:"error"`
		Cause *causeView `json:"cause"`
	}{err.Error(), newCause(why, false, "warning")}, nil
}

func (s *Server) setBindingEndpoints(c *call) (int, any, error) {
	var in struct {
		Revision *string `json:"revision,omitempty"`
		// A pointer: a body that does not name the list must not empty it.
		Endpoints *[]struct {
			Host string `json:"host"`
			Port int    `json:"port"`
			SNI  string `json:"sni"`
		} `json:"endpoints"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.Endpoints == nil {
		return failed(fmt.Errorf("%w: endpoints is required; an empty list removes the probe", errBadRequest))
	}
	eps := []store.Endpoint{}
	for _, e := range *in.Endpoints {
		eps = append(eps, store.Endpoint{Host: e.Host, Port: e.Port, SNI: e.SNI})
	}
	if err := s.as(c).SetBindingEndpoints(c.r.Context(), c.id(), c.r.PathValue("bindingId"), eps, in.Revision); err != nil {
		return bindingRefused(err)
	}
	return nothing()
}

func (s *Server) removeBinding(c *call) (int, any, error) {
	if err := s.as(c).RemoveBinding(c.r.Context(), c.id(), c.r.PathValue("bindingId")); err != nil {
		return failed(err)
	}
	return nothing()
}

type bindingProbeView struct {
	DeploymentID       string `json:"deploymentId"`
	VersionNumber      int    `json:"versionNumber"`
	VersionFingerprint string `json:"versionFingerprint"`
	// State is the binding's recorded state in that delivery, after the probe.
	State     string         `json:"state"`
	Verified  bool           `json:"verified"`
	Endpoints []endpointView `json:"endpoints"`
	// Cause says why the probe did not verify the binding; null when it did.
	Cause *causeView `json:"cause"`
	// DeploymentState is the delivery's job state, which a probe never changes.
	// Attention says that this job still needs a person, whatever the probe saw.
	DeploymentState string     `json:"deploymentState"`
	Attention       *causeView `json:"attention"`
}

func (s *Server) probeBinding(c *call) (int, any, error) {
	ctx := c.r.Context()
	got, err := s.as(c).ProbeBinding(ctx, c.id(), c.r.PathValue("bindingId"))
	if err != nil {
		return bindingRefused(err)
	}
	all, err := store.ListVersions(ctx, s.db(), got.Version.CertificateID) // newest first
	if err != nil {
		return failed(err)
	}
	out := bindingProbeView{DeploymentID: got.Deployment.ID, VersionFingerprint: got.Version.Fingerprint, State: got.Place.State, Verified: got.Verified,
		Endpoints: endpoints(got.Place.BindingID, got.Place.Endpoints, got.Observations, "deploy", &got.Place), DeploymentState: got.Deployment.State}
	if got.Deployment.State == deploy.StateFailed || got.Deployment.State == deploy.StateNeedsAttention {
		out.Attention = newCause(cause.Cause{Code: cause.DeliveryNeedsAttention}, false, "warning")
	}
	if i := slices.IndexFunc(all, func(v store.Version) bool { return v.ID == got.Version.ID }); i >= 0 {
		out.VersionNumber = all[i].Number
	}
	if got.Why.Code != "" {
		out.Cause = newCause(got.Why, false, "warning")
	}
	return ok(out)
}

// binding resolves a binding of the consumer in the path.
func (s *Server) binding(c *call, id string) (store.Binding, error) {
	if !authz.VisibleOwner(c.r.Context(), "") {
		if _, err := c.scope().AuthorizeResources(c.r.Context(), s.db(), authz.Read,
			authz.OwnedResource{Type: "binding", ID: id}); err != nil {
			return store.Binding{}, err
		}
	}
	all, err := store.ListConsumerBindings(c.r.Context(), s.db(), c.id())
	if err != nil {
		return store.Binding{}, err
	}
	for _, b := range all {
		if b.ID == id {
			return b, nil
		}
	}
	return store.Binding{}, store.ErrNotFound
}

// version picks a certificate's version by number, or the newest for 0.
func (s *Server) version(c *call, certificateID string, number int) (store.Version, error) {
	if !authz.VisibleOwner(c.r.Context(), "") {
		if _, err := c.scope().AuthorizeResources(c.r.Context(), s.db(), authz.Read,
			authz.OwnedResource{Type: "certificate", ID: certificateID}); err != nil {
			return store.Version{}, err
		}
	}
	all, err := store.ListVersions(c.r.Context(), s.db(), certificateID) // newest first
	if err != nil {
		return store.Version{}, err
	}
	for _, v := range all {
		if number == 0 || v.Number == number {
			return v, nil
		}
	}
	return store.Version{}, fmt.Errorf("%w: there is no such version", lifecycle.ErrConflict)
}

type bindingRequest struct {
	BindingID     string `json:"bindingId"`
	VersionNumber int    `json:"versionNumber"`
}

type changeView struct {
	What string `json:"what"`
	From string `json:"from"`
	To   string `json:"to"`
}

type previewView struct {
	Coverage     *coverageView `json:"coverage,omitempty"`
	ObjectName   string        `json:"objectName"`
	ObjectExists bool          `json:"objectExists"`
	ObservedAt   *string       `json:"observedAt,omitempty"`
	// Change is what the delivery changes on the asked-for binding; null when
	// that binding already selects the version. Changes lists every place.
	Change  *changeView  `json:"change"`
	Changes []changeView `json:"changes"`
	Notes   []string     `json:"notes"`
	// Approval says whether delivering this is a production action and which
	// approval covers it, or that none does.
	Approval                      needView          `json:"approval"`
	LossyRollbackAcknowledgements map[string]string `json:"lossyRollbackAcknowledgements,omitempty"`
}

func (s *Server) preview(c *call) (int, any, error) {
	var in bindingRequest
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	b, err := s.binding(c, in.BindingID)
	if err != nil {
		return failed(err)
	}
	v, err := s.version(c, b.CertificateID, in.VersionNumber)
	if err != nil {
		return failed(err)
	}
	p, err := s.as(c).Preview(c.r.Context(), c.id(), v.ID)
	if err != nil {
		if errors.Is(err, adapters.ErrPreviewNeedsInspection) {
			return failed(fmt.Errorf("%w: %w", lifecycle.ErrConflict, err))
		}
		// A target that names its own cause also has a sentence for it. The
		// general classes of a remote failure say less than the message.
		if named := (*cause.Coded)(nil); errors.As(err, &named) {
			if e, ok := remote.As(err); ok {
				return http.StatusBadGateway, map[string]any{"error": plainRemote(e), "cause": newCause(cause.Of(err), false, "warning")}, nil
			}
		}
		return failed(err)
	}
	out := previewView{ObjectName: p.Plan.ObjectName, ObjectExists: p.Plan.ObjectExists, Changes: []changeView{}, Notes: list(p.Plan.Changes),
		ObservedAt: stamp(p.ObservedAt), LossyRollbackAcknowledgements: p.LossyRollbackAcknowledgements}
	sc, need, err := s.Service.WhatApproval(c.r.Context(), lifecycle.ApprovalQuestion{Action: approval.ActionDeliver, CertificateID: b.CertificateID, ConsumerID: c.id()})
	if err != nil {
		return failed(err)
	}
	out.Approval = viewNeed(sc, need)
	key := adapters.Binding{Kind: b.Kind, Params: b.Params}.Key()
	i := slices.IndexFunc(p.Plan.Places, func(pl adapters.Place) bool { return pl.Key == key })
	places := p.Plan.Places
	if i >= 0 {
		// A delivery covers every binding of this consumer and certificate, so the
		// preview lists every place it changes: the asked-for binding first.
		places = append([]adapters.Place{places[i]}, slices.Delete(slices.Clone(places), i, i+1)...)
	} else if p.Plan.Held[key] == nil {
		return failed(fmt.Errorf("%w: the plan does not cover this binding", lifecycle.ErrConflict))
	}
	replaced := map[string]bool{}
	for n, place := range places {
		sameSelection := place.Replaces == "" || (!p.ObservedAt.IsZero() && place.Replaces == p.Plan.ObjectName)
		if sameSelection && slices.Contains(place.Current, p.Plan.ObjectName) {
			if n == 0 && i >= 0 {
				out.Notes = append(out.Notes, "This binding already selects the certificate object "+p.Plan.ObjectName+".")
			}
		} else {
			from := place.ReplacesFingerprint
			if place.LossyBaseline != nil {
				from = *place.LossyBaseline
			}
			ch := changeView{What: place.Key, From: from, To: v.Fingerprint}
			out.Changes = append(out.Changes, ch)
			if n == 0 && i >= 0 {
				out.Change = &ch
			}
		}
		if place.Replaces != "" {
			replaced[place.Replaces] = true
		}
	}
	for _, ref := range p.Inventory.Unmanaged {
		if replaced[ref.Object] {
			out.Notes = append(out.Notes, referenceNote(ref))
		}
	}
	// Other selectors and version names can cross team boundaries.
	if c.user.Role == string(authz.Admin) && !approval.IsMCP(c.r.Context()) && p.Inventory.Review != nil {
		bindings, err := store.ListConnectionBindings(c.r.Context(), s.db(), b.ConnectionProfileID)
		if err != nil {
			return failed(err)
		}
		out.Coverage = previewCoverage(p, b, bindings)
	}
	if len(places) > 1 {
		out.Notes = append(out.Notes, fmt.Sprintf("A delivery covers all %d bindings of this certificate on this system, not only this one.", len(places)))
	}
	return ok(out)
}

func (s *Server) deliver(c *call, withVersion bool) (int, any, error) {
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	var in struct {
		bindingRequest
		LossyRollbackAcknowledgements map[string]string         `json:"lossyRollbackAcknowledgements"`
		Review                        *lifecycle.RedeployReview `json:"review"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if withVersion && in.VersionNumber == 0 {
		return failed(fmt.Errorf("%w: versionNumber is required", errBadRequest))
	}
	if !withVersion {
		if in.Review != nil {
			return failed(fmt.Errorf("%w: review requires redeploy", errBadRequest))
		}
		in.VersionNumber = 0
	}
	b, err := s.binding(c, in.BindingID)
	if err != nil {
		return failed(err)
	}
	v, err := s.version(c, b.CertificateID, in.VersionNumber)
	if err != nil {
		return failed(err)
	}
	dep, job, isNew, err := s.as(c).RedeployAcknowledged(c.r.Context(), v.ID, c.id(), key, in.LossyRollbackAcknowledgements, in.Review)
	if err != nil {
		return failed(err)
	}
	return accepted(job, dep.ID, isNew)
}

// importOnly puts a certificate on a consumer without selecting it anywhere.
func (s *Server) importOnly(c *call) (int, any, error) {
	key, err := c.key()
	if err != nil {
		return failed(err)
	}
	var in struct {
		CertificateID string `json:"certificateId"`
		VersionNumber int    `json:"versionNumber"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	v, err := s.version(c, in.CertificateID, in.VersionNumber)
	if err != nil {
		return failed(err)
	}
	dep, job, isNew, err := s.as(c).ImportOnly(c.r.Context(), v.ID, c.id(), key)
	if err != nil {
		return failed(err)
	}
	return accepted(job, dep.ID, isNew)
}

// rollback restores what the newest delivery of the binding's certificate
// replaced.
func (s *Server) rollback(c *call) (int, any, error) {
	var in struct {
		BindingID string `json:"bindingId"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	dep, job, isNew, err := s.as(c).Rollback(c.r.Context(), c.id(), in.BindingID)
	if err != nil {
		return failed(err)
	}
	return accepted(job, dep.ID, isNew)
}

type policyView struct {
	AutoRollback          *bool `json:"autoRollback"`
	RenewalAttempts       int   `json:"renewalAttempts"`
	RenewalSpacingMinutes int   `json:"renewalSpacingMinutes"`
	// DNSFixedDelaySeconds is how long issuance waits for a DNS record it cannot
	// look for. On a change, absent or zero keeps the current value.
	DNSFixedDelaySeconds int  `json:"dnsFixedDelaySeconds"`
	BackupMaxAgeDays     *int `json:"backupMaxAgeDays"`
	ApprovalNoticeDays   *int `json:"approvalNoticeDays"`
	ExpiryAlertDays      *int `json:"expiryAlertDays"`
	// Redelivery and RedeliveryAttempts: absent keeps the current value.
	Redelivery         *bool `json:"redelivery"`
	RedeliveryAttempts *int  `json:"redeliveryAttempts"`
	// ContinueHeld: absent keeps the current value.
	ContinueHeld *bool `json:"continueHeld"`
	// InspectDays: absent keeps the current value, zero turns it off.
	InspectDays *int `json:"inspectDays"`
}

func (s *Server) getPolicy(c *call) (int, any, error) {
	p, err := s.Service.Policy(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(struct {
		policyView
		// RenewalSharePercent has its own route for changes.
		RenewalSharePercent int `json:"renewalSharePercent"`
	}{policyView{&p.AutoRollback, p.RenewalAttempts, int(p.RenewalSpacing / time.Minute), int(p.DNSFixedDelay / time.Second), &p.BackupMaxAgeDays, &p.ApprovalNoticeDays, &p.ExpiryAlertDays, &p.Redelivery, &p.RedeliveryAttempts, &p.ContinueHeld, &p.InspectDays}, p.RenewalShare})
}

func (s *Server) setPolicy(c *call) (int, any, error) {
	var in struct {
		policyView
		// A client may send back what it read. Another value has its own route.
		RenewalSharePercent *int `json:"renewalSharePercent"`
	}
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	if in.AutoRollback == nil {
		return failed(fmt.Errorf("%w: autoRollback is required", lifecycle.ErrInvalid))
	}
	// Check numeric ranges before multiplication so out-of-range integers
	// cannot wrap around to a valid duration.
	if in.RenewalSpacingMinutes < 60 || in.RenewalSpacingMinutes > 30*24*60 {
		return failed(fmt.Errorf("%w: renewalSpacingMinutes must be between 60 and 43200", lifecycle.ErrInvalid))
	}
	if in.DNSFixedDelaySeconds < 0 || in.DNSFixedDelaySeconds > 3600 {
		return failed(fmt.Errorf("%w: dnsFixedDelaySeconds must not be negative or exceed 3600", lifecycle.ErrInvalid))
	}
	if days := in.ApprovalNoticeDays; days != nil && (*days < 1 || *days > 30) {
		return failed(fmt.Errorf("%w: approvalNoticeDays must be between 1 and 30", lifecycle.ErrInvalid))
	}
	if n := in.RedeliveryAttempts; n != nil && *n < 1 {
		return failed(fmt.Errorf("%w: redeliveryAttempts must be between 1 and %d", lifecycle.ErrInvalid, lifecycle.MaxRedeliveryAttempts))
	}
	if days := in.ExpiryAlertDays; days != nil && (*days < 1 || *days > 365) {
		return failed(fmt.Errorf("%w: expiryAlertDays must be between 1 and 365", lifecycle.ErrInvalid))
	}
	// Omitted keeps the setting that is stored when the change is saved.
	err := s.as(c).SetPolicy(c.r.Context(), func(p *store.Policy) error {
		if in.RenewalSharePercent != nil && *in.RenewalSharePercent != p.RenewalShare {
			return fmt.Errorf("%w: renewalSharePercent is changed through /api/v1/policy/renewal-default", lifecycle.ErrInvalid)
		}
		p.AutoRollback, p.RenewalAttempts, p.RenewalSpacing = *in.AutoRollback, in.RenewalAttempts, time.Duration(in.RenewalSpacingMinutes)*time.Minute
		if in.DNSFixedDelaySeconds != 0 {
			p.DNSFixedDelay = time.Duration(in.DNSFixedDelaySeconds) * time.Second
		}
		for value, stored := range map[*int]*int{in.BackupMaxAgeDays: &p.BackupMaxAgeDays, in.ApprovalNoticeDays: &p.ApprovalNoticeDays,
			in.ExpiryAlertDays: &p.ExpiryAlertDays, in.RedeliveryAttempts: &p.RedeliveryAttempts, in.InspectDays: &p.InspectDays} {
			if value != nil {
				*stored = *value
			}
		}
		if in.Redelivery != nil {
			p.Redelivery = *in.Redelivery
		}
		if in.ContinueHeld != nil {
			p.ContinueHeld = *in.ContinueHeld
		}
		return nil
	})
	if err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) deployLatest(c *call) (int, any, error) { return s.deliver(c, false) }
func (s *Server) redeploy(c *call) (int, any, error)     { return s.deliver(c, true) }

// ---- deployments and jobs ----

func (s *Server) listDeployments(c *call) (int, any, error) {
	ctx := c.r.Context()
	sn, err := s.snapshotFrom(ctx, s.db(), store.ListRecordedCertificates)
	if err != nil {
		return failed(err)
	}
	history, err := store.ListDeployments(ctx, s.db(), "")
	if err != nil {
		return failed(err)
	}
	out, err := s.deploymentViews(ctx, sn, history)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"deployments": out})
}

type observationView struct {
	BindingID        string           `json:"bindingId"`
	Host             string           `json:"host"`
	Port             int              `json:"port"`
	SNI              string           `json:"sni"`
	CheckedAt        *string          `json:"checkedAt"`
	ServedLeaf       string           `json:"servedFingerprint"`
	ServedNames      *leafnames.Names `json:"servedNames,omitempty"`
	ServedNotAfter   *string          `json:"servedNotAfter,omitempty"`
	FingerprintMatch bool             `json:"fingerprintMatch"`
	ChainResult      string           `json:"chainResult"`
	NameMatch        bool             `json:"nameMatch"`
	PresentedCerts   int              `json:"presentedCerts"`
	Error            string           `json:"error,omitempty"`
}

func (s *Server) getDeployment(c *call) (int, any, error) {
	ctx := c.r.Context()
	d, err := store.GetDeployment(ctx, s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	cert, consumer, err := s.deliveryOwners(ctx, d)
	if err != nil {
		return failed(err)
	}
	sn := s.newSnapshot(ctx)
	sn.consumers[consumer.ID] = consumer
	if err := sn.addCertificate(ctx, s.db(), cert); err != nil {
		return failed(err)
	}
	places, err := store.ListDeploymentBindings(ctx, s.db(), d.ID)
	if err != nil {
		return failed(err)
	}
	obs, err := store.ListObservations(ctx, s.db(), d.ID)
	if err != nil {
		return failed(err)
	}
	v, err := s.deploymentView(ctx, sn, d, places, obs)
	if err != nil {
		return failed(err)
	}
	history := []observationView{}
	for _, o := range obs {
		history = append(history, observationView{BindingID: o.BindingID, Host: o.Host, Port: o.Port, SNI: o.SNI, CheckedAt: stamp(o.Checked),
			ServedLeaf: o.ServedLeafFP, ServedNames: o.ServedNames, ServedNotAfter: stamp(o.ServedNotAfter), FingerprintMatch: o.FingerprintMatch, ChainResult: o.ChainResult, NameMatch: o.NameMatch,
			PresentedCerts: o.PresentedCerts, Error: o.Error})
	}
	canCheckUpload := false
	if authz.Allow(authz.Role(c.user.Role), authz.Manage) {
		canCheckUpload, err = s.as(c).CheckUploadAvailable(ctx, d.ID)
		if err != nil {
			canCheckUpload = false
			s.Log.Warn("cannot check upload action availability", "deployment", d.ID, "error", err.Error())
		}
	}
	// Retire is offered only where its route (global Manage, no team grant)
	// and the service's action allow it, holds on outbound work included.
	retire := allowed(false, "An administrator can retire a stopped delivery whose places were all removed before it changed anything.")
	stop := allowed(false, "Open the job and ask an administrator to review the next steps.")
	if authz.Allow(authz.Role(c.user.Role), authz.Manage) {
		reason, err := s.Service.DeliveryStopReason(ctx, d)
		if err == nil && reason == "" {
			reason, err = s.workHeld(c, "Stop the delivery")
		}
		if err != nil {
			// A failed preview must leave the history readable and the action unavailable.
			s.Log.Warn("cannot check delivery stop availability", "deployment", d.ID)
			reason = "VERNIMP could not check whether this delivery can be stopped. Review the recorded delivery and its checks before trying again."
		}
		stop = allowed(reason == "", reason)
	}
	available, why := s.Service.DeliveryRetireAvailable(ctx, d)
	manage := authz.Allow(authz.Role(c.user.Role), authz.Manage)
	switch {
	case available && manage:
		held, err := s.workHeld(c, "Retire the delivery")
		if err != nil {
			return failed(err)
		}
		retire = allowed(held == "", held)
	case available && lifecycle.DeliveryFinished(d):
		retire = allowed(false, "Ask an administrator to close this delivery.")
	case lifecycle.DeliveryFinished(d):
		retire = allowed(false, why) // no reason: no job is open
	}
	return ok(struct {
		deploymentView
		Observations []observationView      `json:"observations"`
		Actions      map[string]allowedView `json:"actions"`
	}{v, history, map[string]allowedView{
		"rollback": allowed(authz.Allow(authz.Role(c.user.Role), authz.Rollback) && s.Service.DeploymentRollbackAvailable(ctx, d),
			"An administrator can roll back a completed or stopped delivery while it still holds places it changed."),
		"checkUpload": allowed(canCheckUpload, "An administrator can check the previous selection of a parked upload."),
		"retire":      retire,
		"stop":        stop,
	}})
}

// retireDeployment ends a stopped delivery that has nothing left to do. The
// service decides whether it may: a refusal says why.
func (s *Server) retireDeployment(c *call) (int, any, error) {
	out, err := s.as(c).RetireDelivery(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) stopDeployment(c *call) (int, any, error) {
	out, err := s.as(c).StopDelivery(c.r.Context(), c.id())
	if err != nil {
		if errors.Is(err, lifecycle.ErrConflict) {
			if reason, checkErr := s.workHeld(c, "Stop the delivery"); checkErr == nil && reason != "" {
				return failed(fmt.Errorf("%w: %s", lifecycle.ErrConflict, reason))
			}
		}
		return failed(err)
	}
	return ok(out)
}

func (s *Server) resolveUpload(c *call) (int, any, error) {
	var in lifecycle.UploadResolutionInput
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	out, err := s.as(c).ResolveUpload(c.r.Context(), c.id(), in)
	if err != nil {
		return failed(err)
	}
	return ok(out)
}

func (s *Server) rollbackDeployment(c *call) (int, any, error) {
	var review *lifecycle.RollbackReview
	if c.r.ContentLength != 0 {
		review = new(lifecycle.RollbackReview)
		if err := decode(c, review); err != nil {
			return failed(err)
		}
	}
	dep, j, isNew, err := s.as(c).RollbackDeployment(c.r.Context(), c.id(), review)
	if err != nil {
		return failed(err)
	}
	return accepted(j, dep.ID, isNew)
}

func (s *Server) retryDeployment(c *call) (int, any, error) {
	var in struct {
		RecoveryConnectionID string   `json:"recoveryConnectionId"`
		ReviewedBindings     []string `json:"reviewedBindings"`
	}
	if c.r.ContentLength != 0 {
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
	}
	d, err := store.GetDeployment(c.r.Context(), s.db(), c.id())
	if err != nil {
		return failed(err)
	}
	j, err := s.as(c).Retry(c.r.Context(), d.JobID, lifecycle.RetryOptions{ReviewedBindings: in.ReviewedBindings, RecoveryConnectionID: in.RecoveryConnectionID})
	if err != nil {
		return failed(err)
	}
	return accepted(j, d.ID, false)
}

type jobView struct {
	IssueRecovery string `json:"issueRecovery,omitempty"`
	CanClose      bool   `json:"canClose,omitempty"` // an order that a person can end
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	SubjectType   string `json:"subjectType"`
	SubjectID     string `json:"subjectId"`
	SubjectName   string `json:"subjectName,omitempty"` // searched lists only
	// Result says what an automatic job achieved. Only with finished.
	Result    *jobResult `json:"result,omitempty"`
	State     string     `json:"state"`
	Error     string     `json:"error,omitempty"`
	CreatedAt *string    `json:"createdAt"`
	UpdatedAt *string    `json:"updatedAt"`
	NextRunAt *string    `json:"nextRunAt"`
	// ApprovalID is the approval a production job runs under; empty otherwise.
	ApprovalID string `json:"approvalId"`
	// Cause says why a failed or parked job stopped, in words and evidence.
	Cause            *causeView           `json:"cause"`
	ApprovalQuestion *jobApprovalQuestion `json:"approvalQuestion"`
	// RootTrust says where a stopped change of a trusted root is started again.
	RootTrust *jobRootTrust `json:"rootTrust,omitempty"`
}

type jobRootTrust struct {
	CAProfileID string `json:"caProfileId"`
	CAName      string `json:"caName"`
	Fingerprint string `json:"fingerprint"`
	Computer    string `json:"computer"`
}

type jobApprovalQuestion struct {
	Action        string `json:"action"`
	JobID         string `json:"jobId,omitempty"`
	CertificateID string `json:"certificateId,omitempty"`
}

type stepView struct {
	Name       string  `json:"name"`
	State      string  `json:"state"`
	Outcome    string  `json:"outcome"`
	Error      string  `json:"error,omitempty"`
	Attempts   int     `json:"attempts"`
	IntentAt   *string `json:"intentAt"`
	FinishedAt *string `json:"finishedAt"`
}

func viewJob(j engine.Job) jobView {
	v := jobView{ID: j.ID, Kind: j.Kind, SubjectType: j.SubjectType, SubjectID: j.SubjectID, State: j.State, Error: j.LastError,
		CreatedAt: stamp(j.Created), UpdatedAt: stamp(j.Updated), ApprovalID: j.ApprovalID, Cause: jobCause(j.CauseCode, j.CauseEvidence)}
	if j.State == engine.JobQueued {
		v.NextRunAt = stamp(j.NextRun)
	}
	if j.State == engine.JobNeedsAttention && j.CauseCode == lifecycle.ConditionApproval && j.Kind != workerchan.TrustRootKind {
		v.ApprovalQuestion = &jobApprovalQuestion{Action: "retry", JobID: j.ID}
		if j.SubjectType == "certificate" && j.Params["action"] == "renew" && j.ApprovalID == "" {
			v.ApprovalQuestion = &jobApprovalQuestion{Action: "standing", CertificateID: j.SubjectID}
		}
	}
	return v
}

func (s *Server) jobViews(ctx context.Context, visible []engine.Job) ([]jobView, error) {
	recovery, err := s.Service.IssueRecovery(ctx, visible)
	if err != nil {
		return nil, err
	}
	closable, err := s.Service.ClosableOrders(ctx, visible)
	if err != nil {
		return nil, err
	}
	out := make([]jobView, len(visible))
	for i, j := range visible {
		v := viewJob(j)
		v.CanClose = closable[j.ID]
		if j.Kind == deploy.Kind {
			s.connectionGuidance(ctx, j.SubjectID, v.Cause)
		}
		s.orderGuidance(ctx, j, v.Cause)
		v.IssueRecovery = recovery[j.ID]
		if v.IssueRecovery == "closed" {
			v.ApprovalQuestion = nil
		}
		if j.Kind == workerchan.TrustRootKind && (j.State == engine.JobFailed || j.State == engine.JobNeedsAttention) {
			ca, err := store.GetCAProfile(ctx, s.db(), j.Params["ca_profile"])
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			if err == nil {
				v.RootTrust = &jobRootTrust{CAProfileID: ca.ID, CAName: ca.Name, Fingerprint: j.Params["root"], Computer: j.SubjectID}
			}
		}
		out[i] = v
	}
	return out, nil
}

func (s *Server) listJobs(c *call) (int, any, error) {
	if asked, err := s.askedJobs(c); asked != nil || err != nil {
		return answer(asked, err)
	}
	jobs, err := s.Service.Engine.Jobs(c.r.Context())
	if err != nil {
		return failed(err)
	}
	var allowed []engine.Job
	for _, j := range jobs {
		visible, err := s.visibleTeamResource(c, j.SubjectType, j.SubjectID)
		if err != nil {
			return failed(err)
		}
		if visible {
			allowed = append(allowed, j)
		}
	}
	out, err := s.jobViews(c.r.Context(), allowed)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"jobs": out})
}

func (s *Server) getJob(c *call) (int, any, error) {
	j, err := s.Service.Engine.Job(c.r.Context(), c.id())
	if err != nil {
		return failed(err)
	}
	visible, err := s.visibleTeamResource(c, j.SubjectType, j.SubjectID)
	if err != nil {
		return failed(err)
	}
	if !visible {
		return failed(store.ErrNotFound)
	}
	steps, err := s.Service.Engine.Steps(c.r.Context(), j.ID)
	if err != nil {
		return failed(err)
	}
	out := []stepView{}
	for _, st := range steps {
		out = append(out, stepView{Name: st.Name, State: st.State, Outcome: st.Outcome, Error: st.Error, Attempts: st.Attempts,
			IntentAt: stamp(st.Intent), FinishedAt: stamp(st.Finished)})
	}
	views, err := s.jobViews(c.r.Context(), []engine.Job{j})
	if err != nil {
		return failed(err)
	}
	return ok(struct {
		jobView
		Steps []stepView `json:"steps"`
	}{views[0], out})
}

func (s *Server) retryJob(c *call) (int, any, error) {
	body, err := io.ReadAll(c.r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return failed(err)
		}
		return failed(fmt.Errorf("%w: could not read request body", errBadRequest))
	}
	var options lifecycle.RetryOptions
	if len(body) != 0 {
		var input map[string]string
		if err := json.Unmarshal(body, &input); err != nil || input == nil {
			return failed(fmt.Errorf("%w: not the expected JSON object", errBadRequest))
		}
		if len(input) != 0 {
			intent, decision := input["applyIntent"], input["applyResolution"]
			if intent == "" || decision == "" {
				return failed(fmt.Errorf("%w: a service-apply decision requires nonempty applyIntent and applyResolution", errBadRequest))
			}
			for key := range input {
				if key != "applyIntent" && key != "applyResolution" && key != "reason" {
					return failed(fmt.Errorf("%w: unexpected service-apply field", errBadRequest))
				}
			}
			options.Resolution = &deploy.ApplyResolution{Intent: intent, Decision: decision, Reason: input["reason"]}
		}
	}
	j, err := s.as(c).Retry(c.r.Context(), c.id(), options)
	if err != nil {
		return failed(err)
	}
	return accepted(j, "", false)
}

// ---- alerts and audit ----

type alertPlace struct {
	DeliveryID string            `json:"deliveryId"`
	HostID     string            `json:"hostId,omitempty"`
	Hostname   string            `json:"hostname,omitempty"`
	Kind       string            `json:"kind"`
	Params     map[string]string `json:"params"`
}

type orderAttempt struct {
	ID        string  `json:"id"`
	State     string  `json:"state"`
	NextRunAt *string `json:"nextRunAt,omitempty"`
	Held      bool    `json:"held,omitempty"`
}

type alertView struct {
	ClearToken      string `json:"clearToken,omitempty"`
	Cleared         bool   `json:"cleared,omitempty"`
	ID              string `json:"id"`
	Severity        string `json:"severity"`
	ObjectType      string `json:"objectType"`
	ObjectID        string `json:"objectId"`
	ObjectName      string `json:"objectName"`
	CertificateID   string `json:"certificateId,omitempty"`
	CertificateName string `json:"certificateName,omitempty"`
	// Place is the one service on a host that a failed delivery is about.
	Place        *alertPlace   `json:"place,omitempty"`
	OrderJob     string        `json:"orderJob,omitempty"`
	OrderAttempt *orderAttempt `json:"orderAttempt,omitempty"`
	// ObjectRemoved: the object has no page any more.
	ObjectRemoved bool   `json:"objectRemoved,omitempty"`
	Title         string `json:"title"`
	// NextStep, Page and PageName say what to do and where in the console.
	// Without a page there is nothing left to open.
	NextStep  string `json:"nextStep"`
	Page      string `json:"page"`
	PageName  string `json:"pageName,omitempty"`
	Condition string `json:"condition"`
	State     string `json:"state"`
	Message   string `json:"message"`
	// Cause is the alert in words and evidence; Message stays as it was.
	Cause       *causeView `json:"cause"`
	Occurrences int        `json:"occurrences"`
	OpenedAt    *string    `json:"openedAt"`
	UpdatedAt   *string    `json:"updatedAt"`
	ClosedAt    *string    `json:"closedAt"`
}

// objectNames resolves only the objects referenced by the response.
func (s *Server) objectNames(c *call, ids []string) (map[string]string, error) {
	return s.objectNamesIn(c, s.db(), ids)
}

// namesOfObjects and auditTable have to name the same kinds of objects.
const namesOfObjects = `
		WITH wanted(id) AS (SELECT DISTINCT value FROM json_each(?) WHERE value<>'')
		SELECT id,name,id FROM certificates WHERE id IN wanted UNION ALL
		SELECT id,COALESCE(removed_name,name),'' FROM consumers WHERE id IN wanted UNION ALL
		SELECT id,name,'' FROM ca_profiles WHERE id IN wanted UNION ALL
		SELECT id,name,'' FROM dns_profiles WHERE id IN wanted UNION ALL
		SELECT id,name,'' FROM connection_profiles WHERE id IN wanted UNION ALL
		SELECT id,COALESCE(NULLIF(display_name,''),username),'' FROM users WHERE id IN wanted UNION ALL
		SELECT id,name,'' FROM notification_channels WHERE id IN wanted UNION ALL
		SELECT id,name,'' FROM acmes_profiles WHERE id IN wanted UNION ALL
		SELECT id,name,'' FROM scep_profiles WHERE id IN wanted UNION ALL
		SELECT id,hostname,'' FROM worker_hosts WHERE id IN wanted UNION ALL
		SELECT v.id,t.name || ', version ' || v.version,'' FROM certificate_template_versions v
			JOIN certificate_templates t ON t.id=v.template_id WHERE v.id IN wanted UNION ALL
		SELECT v.id,c.name,c.id FROM versions v JOIN certificates c ON c.id=v.certificate_id WHERE v.id IN wanted UNION ALL
		SELECT d.id,c.name,c.id FROM deployments d JOIN certificates c ON c.id=d.certificate_id WHERE d.id IN wanted UNION ALL
		SELECT j.id,c.name,c.id FROM jobs j LEFT JOIN deployments d ON d.id=j.subject_id
			JOIN certificates c ON c.id=COALESCE(d.certificate_id,j.subject_id) WHERE j.id IN wanted`

func (s *Server) objectNamesIn(c *call, db store.Querier, ids []string) (map[string]string, error) {
	rows, err := db.QueryContext(c.r.Context(), namesOfObjects, store.JSONString(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name, certificate string
		if err := rows.Scan(&id, &name, &certificate); err != nil {
			return nil, err
		}
		out[id] = store.CertificateDisplayName(certificate, name)
	}
	return out, rows.Err()
}

func (s *Server) clearAlerts(c *call) (int, any, error) {
	var input struct {
		Tokens []string `json:"tokens"`
	}
	if err := decode(c, &input); err != nil {
		return failed(err)
	}
	if err := s.as(c).ClearAlerts(c.r.Context(), input.Tokens); err != nil {
		return failed(err)
	}
	return nothing()
}

func (s *Server) listAlerts(c *call) (int, any, error) {
	state := c.r.URL.Query().Get("state")
	if c.r.URL.Query().Has("state") && state != "open" && state != "closed" {
		return failed(fmt.Errorf("%w: state is open or closed", errBadRequest))
	}
	alerts, err := store.ListAlertsByState(c.r.Context(), s.db(), state)
	if err != nil {
		return failed(err)
	}
	out, err := s.alertViews(c, alerts)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"alerts": out})
}

// A retry can be older than every job on the first page. Read just the
// dispatch facts of visible orders, in the same order as Engine.Active.
func (s *Server) alertAttempts(ctx context.Context, alerts []store.Alert) (map[string]*orderAttempt, error) {
	var ids []string
	for _, a := range alerts {
		if a.ObjectType == "certificate" && a.State == "open" && a.Condition == cause.IssuanceFailed {
			ids = append(ids, a.ObjectID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.db().QueryContext(ctx, `SELECT subject_id,id,state,next_run_ms FROM jobs
		WHERE kind='issue' AND subject_type='certificate' AND state IN ('queued','running')
		AND subject_id IN (SELECT value FROM json_each(?))
		ORDER BY (state='running') DESC,priority DESC,rowid`, store.JSONString(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	attempts := map[string]*orderAttempt{}
	for rows.Next() {
		var id string
		var a orderAttempt
		var next int64
		if err := rows.Scan(&id, &a.ID, &a.State, &next); err != nil {
			return nil, err
		}
		if a.State == "queued" {
			a.NextRunAt = stamp(store.T(next))
		}
		if attempts[id] == nil {
			attempts[id] = &a
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if e := s.Service.Engine; len(attempts) > 0 && e != nil && e.CanRun != nil {
		allowed, err := e.CanRun(ctx)
		if err != nil || !allowed {
			for _, a := range attempts {
				a.Held = true
			}
		}
	}
	return attempts, nil
}

// alertViews describes those of the alerts that the caller may see.
func (s *Server) alertViews(c *call, alerts []store.Alert) ([]alertView, error) {
	ids := make([]string, 0, len(alerts))
	approvalCertificates := map[string]string{}
	for _, a := range alerts {
		ids = append(ids, a.ObjectID)
		if a.ObjectType == "approval" {
			grant, err := s.Service.Approvals.Get(c.r.Context(), s.db(), a.ObjectID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			approvalCertificates[a.ObjectID] = grant.CertificateID
			ids = append(ids, grant.CertificateID)
		} else if a.Condition == lifecycle.ConditionApproval {
			certificateID, _ := a.RenewalEvidence["certificateId"].(string)
			ids = append(ids, certificateID)
		}
	}
	names, err := s.objectNames(c, ids)
	if err != nil {
		return nil, err
	}
	cleared, err := store.ClearedAlerts(c.r.Context(), s.db(), c.user.ID)
	if err != nil {
		return nil, err
	}
	if alerts, err = s.visibleAlerts(c, alerts); err != nil {
		return nil, err
	}
	deliveries, err := s.alertDeliveries(c.r.Context(), alerts, s.schedules(c))
	if err != nil {
		return nil, err
	}
	attempts, err := s.alertAttempts(c.r.Context(), alerts)
	if err != nil {
		return nil, err
	}
	out := []alertView{}
	manage := authz.Allow(authz.Role(c.user.Role), authz.Manage)
	for i, a := range alerts {
		cv, severity, words, err := s.describeAlertWith(c.r.Context(), deliveries[i], a, manage)
		if err != nil {
			return nil, err
		}
		place, err := s.alertPlace(c.r.Context(), a, deliveries[i])
		if err != nil {
			return nil, err
		}
		v := alertView{ID: a.ID, Cause: cv, Severity: severity, ObjectType: a.ObjectType, ObjectID: a.ObjectID, ObjectName: words.ObjectName, ObjectRemoved: words.Removed, Place: place,
			Title: words.Title, NextStep: words.NextStep, Page: words.Page, PageName: words.PageName, Condition: a.Condition, State: a.State, Message: a.Message, Occurrences: a.Occurrences,
			OpenedAt: stamp(a.Opened), UpdatedAt: stamp(a.Updated), ClosedAt: stamp(a.Closed)}
		if a.State == "open" {
			if a.Condition == cause.IssuanceFailed && a.ObjectType == "certificate" {
				v.OrderJob, _ = a.RenewalEvidence["orderJob"].(string)
				v.OrderAttempt = attempts[a.ObjectID]
			}
			v.ClearToken = store.AlertRevision(c.user.ID, a)
			v.Cleared = cleared[a.ID] == v.ClearToken
		}
		if a.ObjectType == "certificate" {
			v.CertificateID, v.CertificateName = a.ObjectID, names[a.ObjectID]
		} else if a.ObjectType == "approval" {
			v.CertificateID = approvalCertificates[a.ObjectID]
			v.CertificateName = names[v.CertificateID]
			v.ObjectName = v.CertificateName
		} else if a.Condition == lifecycle.ConditionApproval {
			v.CertificateID, _ = a.RenewalEvidence["certificateId"].(string)
			v.CertificateName = names[v.CertificateID]
		}
		out = append(out, v)
	}
	return out, nil
}

type auditEntry struct {
	Seq        int64          `json:"seq"`
	At         *string        `json:"at"`
	Actor      string         `json:"actor"`
	Action     string         `json:"action"`
	ObjectType string         `json:"objectType"`
	ObjectID   string         `json:"objectId"`
	ObjectName string         `json:"objectName"`
	Outcome    string         `json:"outcome"`
	Detail     map[string]any `json:"detail"`
}

func (s *Server) listAudit(c *call) (int, any, error) {
	if asked, err := s.askedAudit(c); asked != nil || err != nil {
		return answer(asked, err)
	}
	rows, head, err := s.Audit.Recent(c.r.Context(), 200)
	if err != nil {
		return failed(err)
	}
	out, err := s.auditEntries(c, rows)
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"entries": out, "chainHead": head})
}

func (s *Server) auditEntries(c *call, rows []audit.Row) ([]auditEntry, error) {
	ids := make([]string, 0, len(rows)*2)
	for _, r := range rows {
		ids = append(ids, r.Actor, r.ObjectID)
	}
	names, err := s.objectNames(c, ids)
	if err != nil {
		return nil, err
	}
	out := []auditEntry{}
	for _, r := range rows {
		if r.Action == "server_settings.changed" && !authz.Allow(authz.Role(c.user.Role), authz.Manage) {
			// Only administrators read the settings of the server. Others see
			// which ones changed.
			names := func(detail map[string]any, key string) []string {
				values, _ := detail[key].(map[string]any)
				return slices.Sorted(maps.Keys(values))
			}
			detail := map[string]any{"settings": names(r.Detail, "changes")}
			if decision, ok := r.Detail["decision_after_restore"].(map[string]any); ok {
				detail["decision_after_restore"] = map[string]any{"used": names(decision, "used"), "discarded": names(decision, "discarded")}
			}
			r.Detail = detail
		}
		actor := r.Actor
		if n := names[actor]; n != "" {
			actor = n
		}
		name := names[r.ObjectID]
		if name == "" {
			name = r.ObjectID
		}
		out = append(out, auditEntry{Seq: r.Seq, At: stamp(store.T(r.TimeMs)), Actor: actor, Action: r.Action, ObjectType: r.ObjectType,
			ObjectID: r.ObjectID, ObjectName: name, Outcome: r.Outcome, Detail: r.Detail})
	}
	return out, nil
}

func (s *Server) verifyAudit(c *call) (int, any, error) {
	v, err := s.Audit.Verify(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{"ok": v.OK, "rows": v.Rows, "brokenAt": v.BrokenAt, "head": v.Head, "headSeq": v.HeadSeq})
}
