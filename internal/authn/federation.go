package authn

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/clientassert"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/identitysource"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The routes of the sign-in with Microsoft Entra ID.
const (
	SignInRoot         = "/api/v1/auth/entra"
	SignInStartPath    = SignInRoot + "/start"
	SignInCallbackPath = SignInRoot + "/callback"
	// SignInCookie binds a sign-in under way to the browser that started it.
	// It is sent with the provider's cross-site form post, so it is
	// SameSite=None. The __Host- prefix makes browsers require Secure, Path=/
	// and no Domain, so no other host of the domain can plant one.
	SignInCookie = "__Host-vernimp_signin"
	// User sources say how an account signs in.
	SourceLocal, SourceDirectory, SourceLDAP = "local", identitysource.Directory, store.LDAPIdentityTenant
)

// Purposes of a flow.
const (
	PurposeSignIn        = "sign_in"
	PurposeTest          = "test"
	PurposeApproval      = "approval"
	PurposeUpdateInstall = "update_install"
	// PurposeAdministration confirms a change of accounts or of the sign-in.
	PurposeAdministration = "administration"
)

const (
	// SignInFlowLifetime is how long a person has at the provider.
	SignInFlowLifetime = 10 * time.Minute
	// ConfirmationLifetime is how long after signing in again a confirmation is
	// accepted.
	ConfirmationLifetime = 5 * time.Minute
	// testLifetime is how long a successful test allows activation.
	testLifetime = 30 * time.Minute
	// flowMemory keeps a finished or expired flow readable for the dialog that
	// started it.
	flowMemory = 10 * time.Minute
	// maxSignInFlows bounds the sign-ins under way that anyone may start,
	// maxUserFlows the tests and confirmations of one user. Neither drops a
	// flow to make room: a flow is kept for as long as it can be answered.
	maxSignInFlows = 1000
	maxUserFlows   = 50

	// MinSessionMinutes and MaxSessionMinutes bound the lifetime of a session of
	// a directory user.
	MinSessionMinutes, MaxSessionMinutes = 5, 720

	signInObject      = "sign-in"
	signInKeyPurpose  = "sign_in_certificate"
	certificateNotice = 30 * 24 * time.Hour
	certificateAlert  = "sign_in_certificate_expiry"
	signInObjectType  = "sign_in"
	maxRequest        = 64 << 10
)

// Errors of the sign-in configuration and confirmations.
var (
	ErrSignInInvalid  = errors.New("invalid sign-in setting")
	ErrSignInConflict = errors.New("the sign-in configuration does not allow this")
	// ErrBreakGlassOnly refuses a local user who is not a break-glass
	// administrator while the directory sign-in is in force.
	ErrBreakGlassOnly = errors.New("local sign-in is only for the break-glass administrator; use Sign in with Microsoft")
)

func settingInvalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrSignInInvalid}, args...)...)
}

func settingConflict(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrSignInConflict}, args...)...)
}

// Federation is the sign-in with a directory: its configuration, its
// certificate and the flows under way. Sessions come from Service.
type Federation struct {
	Service  *Service
	Keys     *keystore.Keystore
	Provider *entraid.Client
	LDAP     ldap.Client
	// LDAPClient replaces LDAP in tenant mode. It returns the client that may
	// reach only what the directory of this tenant may reach; an empty tenant is
	// the installation's directory.
	LDAPClient func(ctx context.Context, tenant string) (ldap.Client, error)
	// Tenant admits an open tenant until release. It returns false for one that
	// is not open and catches up in ReconcileTenantUsers before it serves.
	Tenant func(ctx context.Context, id string) (cell TenantDatabase, release func(), open bool, err error)
	// RedirectURI is where the provider sends the browser back to, empty when
	// the server does not know an address of its own.
	RedirectURI string
}

func (f *Federation) db() *sql.DB { return f.Service.DB.SQL() }

// Settings is the configuration, with the defaults before there is one.
func (f *Federation) Settings(ctx context.Context) (store.SignInSettings, error) {
	return signInSettings(ctx, f.db())
}

func signInSettings(ctx context.Context, q store.Querier) (store.SignInSettings, error) {
	s, err := store.GetSignInSettings(ctx, q)
	if errors.Is(err, store.ErrNotFound) {
		return store.SignInSettings{Protocol: store.SignInProtocolOIDC, LocalSignIn: store.LocalSignInBreakGlass, SessionMinutes: store.DefaultSessionMinutes}, nil
	}
	return s, err
}

// localRestricted reports whether only break-glass administrators may sign in
// with a password.
func localRestricted(s store.SignInSettings) bool {
	return s.Active && s.LocalSignIn == store.LocalSignInBreakGlass
}

// Configure stores the tenant and application, who may still sign in with a
// password (empty keeps the setting) and how long a directory session lasts
// (zero keeps it). Changing the tenant, application or role sources ends
// Microsoft sign-in until it has been tested and activated again.
func (f *Federation) Configure(ctx context.Context, actor, tenant, client, localSignIn string, sessionMinutes int, roles *store.EntraRoles, opts EntraOptions) error {
	roles, err := normalizeEntraRoles(roles)
	if err != nil {
		return err
	}
	return f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := legacySettingsWrite(ctx, tx); err != nil {
			return err
		}
		previousLabel := s.LoginLabel
		changed, err := f.applySettings(&s, tenant, client, localSignIn, sessionMinutes, roles, opts)
		if err != nil {
			return err
		}
		if changed {
			if err := store.DeleteDirectorySessions(ctx, tx); err != nil {
				return err
			}
			if err := store.RevokeDirectoryMCPTokens(ctx, tx, f.Service.Clock.Now()); err != nil {
				return err
			}
		}
		if err := f.restrict(ctx, tx, s); err != nil {
			return err
		}
		s.Updated = f.Service.Clock.Now()
		if err := store.PutSignInSettings(ctx, tx, s); err != nil {
			return err
		}
		detail := map[string]any{
			"tenantId": s.TenantID, "protocol": s.Protocol, "localSignIn": s.LocalSignIn,
			"directorySessionMinutes": s.SessionMinutes, "roleSources": EntraRolePolicy(s),
			"active": s.Active, "loginLabelChanged": previousLabel != s.LoginLabel,
		}
		if s.Protocol == store.SignInProtocolSAML {
			certs, err := pki.ParseCertificatesPEM([]byte(s.SAMLSigningCertificate))
			if err != nil || len(certs) != 1 {
				return settingInvalid("expected one public SAML signing certificate")
			}
			detail["samlEntityId"] = s.SAMLEntityID
			detail["samlSigningSHA256"] = pki.Fingerprint(certs[0])
		} else {
			detail["clientId"] = s.ClientID
		}
		return f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "sign_in.configured", ObjectType: signInObjectType, ObjectID: signInObject, Detail: detail})
	})
}

// CheckConfigure says why Configure would refuse.
func (f *Federation) CheckConfigure(ctx context.Context, tenant, client, localSignIn string, sessionMinutes int, roles *store.EntraRoles, opts EntraOptions) error {
	roles, err := normalizeEntraRoles(roles)
	if err != nil {
		return err
	}
	s, err := signInSettings(ctx, f.db())
	if err != nil {
		return err
	}
	if _, err = f.applySettings(&s, tenant, client, localSignIn, sessionMinutes, roles, opts); err != nil {
		return err
	}
	if !localRestricted(s) {
		return nil
	}
	return fallback(ctx, f.db())
}

// settingValues checks what was entered and brings the identifiers into one form.
func settingValues(tenant, client, localSignIn string, sessionMinutes int, protocol string) (string, string, error) {
	tenant, client = strings.ToLower(strings.TrimSpace(tenant)), strings.ToLower(strings.TrimSpace(client))
	if protocol == store.SignInProtocolSAML && !entraid.ValidID(tenant) {
		return "", "", settingInvalid("enter the directory (tenant) ID of the SAML application")
	}
	if protocol == store.SignInProtocolOIDC && (!entraid.ValidID(tenant) || !entraid.ValidID(client)) {
		return "", "", settingInvalid("the directory (tenant) ID and the application (client) ID are GUIDs, as the app registration shows them")
	}
	if localSignIn != "" && localSignIn != store.LocalSignInAll && localSignIn != store.LocalSignInBreakGlass {
		return "", "", settingInvalid("localSignIn is %q or %q", store.LocalSignInAll, store.LocalSignInBreakGlass)
	}
	if sessionMinutes != 0 && (sessionMinutes < MinSessionMinutes || sessionMinutes > MaxSessionMinutes) {
		return "", "", settingInvalid("directorySessionMinutes is between %d and %d", MinSessionMinutes, MaxSessionMinutes)
	}
	return tenant, client, nil
}

// configured puts the entered values into s and reports whether the sign-in
// has to be tested and activated again.
func configured(s *store.SignInSettings, tenant, client, localSignIn string, sessionMinutes int, roles *store.EntraRoles, changed bool) bool {
	previous := EntraRolePolicy(*s)
	changed = changed || s.TenantID != tenant || s.ClientID != client
	s.TenantID, s.ClientID = tenant, client
	if roles != nil {
		changed = changed || !sameEntraAccess(previous, *roles)
		s.Roles = roles
	}
	if localSignIn != "" {
		s.LocalSignIn = localSignIn
	}
	if sessionMinutes != 0 {
		s.SessionMinutes = sessionMinutes
	}
	if changed {
		s.Version++
		s.Active = false
		s.ClearSignInTest()
	}
	return changed
}

// Labels, ordering and mappings saved for later do not affect sign-in. Compare
// the enabled sources and their assignments by the unique normalized group ID.
func sameEntraAccess(a, b store.EntraRoles) bool {
	if a.AppRoles != b.AppRoles || a.GroupMapping != b.GroupMapping {
		return false
	}
	if !a.GroupMapping {
		return true
	}
	assignments := func(policy store.EntraRoles) map[string]string {
		roles := make(map[string]string, len(policy.Groups))
		for _, group := range policy.Groups {
			roles[group.Group] = group.Role
		}
		return roles
	}
	return maps.Equal(assignments(a), assignments(b))
}

// EntraRolePolicy preserves the original app-role behavior for existing settings.
func EntraRolePolicy(s store.SignInSettings) store.EntraRoles {
	if s.Roles == nil {
		return store.EntraRoles{AppRoles: true, Groups: []store.GroupRole{}}
	}
	return *s.Roles
}

func normalizeEntraRoles(in *store.EntraRoles) (*store.EntraRoles, error) {
	if in == nil {
		return nil, nil
	}
	if !in.AppRoles && !in.GroupMapping {
		return nil, settingInvalid("enable app roles or group mapping for Microsoft sign-in")
	}
	if in.GroupMapping && len(in.Groups) == 0 {
		return nil, settingInvalid("add at least one Microsoft group mapping")
	}
	if err := directory.Validate(in.Groups); err != nil {
		return nil, settingInvalid("%s", err)
	}
	out := *in
	out.Groups = append([]store.GroupRole{}, in.Groups...)
	seen := map[string]bool{}
	for i, group := range out.Groups {
		group.Group = strings.ToLower(strings.TrimSpace(group.Group))
		group.DisplayName = strings.TrimSpace(group.DisplayName)
		if group.Target != "" {
			return nil, settingInvalid("Microsoft group mapping %d cannot name a tenant", i+1)
		}
		if !entraid.ValidID(group.Group) || seen[group.Group] {
			return nil, settingInvalid("Microsoft group mapping %d needs a unique group object ID", i+1)
		}
		seen[group.Group] = true
		out.Groups[i] = group
	}
	return &out, nil
}

// fallback keeps a way in without the provider.
func fallback(ctx context.Context, q store.Querier) error {
	n, err := recoveryCount(ctx, q)
	if err != nil {
		return err
	}
	if n == 0 {
		return settingConflict("there is no local administrator to fall back on; create one first")
	}
	return nil
}

// restrict ends the sessions of local users who may no longer sign in, and
// keeps a way in without the provider.
func (f *Federation) restrict(ctx context.Context, tx *sql.Tx, s store.SignInSettings) error {
	if !localRestricted(s) {
		return nil
	}
	if err := fallback(ctx, tx); err != nil {
		return err
	}
	target, err := store.AccessTarget(ctx, tx)
	if err != nil {
		return err
	}
	if target != "" {
		return store.RestrictToPlatformAdmins(ctx, tx, f.Service.Clock.Now())
	}
	if err := store.DeleteRestrictedSessions(ctx, tx); err != nil {
		return err
	}
	return store.RevokeRestrictedMCPTokens(ctx, tx, f.Service.Clock.Now())
}

// Deactivate ends the sign-in with the directory and every session it made.
func (f *Federation) Deactivate(ctx context.Context, actor string) error {
	return f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if err := mayDeactivate(s); err != nil {
			return err
		}
		s.Version++
		s.Active, s.Updated = false, f.Service.Clock.Now()
		s.ClearSignInTest()
		if err := store.PutSignInSettings(ctx, tx, s); err != nil {
			return err
		}
		if err := store.DeleteDirectorySessions(ctx, tx); err != nil {
			return err
		}
		if err := store.RevokeDirectoryMCPTokens(ctx, tx, f.Service.Clock.Now()); err != nil {
			return err
		}
		return f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "sign_in.deactivated", ObjectType: signInObjectType, ObjectID: signInObject})
	})
}

// CheckDeactivate says why Deactivate would refuse.
func (f *Federation) CheckDeactivate(ctx context.Context) error {
	s, err := f.Settings(ctx)
	if err != nil {
		return err
	}
	return mayDeactivate(s)
}

func mayDeactivate(s store.SignInSettings) error {
	if !s.Active {
		return settingConflict("signing in with Microsoft is not active")
	}
	return nil
}

// ---- the client certificate ----

// CheckPrepare says why Prepare would refuse.
func (f *Federation) CheckPrepare(ctx context.Context) error {
	s, err := f.Settings(ctx)
	if err != nil {
		return err
	}
	return mayPrepare(s)
}

func mayPrepare(s store.SignInSettings) error {
	if s.Protocol == store.SignInProtocolSAML {
		return settingConflict("SAML uses the public signing certificate from Microsoft Entra")
	}
	if s.TenantID == "" {
		return settingConflict("enter the directory (tenant) ID and the application (client) ID first")
	}
	if s.PendingSecretID != "" {
		return settingConflict("a certificate is already prepared; activate it or discard it first")
	}
	return nil
}

// Prepare generates the next client certificate. Its key is sealed in the
// database and never leaves the server.
func (f *Federation) Prepare(ctx context.Context, actor string) error {
	certificate, key, err := clientassert.NewCertificate("VERNIMP sign-in assertion", f.Service.Clock.Now())
	if err != nil {
		return err
	}
	return f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if err := mayPrepare(s); err != nil {
			return err
		}
		if s.PendingSecretID, err = f.Keys.Put(ctx, tx, signInObject, signInKeyPurpose, key); err != nil {
			return err
		}
		s.PendingCertificatePEM, s.Updated = certificate, f.Service.Clock.Now()
		if err := store.PutSignInSettings(ctx, tx, s); err != nil {
			return err
		}
		return f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "sign_in.credential_prepared", ObjectType: signInObjectType, ObjectID: signInObject})
	})
}

// Discard drops the prepared certificate and its key.
func (f *Federation) Discard(ctx context.Context, actor string) error {
	return f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if s.Protocol == store.SignInProtocolSAML {
			return settingConflict("switch to OpenID Connect to manage its prepared certificate")
		}
		if s.PendingSecretID == "" {
			return store.ErrNotFound
		}
		if err := store.DeleteSecret(ctx, tx, s.PendingSecretID); err != nil {
			return err
		}
		if s.TestedSecretID == s.PendingSecretID {
			s.ClearSignInTest()
		}
		s.PendingSecretID, s.PendingCertificatePEM, s.Updated = "", "", f.Service.Clock.Now()
		if err := store.PutSignInSettings(ctx, tx, s); err != nil {
			return err
		}
		return f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "sign_in.credential_discarded", ObjectType: signInObjectType, ObjectID: signInObject})
	})
}

// candidate is the certificate a test sign-in uses and activation takes over:
// the prepared one when there is one.
func candidate(s store.SignInSettings) (secretID, certificate string) {
	if s.Protocol != store.SignInProtocolSAML && s.PendingSecretID != "" {
		return s.PendingSecretID, s.PendingCertificatePEM
	}
	return activeCredential(s)
}

// LastTest returns the administrator test for this certificate and redirect.
// Changing public_url need not change the stored sign-in configuration.
func (f *Federation) LastTest(s store.SignInSettings) time.Time {
	id, _ := candidate(s)
	if id == "" || s.TestedSecretID != id || f.RedirectURI == "" || s.TestedRedirectURI != f.RedirectURI || !entraid.ValidID(s.TestedSubject) {
		return time.Time{}
	}
	return s.Tested
}

// Tested reports whether a test sign-in allows activation now.
func (f *Federation) Tested(s store.SignInSettings) bool {
	return f.checkTest(s) == nil
}

func (f *Federation) checkTest(s store.SignInSettings) error {
	tested := f.LastTest(s)
	now := f.Service.Clock.Now()
	if age := now.Sub(tested); tested.IsZero() || age < 0 || age > testLifetime {
		return settingConflict("test the sign-in with an administrator account first; a test counts for 30 minutes")
	}
	// A certificate can expire between a successful test and activation.
	_, certificate := candidate(s)
	expires, err := clientassert.NotAfter(certificate)
	if err != nil || !now.Before(expires) {
		return settingConflict("%s", entraid.Message(entraid.CredentialUnusable))
	}
	return nil
}

// CheckActivate says why Activate would refuse.
func (f *Federation) CheckActivate(ctx context.Context) error {
	s, err := f.Settings(ctx)
	if err != nil {
		return err
	}
	return f.mayActivate(ctx, f.db(), s)
}

func (f *Federation) mayActivate(ctx context.Context, q store.Querier, s store.SignInSettings) error {
	if err := f.checkTest(s); err != nil {
		return err
	}
	return fallback(ctx, q)
}

// Activate puts the tested certificate and the directory sign-in into force.
func (f *Federation) Activate(ctx context.Context, actor string) error {
	err := f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if err := f.mayActivate(ctx, tx, s); err != nil {
			return err
		}
		if s.Protocol != store.SignInProtocolSAML && s.PendingSecretID != "" {
			if s.SecretID != "" {
				if err := store.DeleteSecret(ctx, tx, s.SecretID); err != nil {
					return err
				}
			}
			s.SecretID, s.CertificatePEM = s.PendingSecretID, s.PendingCertificatePEM
			s.PendingSecretID, s.PendingCertificatePEM = "", ""
		}
		s.Active = true
		s.Updated = f.Service.Clock.Now()
		if err := f.restrict(ctx, tx, s); err != nil {
			return err
		}
		if err := store.PutSignInSettings(ctx, tx, s); err != nil {
			return err
		}
		return f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "sign_in.credential_activated", ObjectType: signInObjectType, ObjectID: signInObject,
			Detail: map[string]any{"localSignIn": s.LocalSignIn}})
	})
	if err != nil {
		return err
	}
	return f.CheckCertificate(ctx)
}

// CheckCertificate raises an alert when the active certificate expires within
// 30 days, and closes it otherwise.
func (f *Federation) CheckCertificate(ctx context.Context) error {
	s, err := f.Settings(ctx)
	if err != nil {
		return err
	}
	aud := f.Service.Audit
	if !s.Active {
		return aud.CloseAlert(ctx, f.db(), signInObjectType, signInObject, certificateAlert)
	}
	_, active := activeCredential(s)
	expires, err := clientassert.NotAfter(active)
	if s.Protocol == store.SignInProtocolSAML && (err != nil || expires.Sub(f.Service.Clock.Now()) < certificateNotice) {
		return aud.RaiseAlert(ctx, f.db(), signInObjectType, signInObject, certificateAlert, "Check the Entra SAML signing certificate. Save the replacement in Sign-in settings, test it with an administrator and activate it.")
	}
	switch {
	case err != nil:
		return aud.RaiseAlert(ctx, f.db(), signInObjectType, signInObject, certificateAlert, "The certificate of the sign-in with Microsoft cannot be read; prepare, register and activate a new one.")
	case expires.Sub(f.Service.Clock.Now()) < certificateNotice:
		return aud.RaiseAlert(ctx, f.db(), signInObjectType, signInObject, certificateAlert,
			"The certificate of the sign-in with Microsoft expires on "+expires.UTC().Format(time.RFC3339)+"; prepare a new one, register it on the app registration, test and activate it.")
	}
	return aud.CloseAlert(ctx, f.db(), signInObjectType, signInObject, certificateAlert)
}

// ---- flows ----

// Departure is a browser about to be sent to the provider. Cookie goes into the
// pre-session cookie only.
type Departure struct {
	FlowID, URL, Cookie string
}

func random() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// derive computes a value of one flow from its cookie, so that neither the
// nonce nor the PKCE verifier is ever stored.
func derive(cookie, label string) string {
	return base64.RawURLEncoding.EncodeToString(deriveBytes(cookie, label))
}

func deriveBytes(cookie, label string) []byte {
	m := hmac.New(sha256.New, []byte(cookie))
	m.Write([]byte("vernimp-signin-" + label))
	return m.Sum(nil)
}

// depart stores a flow and says where the browser goes.
func (f *Federation) depart(ctx context.Context, s store.SignInSettings, flow store.SignInFlow) (Departure, error) {
	return f.departWithSAMLPolicy(ctx, s, flow, "")
}

func (f *Federation) departWithSAMLPolicy(ctx context.Context, s store.SignInSettings, flow store.SignInFlow, splitInstance string) (Departure, error) {
	return f.departWith(ctx, s, flow, splitInstance, false)
}

// converted binds the flow to the converted-profile callback only: neither
// Complete nor the split SAML verifiers accept its browser binding.
func (f *Federation) departWith(ctx context.Context, s store.SignInSettings, flow store.SignInFlow, splitInstance string, converted bool) (Departure, error) {
	var out Departure
	// A converted flow is a sign-in without a session, or a confirmation of
	// the session that asked for it.
	bound := flow.UserID != "" && flow.SessionHash != ""
	if converted && (splitInstance != "" || bound != confirms(flow.Purpose) ||
		!bound && (flow.Purpose != PurposeSignIn || flow.UserID != "" || flow.SessionHash != "")) {
		return out, store.ErrConflict
	}
	if f.RedirectURI == "" {
		return out, entraid.Refuse(entraid.NotConfigured)
	}
	if s.Protocol == store.SignInProtocolSAML {
		flow.CredentialID, _ = activeCredential(s)
	} else if err := f.Provider.Reach(ctx, s.TenantID); err != nil {
		return out, err
	}
	cookie, err := random()
	if err != nil {
		return out, err
	}
	state, err := random()
	if err != nil {
		return out, err
	}
	now := f.Service.Clock.Now()
	flow.ID = store.NewID("sfl")
	flow.StateHash, flow.BindingHash = digest(state), digest(cookie)
	flow.ConfigVersion, flow.State = s.Version, store.FlowPending
	flow.Created, flow.Expires = now, now.Add(SignInFlowLifetime)
	var address string
	if s.Protocol == store.SignInProtocolSAML {
		request, fresh := "_"+derive(cookie, "saml"), freshSAML(flow.Purpose)
		if splitInstance != "" {
			request, fresh = splitRequestID(cookie, state, splitInstance), true
			flow.BindingHash = splitBrowserBinding(cookie, state, splitInstance)
		}
		address, err = f.saml(s).Start(request, state, fresh)
	} else {
		challenge := sha256.Sum256([]byte(derive(cookie, "pkce")))
		address, err = f.Provider.AuthorizeURL(entraid.Authorize{
			Tenant: s.TenantID, ClientID: s.ClientID, RedirectURI: f.RedirectURI,
			State: state, Nonce: derive(cookie, "nonce"), Challenge: base64.RawURLEncoding.EncodeToString(challenge[:]),
			Fresh:  confirms(flow.Purpose),
			Choose: flow.Purpose == PurposeTest,
		})
	}
	if err != nil {
		return out, err
	}
	if converted {
		flow.BindingHash = convertedBinding(cookie, state)
	}
	err = f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		if splitInstance != "" && !splitDepartureReady(ctx, tx, s, splitInstance) {
			return store.ErrConflict
		}
		if converted && !convertedDepartureReady(ctx, tx, s) {
			return store.ErrConflict
		}
		if err := store.PruneSignInFlows(ctx, tx, now.Add(-flowMemory)); err != nil {
			return err
		}
		full, err := flowsFull(ctx, tx, flow.UserID)
		if err != nil {
			return err
		}
		if full {
			// Flows that can no longer be answered give way, and nothing else.
			if err := store.PruneSignInFlows(ctx, tx, now); err != nil {
				return err
			}
			if full, err = flowsFull(ctx, tx, flow.UserID); err != nil {
				return err
			}
			if full {
				return entraid.Refuse(entraid.Busy)
			}
		}
		// A switch may have committed while the provider was being reached.
		if flow.SessionHash != "" {
			target, err := sessionTargetFor(ctx, tx, converted)
			if err != nil {
				return err
			}
			if target != "" {
				id, err := f.Service.tenantIdentity(ctx, tx, flow.SessionHash)
				if err != nil || !converted && !id.Projected || id.user.ID != flow.UserID {
					return entraid.Refuse(entraid.Expired)
				}
			}
		}
		return store.CreateSignInFlow(ctx, tx, flow)
	})
	if err != nil {
		return out, err
	}
	return Departure{FlowID: flow.ID, URL: address, Cookie: cookie}, nil
}

// flowsFull reports whether no further flow may be started: by anyone without a
// session when userID is empty, by that user otherwise. What strangers start
// does not stand in the way of an administrator's confirmation.
func flowsFull(ctx context.Context, q store.Querier, userID string) (bool, error) {
	if userID == "" {
		n, err := store.CountAnonymousSignInFlows(ctx, q)
		return n >= maxSignInFlows, err
	}
	n, err := store.CountUserSignInFlows(ctx, q, userID)
	return n >= maxUserFlows, err
}

// confirms reports whether a flow of this purpose confirms an action, which
// takes a fresh sign-in.
func confirms(purpose string) bool {
	return purpose == PurposeApproval || purpose == PurposeUpdateInstall || purpose == PurposeAdministration
}

// StartSignIn begins the sign-in of a person with no session.
func (f *Federation) StartSignIn(ctx context.Context) (Departure, error) {
	s, err := f.Settings(ctx)
	if err != nil {
		return Departure{}, err
	}
	if !s.Active {
		return Departure{}, entraid.Refuse(entraid.NotConfigured)
	}
	return f.depart(ctx, s, store.SignInFlow{Purpose: PurposeSignIn, CredentialID: s.SecretID})
}

// StartTest begins an administrator's test sign-in with the certificate that
// activation would take over.
func (f *Federation) StartTest(ctx context.Context, actor store.User, sessionToken string) (Departure, error) {
	s, err := f.Settings(ctx)
	if err != nil {
		return Departure{}, err
	}
	secret, _ := candidate(s)
	if s.TenantID == "" || secret == "" {
		return Departure{}, settingConflict("enter the tenant and application and prepare a certificate first")
	}
	return f.depart(ctx, s, store.SignInFlow{Purpose: PurposeTest, CredentialID: secret, UserID: actor.ID, SessionHash: digest(sessionToken)})
}

// requestDigest identifies exactly the request a confirmation is for.
func requestDigest(request any) (string, string, error) {
	data, err := json.Marshal(request)
	if err != nil {
		return "", "", err
	}
	if len(data) > maxRequest {
		return "", "", settingInvalid("the request is too large")
	}
	return string(data), digest(string(data)), nil
}

// StartConfirmation begins signing in again to confirm one request. The request
// must be a value whose JSON form is the same for the same request.
func (f *Federation) StartConfirmation(ctx context.Context, purpose string, user store.User, sessionToken string, request any) (Departure, error) {
	if UserSource(user) != SourceDirectory {
		return Departure{}, settingConflict("this user confirms with a password")
	}
	s, err := f.Settings(ctx)
	if err != nil {
		return Departure{}, err
	}
	if !s.Active {
		return Departure{}, entraid.Refuse(entraid.NotConfigured)
	}
	text, hash, err := requestDigest(request)
	if err != nil {
		return Departure{}, err
	}
	return f.depart(ctx, s, store.SignInFlow{Purpose: purpose, CredentialID: s.SecretID, UserID: user.ID, SessionHash: digest(sessionToken),
		Request: text, RequestHash: hash})
}

// Confirm spends a confirmation on the request it was given for: once, within
// five minutes of the sign-in, by the same session.
func (f *Federation) Confirm(ctx context.Context, purpose, flowID string, user store.User, sessionToken string, request any, source string) error {
	_, hash, err := requestDigest(request)
	if err != nil {
		return err
	}
	ok := false
	err = f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		ok, err = store.UseSignInFlow(ctx, tx, flowID, purpose, user.ID, digest(sessionToken), hash, f.Service.Clock.Now().Add(-ConfirmationLifetime))
		if err != nil || !ok {
			return err
		}
		return f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: user.ID, Action: "session.reauthenticate", ObjectType: "user", ObjectID: user.ID,
			Detail: map[string]any{"method": SourceDirectory, "for": purpose, "source": source}})
	})
	if err != nil || ok {
		return err
	}
	if err := f.Service.Audit.Aggregate(ctx, audit.Event{Actor: user.ID, Action: "session.reauthenticate", Outcome: audit.OutcomeDenied,
		Detail: map[string]any{"method": SourceDirectory, "reason": entraid.ConfirmationUnknown, "source": source}}); err != nil {
		return err
	}
	return entraid.Refuse(entraid.ConfirmationUnknown)
}

// FlowStatus is what the dialog that started a flow may know of it.
type FlowStatus struct {
	ID, Purpose string
	// Status is pending, confirmed, failed, used or expired.
	Status, Problem string
	Request, Result string
	ConfirmedUntil  time.Time
}

// Flow reads a flow of the caller's session.
func (f *Federation) Flow(ctx context.Context, id string, user store.User, sessionToken string) (FlowStatus, error) {
	flow, err := store.GetSignInFlow(ctx, f.db(), id)
	if err != nil {
		return FlowStatus{}, err
	}
	if flow.UserID == "" || flow.UserID != user.ID || !hmac.Equal([]byte(flow.SessionHash), []byte(digest(sessionToken))) {
		return FlowStatus{}, store.ErrNotFound
	}
	out := FlowStatus{ID: flow.ID, Purpose: flow.Purpose, Status: flow.State, Problem: flow.Problem, Request: flow.Request, Result: flow.Result}
	now := f.Service.Clock.Now()
	switch flow.State {
	case store.FlowPending, store.FlowExchanging:
		out.Status = store.FlowPending
		if !now.Before(flow.Expires) {
			out.Status, out.Problem = "expired", entraid.Expired
		}
	case store.FlowConfirmed:
		if flow.Purpose != PurposeTest {
			out.ConfirmedUntil = flow.AuthTime.Add(ConfirmationLifetime)
			if now.After(out.ConfirmedUntil) {
				out.Status, out.Problem = "expired", entraid.Expired
			}
		}
	}
	return out, nil
}

// Callback is the form the provider has the browser post.
type Callback struct {
	SAMLResponse        string
	State, Cookie, Code string
	Error, Description  string
	Source              string
}

// Arrival is how a callback ended.
type Arrival struct {
	Purpose, FlowID string
	// Problem is empty on success.
	Problem string
	// RefusalMessage is prepared-mode guidance, not a new public options code.
	RefusalMessage string
	// Session is the new session of a successful sign-in.
	Session *Session
}

// Complete finishes a flow. Refusals are in the Arrival; the error is for
// failures of this server.
func (f *Federation) Complete(ctx context.Context, in Callback) (Arrival, error) {
	var out Arrival
	if in.State == "" || len(in.State) > 128 || in.Cookie == "" || len(in.Cookie) > 128 {
		return f.refuseUnknown(ctx, in)
	}
	flow, err := store.GetSignInFlowByState(ctx, f.db(), digest(in.State))
	if errors.Is(err, store.ErrNotFound) {
		return f.refuseUnknown(ctx, in)
	}
	if err != nil {
		return out, err
	}
	// The browser is checked before the flow is claimed: someone who has only
	// seen the state cannot spend it.
	if subtle.ConstantTimeCompare([]byte(flow.BindingHash), []byte(digest(in.Cookie))) != 1 {
		return f.refuseUnknown(ctx, in)
	}
	// Both protocols use this callback. A reply for the other protocol
	// cannot finish the waiting browser's sign-in or consume its flow.
	if strings.HasPrefix(flow.CredentialID, "saml:") != (in.SAMLResponse != "") {
		return f.refuseUnknown(ctx, in)
	}
	claimed, err := store.ClaimSignInFlow(ctx, f.db(), flow.ID, f.Service.Clock.Now())
	if err != nil {
		return out, err
	}
	if !claimed {
		return f.refuseUnknown(ctx, in)
	}
	out.Purpose, out.FlowID = flow.Purpose, flow.ID
	err = f.complete(ctx, flow, in, &out)
	return f.finish(ctx, flow, in, out, err)
}

// finish records how a claimed flow ended. A refusal is in the Arrival and
// audited; the error is for failures of this server.
func (f *Federation) finish(ctx context.Context, flow store.SignInFlow, in Callback, out Arrival, err error) (Arrival, error) {
	if err == nil {
		return out, nil
	}
	if errors.Is(err, ErrIncompleteGroups) {
		out.RefusalMessage = ErrIncompleteGroups.Error()
		if _, known := ProblemCode(err); !known {
			err = entraid.Refuse(entraid.GroupOverage)
		}
	}
	var problem *entraid.Problem
	failure := entraid.Internal
	if errors.As(err, &problem) {
		failure = problem.Code
	}
	out.Problem, out.Session = failure, nil
	if ferr := store.FinishSignInFlow(ctx, f.db(), flow.ID, store.FlowFailed, failure, time.Time{}); ferr != nil {
		return out, ferr
	}
	if problem == nil {
		return out, err
	}
	detail := map[string]any{"method": SourceDirectory, "for": flow.Purpose, "reason": failure, "source": in.Source}
	for k, v := range problem.Detail {
		detail[k] = v
	}
	event := audit.Event{Actor: actorOf(flow), Action: action(flow.Purpose), Outcome: audit.OutcomeDenied, Detail: detail}
	// Anyone can post an error or a made-up code, so those are folded together.
	// What is refused about an answer of the directory keeps its own row, with
	// its cause.
	if in.Error != "" || failure == entraid.CodeRefused {
		return out, f.Service.Audit.Aggregate(ctx, event)
	}
	return out, f.Service.Audit.Append(ctx, event)
}

func actorOf(flow store.SignInFlow) string {
	if flow.UserID != "" {
		return flow.UserID
	}
	return "anonymous"
}

func action(purpose string) string {
	switch purpose {
	case PurposeTest:
		return "sign_in.tested"
	case PurposeApproval, PurposeUpdateInstall, PurposeAdministration:
		return "session.reauthenticate"
	}
	return "session.sign_in"
}

func (f *Federation) refuseUnknown(ctx context.Context, in Callback) (Arrival, error) {
	return Arrival{Problem: entraid.Expired}, f.Service.Audit.Aggregate(ctx, audit.Event{Actor: "anonymous", Action: "session.sign_in", Outcome: audit.OutcomeDenied,
		Detail: map[string]any{"method": SourceDirectory, "reason": entraid.Expired, "source": in.Source}})
}

// refusal reads the error the provider sent instead of a code. Only its code
// and the number of a diagnostic are kept.
func refusal(in Callback) *entraid.Problem {
	detail := map[string]any{}
	if n := entraid.Diagnostic(in.Description); n != "" {
		detail["aadsts"] = n
	}
	if entraid.ValidError(in.Error) {
		detail["error"] = in.Error
	}
	code := entraid.ProviderRefused
	switch {
	case detail["aadsts"] == "50105":
		code = entraid.NotAssigned
	case in.Error == "access_denied":
		code = entraid.Cancelled
	}
	return &entraid.Problem{Code: code, Detail: detail}
}

func (f *Federation) oidcIdentity(ctx context.Context, s store.SignInSettings, flow store.SignInFlow, in Callback) (entraid.Identity, error) {
	if in.Error != "" {
		return entraid.Identity{}, refusal(in)
	}
	if in.Code == "" || len(in.Code) > 8<<10 {
		return entraid.Identity{}, entraid.Refuse(entraid.ProviderRefused)
	}
	certificate := ""
	switch flow.CredentialID {
	case s.SecretID:
		certificate = s.CertificatePEM
	case s.PendingSecretID:
		certificate = s.PendingCertificatePEM
	}
	if flow.CredentialID == "" || certificate == "" {
		return entraid.Identity{}, entraid.Refuse(entraid.SettingsChanged)
	}
	key, err := f.Keys.Get(ctx, f.db(), flow.CredentialID, signInObject, signInKeyPurpose)
	if err != nil {
		return entraid.Identity{}, err
	}
	defer key.Zero()
	token, err := f.Provider.Redeem(ctx, entraid.Exchange{Tenant: s.TenantID, ClientID: s.ClientID, RedirectURI: f.RedirectURI,
		Code: in.Code, Verifier: derive(in.Cookie, "pkce"), CertificatePEM: certificate, Key: key})
	if err != nil {
		return entraid.Identity{}, err
	}
	confirming := confirms(flow.Purpose)
	return f.Provider.Verify(ctx, token, entraid.Expect{Tenant: s.TenantID, ClientID: s.ClientID, Nonce: derive(in.Cookie, "nonce"),
		Started: flow.Created, Fresh: confirming})
}

func (f *Federation) complete(ctx context.Context, flow store.SignInFlow, in Callback, out *Arrival) error {
	s, err := f.Settings(ctx)
	if err != nil {
		return err
	}
	if s.Version != flow.ConfigVersion {
		return entraid.Refuse(entraid.SettingsChanged)
	}
	who, err := f.identity(ctx, s, flow, in)
	if err != nil {
		return err
	}
	target, err := sessionTarget(ctx, f.db())
	if err != nil {
		return err
	}
	var matched directory.Result
	if target == "" {
		matched, err = entraid.ResolveRole(who, EntraRolePolicy(s))
	} else {
		facts, e := entraClaims(s.Protocol, who, true)
		if e != nil {
			return e
		}
		if flow.Purpose == PurposeTest {
			target = store.PlatformTarget
		}
		if flow.Purpose == PurposeSignIn {
			matched.Role, err = signInRole(ctx, f.db(), target, facts, "")
		} else {
			matched.Role, err = verifiedRole(ctx, f.db(), target, facts, "")
		}
	}
	if err != nil {
		return err
	}
	role, ok := matched.Role, matched.Role != ""
	// A later verified answer for the tested identity supersedes its earlier
	// administrator role, even on a failed retest or before account creation.
	// Clear this separately because the operation below may be refused.
	if role != authz.Admin && who.Subject == s.TestedSubject {
		if err := store.InvalidateSignInTest(ctx, f.db(), flow.ConfigVersion, who.Tenant, who.Subject); err != nil {
			return err
		}
	}
	switch {
	case flow.Purpose == PurposeSignIn:
		return f.signIn(ctx, flow, who, role, ok, in.Source, out)
	case flow.Purpose == PurposeTest:
		// Approvals need auth_time: a registration that does not send it is
		// found now, not at the first approval.
		if who.AuthTime.IsZero() {
			return entraid.Refuse(entraid.AuthTimeMissing)
		}
		return f.tested(ctx, flow, who, matched)
	case confirms(flow.Purpose):
		return f.confirmed(ctx, flow, who, role, ok)
	}
	return fmt.Errorf("authn: unknown flow purpose %q", flow.Purpose)
}

// unassigned ends what a person without a role still has.
func (f *Federation) unassigned(ctx context.Context, flow store.SignInFlow, who entraid.Identity) error {
	detail := map[string]any{"objectId": who.Subject}
	err := f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		// A verified answer without a role revokes even when the session
		// that asked is gone: only granting is bound to that session.
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if !s.Active || s.Version != flow.ConfigVersion {
			return entraid.Refuse(entraid.SettingsChanged)
		}
		u, err := store.GetUserByIdentity(ctx, tx, who.Tenant, who.Subject)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		detail["user"] = u.ID
		if err := f.Service.snapshot(ctx, tx, u.ID, nil); err != nil {
			return err
		}
		if err := store.DeleteUserSessions(ctx, tx, u.ID); err != nil {
			return err
		}
		if err := store.ClearDirectoryVerification(ctx, tx, u.ID); err != nil {
			return err
		}
		return store.RevokeUserMCPTokens(ctx, tx, u.ID, f.Service.Clock.Now())
	})
	if err != nil {
		return err
	}
	return &entraid.Problem{Code: entraid.NoRole, Detail: detail}
}

// facts brings the stored role and name up to what the directory says now.
func (f *Federation) facts(ctx context.Context, tx *sql.Tx, u *store.User, who entraid.Identity, role authz.Role) error {
	name := who.Name
	if name == "" {
		name = "Microsoft user " + who.Subject[:8]
	}
	return f.Service.directoryFacts(ctx, tx, u, name, role)
}

func (s *Service) directoryFacts(ctx context.Context, tx *sql.Tx, u *store.User, name string, role authz.Role) error {
	if u.Role == string(role) && u.DisplayName == name {
		return nil
	}
	if err := store.SetUserDirectoryFacts(ctx, tx, u.ID, string(role), name); err != nil {
		return err
	}
	if u.Role != string(role) {
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "user.role_changed", ObjectType: "user", ObjectID: u.ID,
			Detail: map[string]any{"from": u.Role, "to": string(role), "by": UserSource(*u)}}); err != nil {
			return err
		}
	}
	u.Role, u.DisplayName = string(role), name
	return nil
}

func (f *Federation) signIn(ctx context.Context, flow store.SignInFlow, who entraid.Identity, role authz.Role, hasRole bool, source string, out *Arrival) error {
	if f.Service.cellDB == nil {
		return errCombinedDB
	}
	if !hasRole {
		target, err := sessionTarget(ctx, f.db())
		if err != nil {
			return err
		}
		if target != "" {
			// A team assignment alone is not a tenant assignment. Validate
			// completeness before treating the identity as unassigned.
			s, err := f.Settings(ctx)
			if err != nil {
				return err
			}
			if _, err := entraClaims(s.Protocol, who, true); err != nil {
				return err
			}
			return f.unassigned(ctx, flow, who)
		}
		groups, err := entraTeamGroups(ctx, f.Service.cellDB.SQL(), who)
		if err != nil {
			return err
		}
		if len(groups) == 0 {
			return f.unassigned(ctx, flow, who)
		}
		role = authz.Scoped
	}
	session, err := f.Service.newSession()
	if err != nil {
		return err
	}
	err = f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		// Deactivated or changed while the code was being redeemed.
		if !s.Active || s.Version != flow.ConfigVersion {
			return entraid.Refuse(entraid.SettingsChanged)
		}
		if s.TenantID != who.Tenant {
			return entraid.Refuse(entraid.WrongTenant)
		}
		target, err := sessionTarget(ctx, tx)
		if err != nil {
			return err
		}
		claims, err := entraClaims(s.Protocol, who, target != "")
		if err != nil {
			return err
		}
		role, err := signInRole(ctx, tx, target, claims, role)
		if err != nil {
			return err
		}
		if role == "" {
			return entraid.Refuse(entraid.NoRole)
		}
		groups, err := entraTeamGroups(ctx, tx, who)
		if err != nil {
			return err
		}
		if role == authz.Scoped && len(groups) == 0 {
			return entraid.Refuse(entraid.NoRole)
		}
		u, err := store.GetUserByIdentity(ctx, tx, who.Tenant, who.Subject)
		switch {
		case errors.Is(err, store.ErrNotFound):
			name := who.Name
			if name == "" {
				name = "Microsoft user " + who.Subject[:8]
			}
			// No local user name can hold a colon, and the empty hash matches
			// no password.
			u = store.User{ID: store.NewID("usr"), Username: SourceDirectory + ":" + who.Tenant + ":" + who.Subject, Role: string(role),
				Created: f.Service.Clock.Now(), IDPTenant: who.Tenant, IDPSubject: who.Subject, DisplayName: name}
			if err := store.CreateUser(ctx, tx, u); err != nil {
				return err
			}
			if err := f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: u.ID, Action: "user.created", ObjectType: "user", ObjectID: u.ID,
				Detail: map[string]any{"username": u.Username, "role": u.Role, "by": SourceDirectory, "displayName": name}}); err != nil {
				return err
			}
		case err != nil:
			return err
		case u.Disabled:
			return &entraid.Problem{Code: entraid.AccountDisabled, Detail: map[string]any{"user": u.ID}}
		default:
			if err := f.facts(ctx, tx, &u, who, role); err != nil {
				return err
			}
		}
		if err := f.Service.snapshot(ctx, tx, u.ID, claims); err != nil {
			return err
		}
		if err := f.Service.recordTeamSignIn(ctx, tx, &u, groups); err != nil {
			return err
		}
		session.User = u
		session.Expires = f.Service.Clock.Now().Add(directorySession(s.SessionMinutes))
		if err := f.Service.storeSession(ctx, tx, &session, map[string]any{"method": SourceDirectory, "source": source}); err != nil {
			return err
		}
		if err := store.RecordDirectoryVerification(ctx, tx, u.ID, f.Service.Clock.Now()); err != nil {
			return err
		}
		return store.FinishSignInFlow(ctx, tx, flow.ID, store.FlowUsed, "", who.AuthTime)
	})
	if err != nil {
		return err
	}
	out.Session = &session
	return nil
}

// A provider callback can arrive after the initiating session expired. It must
// meet the same policy as a request made directly to the console.
func (f *Federation) sessionStill(ctx context.Context, q store.Querier, flow store.SignInFlow) (store.User, error) {
	session, err := store.GetSession(ctx, q, flow.SessionHash)
	if errors.Is(err, store.ErrNotFound) || (err == nil && session.UserID != flow.UserID) {
		return store.User{}, entraid.Refuse(entraid.Expired)
	}
	if err != nil {
		return store.User{}, err
	}
	u, err := store.GetUser(ctx, q, flow.UserID)
	if err != nil {
		return u, err
	}
	if u.Disabled {
		return u, entraid.Refuse(entraid.AccountDisabled)
	}
	allowed, err := sessionAllowed(ctx, q, session, u, f.Service.Clock.Now())
	if err == nil && !allowed {
		return u, entraid.Refuse(entraid.Expired)
	}
	return u, err
}

func (f *Federation) tested(ctx context.Context, flow store.SignInFlow, who entraid.Identity, result directory.Result) error {
	if result.Role == "" {
		return entraid.Refuse(entraid.NoRole)
	}
	if result.Role != authz.Admin {
		return entraid.Refuse(entraid.NotAdmin)
	}
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		actor, err := f.sessionStill(ctx, tx, flow)
		if err != nil {
			return err
		}
		if !authz.Allow(authz.Role(actor.Role), authz.Manage) {
			return entraid.Refuse(entraid.NotAdmin)
		}
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if id, _ := candidate(s); id != flow.CredentialID || s.Version != flow.ConfigVersion {
			return entraid.Refuse(entraid.SettingsChanged)
		}
		target, err := store.AccessTarget(ctx, tx)
		if err != nil {
			return err
		}
		if target != "" {
			if err := requirePlatformAdmin(ctx, tx, actor.ID); err != nil {
				return err
			}
			claims, err := entraClaims(s.Protocol, who, true)
			if err != nil {
				return err
			}
			role, err := verifiedRole(ctx, tx, store.PlatformTarget, claims, "")
			if err != nil {
				return err
			}
			if role != authz.Admin {
				return entraid.Refuse(entraid.NotAdmin)
			}
		}
		// New accounts are created on first real sign-in. An existing account
		// that is disabled locally cannot prove administrator access.
		account, err := store.GetUserByIdentity(ctx, tx, who.Tenant, who.Subject)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if account.Disabled {
			return entraid.Refuse(entraid.AccountDisabled)
		}
		s.TestedSecretID, s.TestedRedirectURI = flow.CredentialID, f.RedirectURI
		s.TestedSubject, s.Tested = who.Subject, f.Service.Clock.Now()
		if err := store.PutSignInSettings(ctx, tx, s); err != nil {
			return err
		}
		if err := f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor.ID, Action: "sign_in.tested", ObjectType: signInObjectType, ObjectID: signInObject}); err != nil {
			return err
		}
		if err := store.SetSignInFlowResult(ctx, tx, flow.ID, string(data)); err != nil {
			return err
		}
		return store.FinishSignInFlow(ctx, tx, flow.ID, store.FlowConfirmed, "", time.Time{})
	})
}

func (f *Federation) confirmed(ctx context.Context, flow store.SignInFlow, who entraid.Identity, role authz.Role, hasRole bool) error {
	u, err := store.GetUser(ctx, f.db(), flow.UserID)
	if err != nil {
		return err
	}
	if u.IDPTenant != who.Tenant || u.IDPSubject != who.Subject {
		return &entraid.Problem{Code: entraid.OtherAccount, Detail: map[string]any{"objectId": who.Subject}}
	}
	if !hasRole {
		return f.unassigned(ctx, flow, who)
	}
	return f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		u, err := f.sessionStill(ctx, tx, flow)
		if err != nil {
			return err
		}
		s, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if !s.Active || s.Version != flow.ConfigVersion {
			return entraid.Refuse(entraid.SettingsChanged)
		}
		target, err := store.AccessTarget(ctx, tx)
		if err != nil {
			return err
		}
		claims, err := entraClaims(s.Protocol, who, target != "")
		if err != nil {
			return err
		}
		role, err := verifiedRole(ctx, tx, target, claims, role)
		if err != nil {
			return err
		}
		if role == "" {
			return entraid.Refuse(entraid.NoRole)
		}
		if err := f.Service.snapshot(ctx, tx, u.ID, claims); err != nil {
			return err
		}
		if err := f.facts(ctx, tx, &u, who, role); err != nil {
			return err
		}
		return store.FinishSignInFlow(ctx, tx, flow.ID, store.FlowConfirmed, "", who.AuthTime)
	})
}

// ProblemMessage is the sentence of a problem code, empty for an unknown code.
func ProblemMessage(code string) string { return entraid.Message(code) }

// Problems a caller has to tell apart.
const (
	ProblemNotConfigured    = entraid.NotConfigured
	ProblemExpired          = entraid.Expired
	ProblemWrongAddress     = entraid.WrongAddress
	ProblemAddressNotServed = entraid.AddressNotServed
	ProblemBusy             = entraid.Busy
	ProblemUnreachable      = entraid.Unreachable
	ProblemKeysUnavailable  = entraid.KeysUnavailable
	ProblemInternal         = entraid.Internal
	ProblemConfirmation     = entraid.ConfirmationUnknown
)

// ProblemCode is the code of a refusal of a sign-in or confirmation.
func ProblemCode(err error) (string, bool) {
	var p *entraid.Problem
	if errors.As(err, &p) {
		return p.Code, true
	}
	return "", false
}

// Unreached reports whether the provider recently did not answer.
func (f *Federation) Unreached() bool { return f.Provider.Unreached() }
