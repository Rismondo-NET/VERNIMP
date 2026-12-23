package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
)

const (
	ldapSignInRoot = "/api/v1/auth/ldap"
	// tenantLDAPRoot is the directory of the session's own tenant. The other
	// one is the installation's.
	tenantLDAPRoot = ldapSignInRoot + "/tenant"
	configureLDAP  = "ldap.configure"
	activateLDAP   = "ldap.activate"
	deactivateLDAP = "ldap.deactivate"
	removeLDAP     = "ldap.remove"
)

// ldapRoutes are the settings of the installation's directory and, in tenant
// mode, the same for the directory of the session's tenant.
func (s *Server) ldapRoutes() []route {
	var out []route
	for _, own := range []bool{false, true} {
		root := ldapSignInRoot
		if own {
			root = tenantLDAPRoot
		}
		on := func(handle func(*call, bool) (int, any, error)) func(*call) (int, any, error) {
			return func(c *call) (int, any, error) { return handle(c, own) }
		}
		out = append(out,
			route{http.MethodGet, root + "/config", false, authz.Manage, on(s.ldapConfig), scopePlatform, viaNone},
			route{http.MethodPut, root + "/config", false, authz.Manage, on(s.putLDAPConfig), scopePlatform, viaNone},
			route{http.MethodPost, root + "/test", false, authz.Manage, on(s.testLDAPSignIn), scopePlatform, viaNone},
			route{http.MethodPost, root + "/activate", false, authz.Manage, on(s.setLDAPActive(true)), scopePlatform, viaNone},
			route{http.MethodPost, root + "/deactivate", false, authz.Manage, on(s.setLDAPActive(false)), scopePlatform, viaNone},
			route{http.MethodPost, root + "/remove", false, authz.Manage, on(s.removeLDAPConfig), scopePlatform, viaNone})
	}
	return out
}

// tenantLDAPRoute reports a route that an ordinary installation does not have.
func tenantLDAPRoute(rt route) bool { return strings.HasPrefix(rt.path, tenantLDAPRoot+"/") }

func ldapAdmin(c *call, own bool) authn.LDAPAdmin {
	return authn.LDAPAdmin{Actor: c.user.ID, Token: c.token, Active: c.tenant.ActiveTenantID, Own: own}
}

// confirmLDAPChange confirms a change of the settings. In tenant mode the
// change itself uses the proof (authn.LDAPAdmin).
func (s *Server) confirmLDAPChange(c *call, by confirmation, change administration) (authn.LDAPAdmin, error) {
	admin := ldapAdmin(c, change.TenantDirectory)
	if !s.splitEdge() {
		return admin, s.confirmChange(c, by, change)
	}
	defer by.OwnPassword.value.Zero()
	request, known := change.canonical()
	cell := s.boundCell(c)
	if !known || cell == nil {
		return admin, errForbidden
	}
	c.edge = s
	if err := cell.refused(c, request); err != nil {
		return admin, sessionRefusal(err)
	}
	var err error
	admin.Proof, err = cell.spendConfirmation(c, by.OwnPassword, by.ReauthID, authn.PurposeAdministration, request.Action, request)
	return admin, err
}

func (s *Server) ldapConfig(c *call, own bool) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	cfg, err := f.ReadLDAP(c.r.Context(), ldapAdmin(c, own))
	if err != nil {
		return failed(sessionRefusal(err))
	}
	return s.viewLDAP(f, cfg)
}

// afterLDAPChange shows the settings without asking for the session again: the
// change may have ended it.
func (s *Server) afterLDAPChange(c *call, f *authn.Federation, by authn.LDAPAdmin, err error) (int, any, error) {
	if err != nil {
		return failed(sessionRefusal(err))
	}
	tenant := ""
	if by.Own {
		tenant = by.Active
	}
	cfg, err := f.LDAPSettings(c.r.Context(), tenant)
	if err != nil {
		return failed(err)
	}
	return s.viewLDAP(f, cfg)
}

func (s *Server) viewLDAP(f *authn.Federation, cfg authn.LDAPSettings) (int, any, error) {
	return ok(map[string]any{
		"code":      cfg.DirectoryID,
		"directory": cfg.Directory, "directorySessionMinutes": cfg.SessionMinutes,
		"version": cfg.Version, "active": cfg.Active, "bindCredentialSet": cfg.BindSecretID != "",
		"testedAt": stamp(cfg.Tested), "canActivate": !cfg.Active && f.LDAPTested(cfg),
	})
}

func (s *Server) putLDAPConfig(c *call, own bool) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in struct {
		confirmation
		Version        *int64      `json:"version"`
		Directory      ldap.Config `json:"directory"`
		SessionMinutes int         `json:"directorySessionMinutes"`
		BindDN         secretField `json:"serviceBindDn"`
		BindPassword   secretField `json:"serviceBindPassword"`
	}
	defer in.BindDN.value.Zero()
	defer in.BindPassword.value.Zero()
	defer in.OwnPassword.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	change := administration{Action: configureLDAP, TenantDirectory: own, LDAPDirectory: &in.Directory, SessionMinutes: in.SessionMinutes,
		ReplaceBindCredential: !in.BindDN.value.IsZero() || !in.BindPassword.value.IsZero()}
	if in.Version != nil {
		change.LDAPVersion = *in.Version
	}
	by, err := s.confirmLDAPChange(c, in.confirmation, change)
	if err != nil {
		return failed(err)
	}
	return s.afterLDAPChange(c, f, by, f.ConfigureLDAP(c.r.Context(), by, in.Version, in.Directory, in.SessionMinutes, in.BindDN.value, in.BindPassword.value))
}

func (s *Server) setLDAPActive(active bool) func(*call, bool) (int, any, error) {
	return func(c *call, own bool) (int, any, error) {
		f, err := s.federation()
		if err != nil {
			return failed(err)
		}
		var in struct {
			confirmation
			Version int64 `json:"version"`
		}
		defer in.OwnPassword.value.Zero()
		if err := decode(c, &in); err != nil {
			return failed(err)
		}
		action := deactivateLDAP
		if active {
			action = activateLDAP
		}
		by, err := s.confirmLDAPChange(c, in.confirmation, administration{Action: action, TenantDirectory: own, LDAPVersion: in.Version})
		if err != nil {
			return failed(err)
		}
		return s.afterLDAPChange(c, f, by, f.SetLDAPActive(c.r.Context(), by, in.Version, active))
	}
}

func (s *Server) removeLDAPConfig(c *call, own bool) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in struct {
		confirmation
		Version int64 `json:"version"`
	}
	defer in.OwnPassword.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	by, err := s.confirmLDAPChange(c, in.confirmation, administration{Action: removeLDAP, TenantDirectory: own, LDAPVersion: in.Version})
	if err != nil {
		return failed(err)
	}
	return s.afterLDAPChange(c, f, by, f.RemoveLDAP(c.r.Context(), by, in.Version))
}

var ldapTestMessages = map[ldap.Cause]string{
	ldap.InvalidCredentials: "The directory refused the credentials. Check the username and password.",
	ldap.AccountRestriction: "The directory refused the bind. Check the account’s sign-in restrictions.",
	ldap.Unreachable:        "The LDAP servers could not be reached. Check the server names, ports and network access.",
	ldap.TLSFailure:         "LDAP TLS verification failed. Check the server certificate, DNS name and trusted CA.",
	ldap.Timeout:            "The LDAP request timed out. Check directory response times and network access.",
	ldap.ServiceBindFailed:  "The directory refused the service bind. Check the saved bind credential.",
	ldap.LookupFailed:       "The directory lookup did not return one usable account. Check the base DN, lookup attribute and read permissions.",
	ldap.GroupIdentity:      "A mapped group is missing, has changed identity, or its ID cannot be read. Check the group DN and read permissions.",
	ldap.AddressRefused:     "VERNIMP may not connect to the address of an LDAP server, or its name has no address. Check the name. The address must not be in a network that is assigned to a tenant.",
	ldap.NoRole:             "The account has no mapped group. Check the group DNs and membership.",
}

const tenantLDAPAddress = "VERNIMP may not connect to the address of an LDAP server, or its name has no address. Check the name. A private address must be in a network that a platform administrator assigned to this tenant for production and for connections. Under Settings, Device addresses, the list for production must contain the address."

func (s *Server) testLDAPSignIn(c *call, own bool) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	if c.token == "" {
		return failed(errForbidden)
	}
	var in struct {
		Username string      `json:"username"`
		Password secretField `json:"password"`
	}
	defer in.Password.value.Zero()
	if err := decode(c, &in); err != nil {
		return failed(err)
	}
	refund, err := s.allowLDAPAttempt(c)
	if err != nil {
		return failed(err)
	}
	who, err := f.TestLDAP(c.r.Context(), ldapAdmin(c, own), source(c.r), in.Username, in.Password.value)
	if err == nil {
		refund()
		return ok(who)
	}
	var reason ldap.Cause
	if errors.As(err, &reason) {
		message := ldapTestMessages[reason]
		if own && reason == ldap.AddressRefused {
			message = tenantLDAPAddress
		}
		return http.StatusBadRequest, map[string]string{"code": string(reason), "error": message}, nil
	}
	return failed(sessionRefusal(err))
}

func (s *Server) allowLDAPAttempt(c *call) (func(), error) {
	limiter, _ := s.limiters()
	key := ratelimit.SourceKey(source(c.r))
	if ok, wait := limiter.Allow(key); !ok {
		c.w.Header().Set("Retry-After", fmt.Sprint(int(wait.Seconds())+1))
		return nil, errTooManyRequests
	}
	return func() { limiter.Refund(key) }, nil
}

func directoryPasswordMissing() error {
	return fmt.Errorf("%w: type your directory password again to confirm", errBadRequest)
}

func (s *Server) confirmLDAPPassword(c *call, password secretField, reauthID, purpose string) error {
	defer password.value.Zero()
	if c.token == "" || s.SignIn == nil {
		return errForbidden
	}
	if reauthID != "" || password.value.IsZero() {
		return directoryPasswordMissing()
	}
	refund, err := s.allowLDAPAttempt(c)
	if err != nil {
		return err
	}
	err = s.SignIn.ReauthenticateLDAP(c.r.Context(), c.user, c.token, source(c.r), purpose, password.value)
	if errors.Is(err, authn.ErrCredentials) {
		return errReauth
	}
	if err == nil {
		refund()
	}
	return err
}
