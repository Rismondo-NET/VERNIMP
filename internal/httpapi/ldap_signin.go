package httpapi

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
)

const (
	ldapSignInRoot = "/api/v1/auth/ldap"
	configureLDAP  = "ldap.configure"
	activateLDAP   = "ldap.activate"
	deactivateLDAP = "ldap.deactivate"
	removeLDAP     = "ldap.remove"
)

func (s *Server) ldapConfig(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	cfg, err := f.LDAPSettings(c.r.Context())
	if err != nil {
		return failed(err)
	}
	return ok(map[string]any{
		"directory": cfg.Directory, "directorySessionMinutes": cfg.SessionMinutes,
		"version": cfg.Version, "active": cfg.Active, "bindCredentialSet": cfg.BindSecretID != "",
		"testedAt": stamp(cfg.Tested), "canActivate": !cfg.Active && f.LDAPTested(cfg),
	})
}

func (s *Server) putLDAPConfig(c *call) (int, any, error) {
	f, err := s.federation()
	if err != nil {
		return failed(err)
	}
	var in struct {
		confirmation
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
	change := administration{Action: configureLDAP, LDAPDirectory: &in.Directory, SessionMinutes: in.SessionMinutes,
		ReplaceBindCredential: !in.BindDN.value.IsZero() || !in.BindPassword.value.IsZero()}
	if err := s.confirmChange(c, in.confirmation, change); err != nil {
		return failed(err)
	}
	if err := f.ConfigureLDAP(c.r.Context(), c.user.ID, in.Directory, in.SessionMinutes, in.BindDN.value, in.BindPassword.value); err != nil {
		return failed(err)
	}
	return s.ldapConfig(c)
}

func (s *Server) setLDAPActive(active bool) func(*call) (int, any, error) {
	return func(c *call) (int, any, error) {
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
		if err := s.confirmChange(c, in.confirmation, administration{Action: action, LDAPVersion: in.Version}); err != nil {
			return failed(err)
		}
		if err := f.SetLDAPActive(c.r.Context(), c.user.ID, in.Version, active); err != nil {
			return failed(err)
		}
		return s.ldapConfig(c)
	}
}

func (s *Server) removeLDAPConfig(c *call) (int, any, error) {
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
	if err := s.confirmChange(c, in.confirmation, administration{Action: removeLDAP, LDAPVersion: in.Version}); err != nil {
		return failed(err)
	}
	if err := f.RemoveLDAP(c.r.Context(), c.user.ID, in.Version); err != nil {
		return failed(err)
	}
	return s.ldapConfig(c)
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
	ldap.NoRole:             "The account has no mapped group. Check the group DNs and membership.",
}

func (s *Server) testLDAPSignIn(c *call) (int, any, error) {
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
	who, err := f.TestLDAP(c.r.Context(), c.user.ID, c.token, source(c.r), in.Username, in.Password.value)
	if err == nil {
		refund()
		return ok(who)
	}
	var reason ldap.Cause
	if errors.As(err, &reason) {
		return http.StatusBadRequest, map[string]string{"code": string(reason), "error": ldapTestMessages[reason]}, nil
	}
	return failed(err)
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

func (s *Server) confirmLDAPPassword(c *call, password secretField, reauthID, purpose string) error {
	defer password.value.Zero()
	if c.token == "" || s.SignIn == nil {
		return errForbidden
	}
	if reauthID != "" || password.value.IsZero() {
		return fmt.Errorf("%w: type your directory password again to confirm", errBadRequest)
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
