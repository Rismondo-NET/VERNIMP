package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const ldapBindPurpose = "ldap-bind"

func UserSource(u store.User) string {
	switch {
	case !u.External():
		return SourceLocal
	case u.IDPTenant == store.LDAPIdentityTenant:
		return SourceLDAP
	default:
		return SourceDirectory
	}
}

type LDAPSettings struct {
	store.LDAPSignIn
	Directory ldap.Config
	groupIDs  map[string]string
}

// Group IDs are learned by the server and are excluded from settings requests
// and responses. The private form lives alongside the public configuration.
type ldapStoredConfig struct {
	ldap.Config
	GroupIDs map[string]string `json:"groupIds,omitempty"`
}

func (f *Federation) LDAPSettings(ctx context.Context) (LDAPSettings, error) {
	row, err := store.GetLDAPSignIn(ctx, f.db())
	if errors.Is(err, store.ErrNotFound) {
		return LDAPSettings{LDAPSignIn: store.LDAPSignIn{SessionMinutes: store.DefaultSessionMinutes},
			Directory: ldap.Config{Mode: ldap.ADUPN, Transport: ldap.LDAPS, Servers: []string{}, Groups: []store.GroupRole{}}}, nil
	}
	if err != nil {
		return LDAPSettings{}, err
	}
	return readLDAPSettings(row)
}

func readLDAPSettings(row store.LDAPSignIn) (LDAPSettings, error) {
	var config ldapStoredConfig
	if row.Config != "" && json.Unmarshal([]byte(row.Config), &config) != nil {
		return LDAPSettings{}, errors.New("LDAP settings could not be read")
	}
	return LDAPSettings{LDAPSignIn: row, Directory: config.Config, groupIDs: config.GroupIDs}, nil
}

func normalizeLDAP(directory ldap.Config, minutes int) (ldap.Config, error) {
	normalized, err := directory.Normalize()
	if err != nil {
		return normalized, settingInvalid("%s", err)
	}
	if minutes < MinSessionMinutes || minutes > MaxSessionMinutes {
		return normalized, settingInvalid("directorySessionMinutes is between %d and %d", MinSessionMinutes, MaxSessionMinutes)
	}
	return normalized, nil
}

func checkLDAPCredential(next ldap.Config, replace bool, previous LDAPSettings) error {
	if next.Mode == ldap.ADUPN && replace {
		return settingInvalid("UPN bind does not use a service credential")
	}
	if next.Mode != ldap.SearchBind || replace {
		return nil
	}
	if previous.BindSecretID == "" {
		return settingInvalid("search bind needs a service bind DN and password")
	}
	old := previous.Directory
	if !slices.Equal(old.Servers, next.Servers) || old.Transport != next.Transport ||
		old.CAPEM != next.CAPEM || old.BaseDN != next.BaseDN {
		return settingInvalid("re-enter the service bind DN and password when changing LDAP servers, TLS transport, trusted CAs or the base DN")
	}
	return nil
}

func (f *Federation) CheckConfigureLDAP(ctx context.Context, config ldap.Config, minutes int, replace bool) error {
	normalized, err := normalizeLDAP(config, minutes)
	if err != nil {
		return err
	}
	old, err := f.LDAPSettings(ctx)
	if err != nil {
		return err
	}
	return checkLDAPCredential(normalized, replace, old)
}

func (f *Federation) ConfigureLDAP(ctx context.Context, actor string, config ldap.Config, minutes int, dn, password vault.Secret) error {
	normalized, err := normalizeLDAP(config, minutes)
	if err != nil {
		return err
	}
	replace := !dn.IsZero() || !password.IsZero()
	var credential vault.Secret
	if replace {
		credential, err = ldap.ServiceCredential(dn, password)
		if err != nil {
			return settingInvalid("%s", err)
		}
		defer credential.Zero()
	}
	return f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		if err := legacySettingsWrite(ctx, tx); err != nil {
			return err
		}
		old, err := store.GetLDAPSignIn(ctx, tx)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		previous, err := readLDAPSettings(old)
		if err != nil {
			return err
		}
		if err := checkLDAPCredential(normalized, replace, previous); err != nil {
			return err
		}
		var groupIDs map[string]string
		if previous.Directory.Mode == normalized.Mode {
			groupIDs = normalized.RetainGroupIDs(previous.groupIDs)
		}
		data, err := json.Marshal(ldapStoredConfig{Config: normalized, GroupIDs: groupIDs})
		if err != nil {
			return err
		}
		next := old
		if replace {
			next.BindSecretID, err = f.Keys.Put(ctx, tx, SourceLDAP, ldapBindPurpose, credential)
			if err != nil {
				return err
			}
		} else if normalized.Mode == ldap.ADUPN {
			next.BindSecretID = ""
		}
		if old.BindSecretID != "" && old.BindSecretID != next.BindSecretID {
			if err := store.DeleteSecret(ctx, tx, old.BindSecretID); err != nil {
				return err
			}
		}
		next.Config, next.SessionMinutes = string(data), minutes
		if old.Config != next.Config || old.BindSecretID != next.BindSecretID || old.SessionMinutes != next.SessionMinutes {
			next.Version++
			next.Active, next.Tested = false, time.Time{}
			if err := f.endLDAPAccess(ctx, tx); err != nil {
				return err
			}
		}
		if err := store.PutLDAPSignIn(ctx, tx, next); err != nil {
			return err
		}
		return f.auditLDAPSettings(ctx, tx, actor, "configured", LDAPSettings{LDAPSignIn: next, Directory: normalized}, replace)
	})
}

func (f *Federation) LDAPTested(s LDAPSettings) bool {
	age := f.Service.Clock.Now().Sub(s.Tested)
	return s.Directory.CAPEM != "" && len(s.groupIDs) > 0 && len(s.groupIDs) == len(s.Directory.Groups) &&
		!s.Tested.IsZero() && age >= 0 && age <= testLifetime
}

func (f *Federation) maySetLDAPActive(ctx context.Context, q store.Querier, settings LDAPSettings, active bool) error {
	if settings.Active == active {
		return settingConflict("LDAP sign-in is already in the requested state")
	}
	if !active {
		return nil
	}
	if !f.LDAPTested(settings) {
		return settingConflict("test LDAP sign-in with a mapped account first; a test counts for 30 minutes")
	}
	return fallback(ctx, q)
}

func (f *Federation) CheckLDAPActive(ctx context.Context, version int64, active bool) error {
	s, err := f.LDAPSettings(ctx)
	if err != nil {
		return err
	}
	if s.Version != version {
		return settingConflict("LDAP settings changed; reload them and try again")
	}
	return f.maySetLDAPActive(ctx, f.db(), s, active)
}

func (f *Federation) SetLDAPActive(ctx context.Context, actor string, version int64, active bool) error {
	return f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		row, err := store.GetLDAPSignIn(ctx, tx)
		if err != nil {
			return err
		}
		if row.Version != version {
			return settingConflict("LDAP settings changed; reload them and try again")
		}
		settings, err := readLDAPSettings(row)
		if err != nil {
			return err
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if err := f.maySetLDAPActive(ctx, tx, settings, active); err != nil {
			return err
		}
		row.Version++
		row.Active = active
		action := "activated"
		if !active {
			action = "deactivated"
			row.Tested = time.Time{}
			if err := f.endLDAPAccess(ctx, tx); err != nil {
				return err
			}
		}
		if err := store.PutLDAPSignIn(ctx, tx, row); err != nil {
			return err
		}
		settings.LDAPSignIn = row
		return f.auditLDAPSettings(ctx, tx, actor, action, settings, false)
	})
}

func removableLDAP(settings LDAPSettings, version int64) error {
	if settings.Version != version {
		return settingConflict("LDAP settings changed; reload them and try again")
	}
	if settings.Active {
		return settingConflict("switch off LDAP sign-in before removing the connection")
	}
	return nil
}

func (f *Federation) CheckRemoveLDAP(ctx context.Context, version int64) error {
	row, err := store.GetLDAPSignIn(ctx, f.db())
	if err != nil {
		return err
	}
	return removableLDAP(LDAPSettings{LDAPSignIn: row}, version)
}

// RemoveLDAP deletes the connection and its bind credential. The accounts stay,
// because history names them; without a connection nobody can sign in to them.
func (f *Federation) RemoveLDAP(ctx context.Context, actor string, version int64) error {
	return f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		row, err := store.GetLDAPSignIn(ctx, tx)
		if err != nil {
			return err
		}
		settings, err := readLDAPSettings(row)
		if err != nil {
			return err
		}
		if err := removableLDAP(settings, version); err != nil {
			return err
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		if err := f.endLDAPAccess(ctx, tx); err != nil {
			return err
		}
		if err := store.DeleteLDAPSignIn(ctx, tx); err != nil {
			return err
		}
		return f.auditLDAPSettings(ctx, tx, actor, "removed", settings, false)
	})
}

func (f *Federation) endLDAPAccess(ctx context.Context, tx *sql.Tx) error {
	if err := store.DeleteLDAPSessions(ctx, tx); err != nil {
		return err
	}
	return store.RevokeLDAPMCPTokens(ctx, tx, f.Service.Clock.Now())
}

func (f *Federation) auditLDAPSettings(ctx context.Context, tx *sql.Tx, actor, action string, settings LDAPSettings, replaced bool) error {
	d := settings.Directory
	fingerprints, err := d.CAFingerprints()
	if err != nil {
		return err
	}
	groups := make([]map[string]string, 0, len(d.Groups))
	for _, m := range d.Groups {
		groups = append(groups, map[string]string{"group": m.Group, "role": m.Role})
	}
	return f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "sign_in." + action, ObjectType: signInObjectType, ObjectID: SourceLDAP,
		Detail: map[string]any{"method": SourceLDAP, "servers": d.Servers, "transport": d.Transport, "caSHA256": fingerprints,
			"baseDn": d.BaseDN, "mode": d.Mode, "upnSuffix": d.UPNSuffix, "userAttribute": d.UserAttribute, "groupAttribute": d.GroupAttribute,
			"groups": groups, "directorySessionMinutes": settings.SessionMinutes, "configVersion": settings.Version, "bindCredentialReplaced": replaced}})
}

func (f *Federation) checkLDAP(ctx context.Context, s LDAPSettings, login string, password vault.Secret, testing bool) (ldap.Identity, error) {
	if !ldap.ValidPassword(password) {
		return ldap.Identity{}, ldap.InvalidCredentials
	}
	var cred vault.Secret
	if s.BindSecretID != "" {
		var err error
		cred, err = f.Keys.Get(ctx, f.db(), s.BindSecretID, SourceLDAP, ldapBindPurpose)
		if err != nil {
			return ldap.Identity{}, ldap.ServiceBindFailed
		}
		defer cred.Zero()
	}
	client := f.LDAP
	client.Clock = f.Service.Clock
	if testing {
		return client.Test(ctx, s.Directory, login, password, cred, s.groupIDs)
	}
	return client.Verify(ctx, s.Directory, login, password, cred, s.groupIDs)
}

func ldapAttemptKeys(login, source string) []string {
	if len(login) > 384 {
		login = login[:384]
	}
	return []string{"ldap:" + digest(strings.ToLower(strings.TrimSpace(login))), "source:" + source}
}

func (f *Federation) ldapDenied(ctx context.Context, actor, action, source, login string, err error) error {
	var reason ldap.Cause
	if !errors.As(err, &reason) {
		return err
	}
	if len(login) > 64 {
		login = login[:64]
	}
	if err := f.Service.Audit.Aggregate(ctx, audit.Event{Actor: actor, Action: action, Outcome: audit.OutcomeDenied,
		Detail: map[string]any{"method": SourceLDAP, "reason": string(reason), "source": source, "username": login}}); err != nil {
		return err
	}
	return reason
}

func (f *Federation) TestLDAP(ctx context.Context, actor, token, source, login string, password vault.Secret) (ldap.Identity, error) {
	s, err := f.LDAPSettings(ctx)
	if err != nil {
		return ldap.Identity{}, err
	}
	if s.Version == 0 {
		return ldap.Identity{}, settingConflict("save the LDAP settings first")
	}
	canonical := s.Directory.CanonicalLogin(login)
	keys := ldapAttemptKeys(canonical, source)
	if err := f.Service.slow(ctx, keys...); err != nil {
		return ldap.Identity{}, err
	}
	who, err := f.checkLDAP(ctx, s, login, password, true)
	f.Service.count(err == nil, keys...)
	if err != nil {
		return ldap.Identity{}, f.ldapDenied(ctx, actor, "sign_in.tested", source, canonical, err)
	}
	err = f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		u, err := f.ldapSessionStill(ctx, tx, actor, token)
		if err != nil {
			return err
		}
		if !authz.Allow(authz.Role(u.Role), authz.Manage) {
			return authz.ErrRole
		}
		row, err := store.GetLDAPSignIn(ctx, tx)
		if err != nil {
			return err
		}
		if row.Version != s.Version || row.Config != s.Config {
			return settingConflict("LDAP settings changed during the test; test again")
		}
		target, err := store.AccessTarget(ctx, tx)
		if err != nil {
			return err
		}
		if target != "" {
			if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
				return err
			}
			if _, err := resolveLDAP(ctx, tx, s, &who, false); err != nil {
				return err
			}
		}
		config, err := json.Marshal(ldapStoredConfig{Config: s.Directory, GroupIDs: who.GroupIDs})
		if err != nil {
			return err
		}
		row.Config = string(config)
		row.Tested = f.Service.Clock.Now()
		if err := store.PutLDAPSignIn(ctx, tx, row); err != nil {
			return err
		}
		s.LDAPSignIn = row
		return f.auditLDAPSettings(ctx, tx, actor, "tested", s, false)
	})
	return who, err
}

func (f *Federation) ldapSessionStill(ctx context.Context, q store.Querier, userID, token string) (store.User, error) {
	session, err := store.GetSession(ctx, q, digest(token))
	if errors.Is(err, store.ErrNotFound) || (err == nil && (session.UserID != userID || !f.Service.Clock.Now().Before(session.Expires))) {
		return store.User{}, ErrSession
	}
	if err != nil {
		return store.User{}, err
	}
	u, err := store.GetUser(ctx, q, userID)
	if err == nil && u.Disabled {
		return u, ErrSession
	}
	return u, err
}

func (f *Federation) LoginLDAP(ctx context.Context, login string, password vault.Secret, source string) (Session, error) {
	// Directory membership can change during a session. Only an interactive
	// bind can confirm a new privileged action in both LDAP modes.
	s, err := f.LDAPSettings(ctx)
	if err != nil {
		return Session{}, err
	}
	if !s.Active {
		return Session{}, ErrCredentials
	}
	countName := s.Directory.CanonicalLogin(login)
	keys := ldapAttemptKeys(countName, source)
	if err := f.Service.slow(ctx, keys...); err != nil {
		return Session{}, err
	}
	who, err := f.checkLDAP(ctx, s, login, password, false)
	var session Session
	unassigned := err == ldap.NoRole
	if err == nil {
		session, err = f.openLDAPSession(ctx, s, who, source)
	}
	if unassigned || err == errNoLDAPAssignment {
		err = ldap.NoRole
		// A valid bind without a mapping ends any access that identity had.
		if clearErr := f.dropLDAPAccess(ctx, s.Version, who.Subject); clearErr != nil {
			err = clearErr
		}
	}
	f.Service.count(err == nil, keys...)
	if err != nil {
		var reason ldap.Cause
		if errors.As(err, &reason) {
			if auditErr := f.ldapDenied(ctx, "anonymous", "session.sign_in", source, countName, err); auditErr != reason {
				return Session{}, auditErr
			}
			return Session{}, ErrCredentials
		}
	}
	return session, err
}

func (f *Federation) ldapVersionStill(ctx context.Context, q store.Querier, version int64) error {
	row, err := store.GetLDAPSignIn(ctx, q)
	if err != nil {
		return err
	}
	if !row.Active || row.Version != version {
		return ldap.AccountRestriction
	}
	return nil
}

// dropLDAPAccess ends what a person without a role still has. It does not
// depend on the session that asked: only granting is bound to that session.
func (f *Federation) dropLDAPAccess(ctx context.Context, version int64, subject string) error {
	return f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		if err := f.ldapVersionStill(ctx, tx, version); err != nil {
			return err
		}
		u, err := store.GetUserByIdentity(ctx, tx, store.LDAPIdentityTenant, subject)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := store.DeleteUserSessions(ctx, tx, u.ID); err != nil {
			return err
		}
		if err := f.Service.snapshot(ctx, tx, u.ID, nil); err != nil {
			return err
		}
		if err := store.ClearDirectoryVerification(ctx, tx, u.ID); err != nil {
			return err
		}
		return store.RevokeUserMCPTokens(ctx, tx, u.ID, f.Service.Clock.Now())
	})
}

func (f *Federation) openLDAPSession(ctx context.Context, s LDAPSettings, who ldap.Identity, source string) (Session, error) {
	session, err := f.Service.newSession()
	if err != nil {
		return Session{}, err
	}
	err = f.Service.combinedTx(ctx, func(tx *sql.Tx) error {
		if err := f.ldapVersionStill(ctx, tx, s.Version); err != nil {
			return err
		}
		claims, err := resolveLDAP(ctx, tx, s, &who, true)
		if err != nil {
			return err
		}
		u, err := store.GetUserByIdentity(ctx, tx, store.LDAPIdentityTenant, who.Subject)
		switch {
		case errors.Is(err, store.ErrNotFound):
			u = store.User{ID: store.NewID("usr"), Username: SourceLDAP + ":" + who.Subject, Role: string(who.Role),
				Created: f.Service.Clock.Now(), IDPTenant: store.LDAPIdentityTenant, IDPSubject: who.Subject, DisplayName: who.Login, IDPLogin: who.Login}
			if err := store.CreateUser(ctx, tx, u); err != nil {
				return err
			}
			if err := f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: u.ID, Action: "user.created", ObjectType: "user", ObjectID: u.ID,
				Detail: map[string]any{"role": u.Role, "by": SourceLDAP}}); err != nil {
				return err
			}
		case err != nil:
			return err
		case u.Disabled:
			return ldap.AccountRestriction
		default:
			if err := f.Service.directoryFacts(ctx, tx, &u, who.Login, who.Role); err != nil {
				return err
			}
			if u.IDPLogin != who.Login {
				if err := store.SetUserDirectoryLogin(ctx, tx, u.ID, who.Login); err != nil {
					return err
				}
				u.IDPLogin = who.Login
			}
		}
		if err := f.Service.snapshot(ctx, tx, u.ID, claims); err != nil {
			return err
		}
		groups := make([]string, 0, len(who.MatchedGroups))
		for _, matched := range who.MatchedGroups {
			groups = append(groups, matched.Group)
		}
		if err := f.Service.recordTeamSignIn(ctx, tx, &u, groups); err != nil {
			return err
		}
		if u.Role == string(authz.Scoped) && len(u.TeamGrants) == 0 {
			return ldap.NoRole
		}
		session.User = u
		session.Expires = f.Service.Clock.Now().Add(directorySession(s.SessionMinutes))
		if err := f.Service.storeSession(ctx, tx, &session, map[string]any{"method": SourceLDAP, "source": source}); err != nil {
			return err
		}
		return store.RecordDirectoryVerification(ctx, tx, u.ID, f.Service.Clock.Now())
	})
	if err != nil {
		return Session{}, err
	}
	return session, nil
}

func (f *Federation) ReauthenticateLDAP(ctx context.Context, user store.User, token, source, purpose string, password vault.Secret) error {
	s, err := f.LDAPSettings(ctx)
	if err != nil {
		return err
	}
	if !s.Active || UserSource(user) != SourceLDAP {
		return ErrCredentials
	}
	keys := ldapAttemptKeys(user.IDPLogin, source)
	if err := f.Service.slow(ctx, keys...); err != nil {
		return err
	}
	who, err := f.checkLDAP(ctx, s, user.IDPLogin, password, false)
	if who.Subject != "" && who.Subject != user.IDPSubject {
		err = ldap.AccountRestriction
	}
	if err == nil {
		err = f.confirmLDAP(ctx, s, user, who, token, source, purpose)
	}
	if err == ldap.NoRole || err == errNoLDAPAssignment {
		err = ldap.NoRole
		if clearErr := f.dropLDAPAccess(ctx, s.Version, user.IDPSubject); clearErr != nil {
			err = clearErr
		}
	}
	f.Service.count(err == nil, keys...)
	var reason ldap.Cause
	if errors.As(err, &reason) {
		if auditErr := f.ldapDenied(ctx, user.ID, "session.reauthenticate", source, s.Directory.CanonicalLogin(user.IDPLogin), err); auditErr != reason {
			return auditErr
		}
		return ErrCredentials
	}
	return err
}

func (f *Federation) confirmLDAP(ctx context.Context, settings LDAPSettings, original store.User, who ldap.Identity, token, source, purpose string) error {
	err := f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := f.ldapVersionStill(ctx, tx, settings.Version); err != nil {
			return err
		}
		user, err := f.ldapSessionStill(ctx, tx, original.ID, token)
		if err != nil {
			return err
		}
		if user.IDPSubject != who.Subject {
			return ldap.AccountRestriction
		}
		claims, err := resolveLDAP(ctx, tx, settings, &who, false)
		if err != nil {
			return err
		}
		if err := f.Service.snapshot(ctx, tx, user.ID, claims); err != nil {
			return err
		}
		if err := f.Service.directoryFacts(ctx, tx, &user, who.Login, who.Role); err != nil {
			return err
		}
		if err := store.RecordDirectoryVerification(ctx, tx, user.ID, f.Service.Clock.Now()); err != nil {
			return err
		}
		if original.Role != user.Role {
			return nil
		}
		return f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: user.ID, Action: "session.reauthenticate", ObjectType: "user", ObjectID: user.ID,
			Detail: map[string]any{"method": SourceLDAP, "for": purpose, "source": source}})
	})
	if err == nil && original.Role != string(who.Role) {
		return settingConflict("your directory role changed; reload the console and try again")
	}
	return err
}
