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
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const ldapBindPurpose = "ldap-bind"

func UserSource(u store.User) string {
	switch {
	case !u.External():
		return SourceLocal
	case store.IsLDAPRealm(u.IDPTenant):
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

// LDAPSettings reads the directory of one tenant or, with an empty tenant, the
// one of the installation.
func (f *Federation) LDAPSettings(ctx context.Context, tenant string) (LDAPSettings, error) {
	row, err := ldapRow(ctx, f.db(), tenant)
	if errors.Is(err, store.ErrNotFound) {
		return LDAPSettings{LDAPSignIn: store.LDAPSignIn{TenantID: tenant, SessionMinutes: store.DefaultSessionMinutes},
			Directory: ldap.Config{Mode: ldap.ADUPN, Transport: ldap.LDAPS, Servers: []string{}, Groups: []store.GroupRole{}}}, nil
	}
	if err != nil {
		return LDAPSettings{}, err
	}
	return readLDAPSettings(row)
}

func ldapRow(ctx context.Context, q store.Querier, tenant string) (store.LDAPSignIn, error) {
	if tenant != "" {
		return store.GetTenantLDAPSignIn(ctx, q, tenant)
	}
	return store.GetLDAPSignIn(ctx, q)
}

func readLDAPSettings(row store.LDAPSignIn) (LDAPSettings, error) {
	var config ldapStoredConfig
	if row.Config != "" && json.Unmarshal([]byte(row.Config), &config) != nil {
		return LDAPSettings{}, errors.New("LDAP settings could not be read")
	}
	return LDAPSettings{LDAPSignIn: row, Directory: config.Config, groupIDs: config.GroupIDs}, nil
}

func (f *Federation) normalizeLDAP(ctx context.Context, by LDAPAdmin, directory ldap.Config, minutes int) (ldap.Config, error) {
	normalized, err := directory.Normalize()
	if err != nil {
		return normalized, settingInvalid("%s", err)
	}
	if err := f.checkLDAPTargets(ctx, f.db(), by.Own, normalized.Groups); err != nil {
		return normalized, err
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

func (f *Federation) CheckConfigureLDAP(ctx context.Context, by LDAPAdmin, version *int64, config ldap.Config, minutes int, replace bool) error {
	if err := f.ldapAuthority(ctx, f.db(), by); err != nil {
		return err
	}
	normalized, err := f.normalizeLDAP(ctx, by, config, minutes)
	if err != nil {
		return err
	}
	old, err := f.LDAPSettings(ctx, by.tenant())
	if err != nil {
		return err
	}
	if err := f.sameLDAP(old.LDAPSignIn, version); err != nil {
		return err
	}
	return checkLDAPCredential(normalized, replace, old)
}

// sameLDAP refuses a change that was made for other settings than the stored
// ones; version 0 stands for none. A version names a connection and its state
// (nextLDAPVersion).
// Only a client of an ordinary installation may leave it out when it saves.
func (f *Federation) sameLDAP(row store.LDAPSignIn, version *int64) error {
	if version == nil {
		if !f.Service.PlatformOnly() {
			return nil
		}
		version = new(int64)
	}
	if row.Version != *version {
		return settingConflict("LDAP settings changed; reload them and try again")
	}
	return nil
}

// nextLDAPVersion follows the last version of a directory. It is the time in
// milliseconds, so that a platform that was restored from a backup does not
// count through the versions again that it gave out after that backup. The last
// version counts if the clock was set back.
func (f *Federation) nextLDAPVersion(last int64) int64 {
	return max(last+1, f.Service.Clock.Now().UnixMilli())
}

// ConfigureLDAP saves the settings that were opened with version.
func (f *Federation) ConfigureLDAP(ctx context.Context, by LDAPAdmin, version *int64, config ldap.Config, minutes int, dn, password vault.Secret) error {
	normalized, err := f.normalizeLDAP(ctx, by, config, minutes)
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
	return f.changeLDAP(ctx, by, func(tx *sql.Tx) (ldapEvent, error) {
		if !f.Service.PlatformOnly() {
			if err := legacySettingsWrite(ctx, tx); err != nil {
				return ldapEvent{}, err
			}
		}
		old, err := ldapRow(ctx, tx, by.tenant())
		missing := errors.Is(err, store.ErrNotFound)
		if err != nil && !missing {
			return ldapEvent{}, err
		}
		if err := f.sameLDAP(old, version); err != nil {
			return ldapEvent{}, err
		}
		if missing {
			if by.Own {
				old = store.LDAPSignIn{TenantID: by.Active, DirectoryID: store.NewDirectoryID()}
			}
			if old.Version, err = store.LastLDAPVersion(ctx, tx, by.tenant()); err != nil {
				return ldapEvent{}, err
			}
		}
		previous, err := readLDAPSettings(old)
		if err != nil {
			return ldapEvent{}, err
		}
		if err := checkLDAPCredential(normalized, replace, previous); err != nil {
			return ldapEvent{}, err
		}
		var groupIDs map[string]string
		if previous.Directory.Mode == normalized.Mode {
			groupIDs = normalized.RetainGroupIDs(previous.groupIDs)
		}
		data, err := json.Marshal(ldapStoredConfig{Config: normalized, GroupIDs: groupIDs})
		if err != nil {
			return ldapEvent{}, err
		}
		next := old
		var concerned []string
		if replace {
			next.BindSecretID, err = f.Keys.Put(ctx, tx, next.Realm(), ldapBindPurpose, credential)
			if err != nil {
				return ldapEvent{}, err
			}
		} else if normalized.Mode == ldap.ADUPN {
			next.BindSecretID = ""
		}
		if old.BindSecretID != "" && old.BindSecretID != next.BindSecretID {
			if err := store.DeleteSecret(ctx, tx, old.BindSecretID); err != nil {
				return ldapEvent{}, err
			}
		}
		next.Config, next.SessionMinutes = string(data), minutes
		if old.Config != next.Config || old.BindSecretID != next.BindSecretID || old.SessionMinutes != next.SessionMinutes {
			next.Version = f.nextLDAPVersion(next.Version)
			next.Active, next.Tested = false, time.Time{}
			if concerned, err = f.endLDAPAccess(ctx, tx, next.Realm(), by.Actor); err != nil {
				return ldapEvent{}, err
			}
		}
		if err := store.PutLDAPSignIn(ctx, tx, next); err != nil {
			return ldapEvent{}, err
		}
		return ldapEvent{"configured", LDAPSettings{LDAPSignIn: next, Directory: normalized}, replace, concerned}, nil
	})
}

func (f *Federation) LDAPTested(s LDAPSettings) bool {
	age := f.Service.Clock.Now().Sub(s.Tested)
	return s.Directory.CAPEM != "" && s.Directory.Pinned(s.groupIDs) &&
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
	if settings.TenantID != "" {
		return nil // a platform administrator can enter the tenant
	}
	return fallback(ctx, q)
}

func (f *Federation) CheckLDAPActive(ctx context.Context, by LDAPAdmin, version int64, active bool) error {
	if err := f.ldapAuthority(ctx, f.db(), by); err != nil {
		return err
	}
	s, err := f.LDAPSettings(ctx, by.tenant())
	if err != nil {
		return err
	}
	if err := f.sameLDAP(s.LDAPSignIn, &version); err != nil {
		return err
	}
	return f.maySetLDAPActive(ctx, f.db(), s, active)
}

func (f *Federation) SetLDAPActive(ctx context.Context, by LDAPAdmin, version int64, active bool) error {
	return f.changeLDAP(ctx, by, func(tx *sql.Tx) (ldapEvent, error) {
		row, err := ldapRow(ctx, tx, by.tenant())
		if err != nil {
			return ldapEvent{}, err
		}
		if err := f.sameLDAP(row, &version); err != nil {
			return ldapEvent{}, err
		}
		settings, err := readLDAPSettings(row)
		if err != nil {
			return ldapEvent{}, err
		}
		if err := f.maySetLDAPActive(ctx, tx, settings, active); err != nil {
			return ldapEvent{}, err
		}
		row.Version = f.nextLDAPVersion(row.Version)
		row.Active = active
		action := "activated"
		var concerned []string
		if !active {
			action = "deactivated"
			row.Tested = time.Time{}
			concerned, err = f.endLDAPAccess(ctx, tx, row.Realm(), by.Actor)
		} else if f.Service.PlatformOnly() {
			err = f.grantLDAP(ctx, tx, settings)
		}
		if err != nil {
			return ldapEvent{}, err
		}
		if err := store.PutLDAPSignIn(ctx, tx, row); err != nil {
			return ldapEvent{}, err
		}
		settings.LDAPSignIn = row
		return ldapEvent{action, settings, false, concerned}, nil
	})
}

func (f *Federation) removableLDAP(settings LDAPSettings, version int64) error {
	if err := f.sameLDAP(settings.LDAPSignIn, &version); err != nil {
		return err
	}
	if settings.Active {
		return settingConflict("switch off LDAP sign-in before removing the connection")
	}
	return nil
}

func (f *Federation) CheckRemoveLDAP(ctx context.Context, by LDAPAdmin, version int64) error {
	if err := f.ldapAuthority(ctx, f.db(), by); err != nil {
		return err
	}
	row, err := ldapRow(ctx, f.db(), by.tenant())
	if err != nil {
		return err
	}
	return f.removableLDAP(LDAPSettings{LDAPSignIn: row}, version)
}

// RemoveLDAP deletes the connection and its bind credential. The accounts stay,
// because history names them; without a connection nobody can sign in to them.
func (f *Federation) RemoveLDAP(ctx context.Context, by LDAPAdmin, version int64) error {
	return f.changeLDAP(ctx, by, func(tx *sql.Tx) (ldapEvent, error) {
		row, err := ldapRow(ctx, tx, by.tenant())
		if err != nil {
			return ldapEvent{}, err
		}
		settings, err := readLDAPSettings(row)
		if err != nil {
			return ldapEvent{}, err
		}
		if err := f.removableLDAP(settings, version); err != nil {
			return ldapEvent{}, err
		}
		concerned, err := f.endLDAPAccess(ctx, tx, row.Realm(), by.Actor)
		if err != nil {
			return ldapEvent{}, err
		}
		if err := store.DeleteLDAPSignIn(ctx, tx, row.TenantID); err != nil {
			return ldapEvent{}, err
		}
		return ldapEvent{"removed", settings, false, concerned}, nil
	})
}

func (f *Federation) endLDAPAccess(ctx context.Context, tx *sql.Tx, realm, actor string) ([]string, error) {
	if f.Service.PlatformOnly() {
		return f.endLDAPRealm(ctx, tx, realm, actor)
	}
	if err := store.DeleteLDAPSessions(ctx, tx); err != nil {
		return nil, err
	}
	return nil, store.RevokeLDAPMCPTokens(ctx, tx, f.Service.Clock.Now())
}

// ldapEvent is one change of the settings for the audit log.
type ldapEvent struct {
	action   string
	settings LDAPSettings
	replaced bool
	// concerned are the tenants that have to follow.
	concerned []string
}

func (e ldapEvent) audit(actor string) (audit.Event, error) {
	settings, replaced := e.settings, e.replaced
	d := settings.Directory
	fingerprints, err := d.CAFingerprints()
	if err != nil {
		return audit.Event{}, err
	}
	groups := make([]map[string]string, 0, len(d.Groups))
	for _, m := range d.Groups {
		group := map[string]string{"group": m.Group, "role": m.Role}
		if m.Target != "" {
			group["target"] = m.Target
		}
		groups = append(groups, group)
	}
	return audit.Event{Actor: actor, Action: "sign_in." + e.action, ObjectType: signInObjectType, ObjectID: SourceLDAP,
		Detail: map[string]any{"method": SourceLDAP, "servers": d.Servers, "transport": d.Transport, "caSHA256": fingerprints,
			"baseDn": d.BaseDN, "mode": d.Mode, "upnSuffix": d.UPNSuffix, "userAttribute": d.UserAttribute, "groupAttribute": d.GroupAttribute,
			"groups": groups, "directorySessionMinutes": settings.SessionMinutes, "configVersion": settings.Version, "bindCredentialReplaced": replaced}}, nil
}

func (f *Federation) ldapClient(ctx context.Context, tenant string) (ldap.Client, error) {
	if !f.Service.PlatformOnly() {
		return f.LDAP, nil
	}
	if f.LDAPClient == nil {
		return ldap.Client{}, ldap.Unreachable
	}
	return f.LDAPClient(ctx, tenant)
}

func (f *Federation) checkLDAP(ctx context.Context, s LDAPSettings, login string, password vault.Secret, testing bool) (ldap.Identity, error) {
	if !ldap.ValidPassword(password) {
		return ldap.Identity{}, ldap.InvalidCredentials
	}
	return f.askLDAP(ctx, s, func(client ldap.Client, cred vault.Secret) (ldap.Identity, error) {
		if testing {
			return client.Test(ctx, s.Directory, login, password, cred, s.groupIDs)
		}
		return client.Verify(ctx, s.Directory, login, password, cred, s.groupIDs)
	})
}

// LDAPUnchanged asks the directory whether a person still has the role they act
// with, before an earlier proof counts once more. Only a service account can
// ask without the person's password; without one the answer is always true, and
// the time a proof counts is the only limit. No answer or another one is false:
// the person confirms with the password, which settles their access.
func (f *Federation) LDAPUnchanged(ctx context.Context, user store.User, tenant string) bool {
	var s LDAPSettings
	var err error
	if f.Service.PlatformOnly() {
		s, err = f.ldapAt(ctx, f.db(), user.IDPTenant)
	} else {
		s, err = f.LDAPSettings(ctx, "")
	}
	if err != nil || !s.Active {
		return false
	}
	if s.Directory.Mode != ldap.SearchBind {
		return true
	}
	who, err := f.askLDAP(ctx, s, func(client ldap.Client, cred vault.Secret) (ldap.Identity, error) {
		return client.Lookup(ctx, s.Directory, user.IDPLogin, cred, s.groupIDs)
	})
	if err != nil && err != ldap.NoRole || who.Subject != user.IDPSubject {
		return false
	}
	if f.Service.PlatformOnly() {
		access, _, err := f.ldapAccess(ctx, f.db(), s, who)
		return err == nil && string(access.RoleFor(tenant)) == user.Role
	}
	same := false
	err = f.Service.DB.Read(ctx, func(tx *sql.Tx) error {
		_, err := resolveLDAP(ctx, tx, s, &who, false)
		same = err == nil && string(who.Role) == user.Role
		return err
	})
	return err == nil && same
}

func (f *Federation) askLDAP(ctx context.Context, s LDAPSettings, ask func(ldap.Client, vault.Secret) (ldap.Identity, error)) (ldap.Identity, error) {
	var cred vault.Secret
	if s.BindSecretID != "" {
		var err error
		cred, err = f.Keys.Get(ctx, f.db(), s.BindSecretID, s.Realm(), ldapBindPurpose)
		if err != nil {
			return ldap.Identity{}, ldap.ServiceBindFailed
		}
		defer cred.Zero()
	}
	client, err := f.ldapClient(ctx, s.TenantID)
	if err != nil {
		return ldap.Identity{}, err
	}
	client.Clock = f.Service.Clock
	if s.TenantID != "" {
		leave, err := f.Service.enterDirectory(ctx, s.TenantID)
		if err != nil {
			return ldap.Identity{}, err
		}
		defer leave()
	}
	return ask(client, cred)
}

// directoryChecks is how many connections to one tenant's directory are open at
// once. The server there is the tenant's choice, and each connection may cost
// the memory that ldap.maxAnswers allows. Others wait for their turn.
const directoryChecks = 4

func (s *Service) enterDirectory(ctx context.Context, tenant string) (leave func(), err error) {
	s.mu.Lock()
	turns := s.directories[tenant]
	if turns == nil {
		if s.directories == nil {
			s.directories = map[string]chan struct{}{}
		}
		turns = make(chan struct{}, directoryChecks)
		s.directories[tenant] = turns
	}
	s.mu.Unlock()
	select {
	case turns <- struct{}{}:
		return func() { <-turns }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ldapAttempt counts failures for one name in one directory. In tenant mode an
// address is counted for each directory as well: a directory that is down, or
// somebody who tries names in it, slows down no other one.
func (f *Federation) ldapAttempt(realm, login, source string) attempt {
	if len(login) > 384 {
		login = login[:384]
	}
	account, address := realm+":"+digest(strings.ToLower(strings.TrimSpace(login))), ratelimit.SourceKey(source)
	if f.Service.PlatformOnly() {
		address = realm + ":" + address
	}
	return attempt{tight: account + "\x00" + address, wide: []string{account, "source:" + address}}
}

func (f *Federation) ldapDenied(ctx context.Context, actor, action, tenant, source, login string, err error) error {
	var reason ldap.Cause
	if !errors.As(err, &reason) {
		return err
	}
	if len(login) > 64 {
		login = login[:64]
	}
	detail := map[string]any{"method": SourceLDAP, "reason": string(reason), "source": source, "username": login}
	if tenant != "" {
		detail["tenant"] = tenant
	}
	if err := f.Service.Audit.Aggregate(ctx, audit.Event{Actor: actor, Action: action, Outcome: audit.OutcomeDenied, Detail: detail}); err != nil {
		return err
	}
	return reason
}

func (f *Federation) TestLDAP(ctx context.Context, by LDAPAdmin, source, login string, password vault.Secret) (ldap.Identity, error) {
	actor := by.Actor
	if err := f.ldapAuthority(ctx, f.db(), by); err != nil {
		return ldap.Identity{}, err
	}
	s, err := f.LDAPSettings(ctx, by.tenant())
	if err != nil {
		return ldap.Identity{}, err
	}
	if s.Version == 0 {
		return ldap.Identity{}, settingConflict("save the LDAP settings first")
	}
	canonical := s.Directory.CanonicalLogin(login)
	counted := f.ldapAttempt(s.Realm(), canonical, source)
	if err := f.Service.slow(ctx, counted); err != nil {
		return ldap.Identity{}, err
	}
	who, err := f.checkLDAP(ctx, s, login, password, true)
	f.Service.count(err == nil, counted)
	if err != nil {
		return ldap.Identity{}, f.ldapDenied(ctx, actor, "sign_in.tested", s.TenantID, source, canonical, err)
	}
	err = f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		if f.Service.PlatformOnly() {
			if err := f.ldapAuthority(ctx, tx, by); err != nil {
				return err
			}
		} else {
			u, err := f.ldapSessionStill(ctx, tx, actor, by.Token)
			if err != nil {
				return err
			}
			if !authz.Allow(authz.Role(u.Role), authz.Manage) {
				return authz.ErrRole
			}
		}
		row, err := ldapRow(ctx, tx, by.tenant())
		if err != nil {
			return err
		}
		if row.DirectoryID != s.DirectoryID || row.Version != s.Version || row.Config != s.Config {
			return settingConflict("LDAP settings changed during the test; test again")
		}
		target, err := store.AccessTarget(ctx, tx)
		if err != nil {
			return err
		}
		if target != "" && !f.Service.PlatformOnly() {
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
		e, err := ldapEvent{"tested", s, false, nil}.audit(actor)
		if err != nil {
			return err
		}
		return f.Service.Audit.AppendTx(ctx, tx, by.describe(e))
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
	s, err := f.LDAPSettings(ctx, "")
	if err != nil {
		return Session{}, err
	}
	if !s.Active {
		return Session{}, ErrCredentials
	}
	countName := s.Directory.CanonicalLogin(login)
	counted := f.ldapAttempt(s.Realm(), countName, source)
	if err := f.Service.slow(ctx, counted); err != nil {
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
	f.Service.count(err == nil, counted)
	if err != nil {
		var reason ldap.Cause
		if errors.As(err, &reason) {
			if auditErr := f.ldapDenied(ctx, "anonymous", "session.sign_in", "", source, countName, err); auditErr != reason {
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
		session.proof = Confirmation{Method: SourceLDAP, At: f.Service.Clock.Now()}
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
	s, err := f.LDAPSettings(ctx, "")
	if err != nil {
		return err
	}
	if !s.Active || user.IDPTenant != s.Realm() {
		return ErrCredentials
	}
	counted := confirmAttempt(user.ID)
	if err := f.Service.slow(ctx, counted); err != nil {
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
	f.Service.count(err == nil, counted)
	var reason ldap.Cause
	if errors.As(err, &reason) {
		if auditErr := f.ldapDenied(ctx, user.ID, "session.reauthenticate", "", source, s.Directory.CanonicalLogin(user.IDPLogin), err); auditErr != reason {
			return auditErr
		}
		return refusedLDAP(reason)
	}
	return err
}

// refusedLDAP says to a person who is signed in whether the directory refused
// their password or could not be asked.
func refusedLDAP(reason ldap.Cause) error {
	switch reason {
	case ldap.Unreachable, ldap.TLSFailure, ldap.Timeout, ldap.ServiceBindFailed, ldap.LookupFailed, ldap.AddressRefused:
		return ErrDirectoryDown
	}
	return ErrCredentials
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
