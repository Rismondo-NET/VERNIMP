package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/ratelimit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// LDAP sign-in with tenants. There are two kinds of directory, and both can be
// in use at once:
//
//   - The installation's directory. A platform administrator sets it up, and
//     each of its groups gives a role in one named tenant or on the platform.
//   - The directory of one tenant. The administrators of that tenant set it
//     up, and its groups give roles in that tenant only (directoryAccess).
//
// Everything about them is on the platform, where the accounts, the sessions
// and the role mappings are. A person names the directory at sign-in by its
// code, so a password goes to exactly one directory. The mappings of a
// directory exist only while it is active.

// LDAPAdmin says who works on the settings of which directory. In an ordinary
// installation only Actor and Token count.
type LDAPAdmin struct {
	Actor, Token string
	// Active is the tenant of the session.
	Active string
	// Own means the directory of that tenant, otherwise the installation's.
	Own bool
	// Proof is the confirmation of a change in tenant mode.
	Proof *TenantProof
}

func (by LDAPAdmin) tenant() string {
	if by.Own {
		return by.Active
	}
	return ""
}

func (by LDAPAdmin) describe(e audit.Event) audit.Event {
	if by.Own {
		e.Detail["tenant"] = by.Active
	}
	if by.Proof != nil {
		e.Detail["confirmationId"] = by.Proof.ID
	}
	return e
}

// ldapAuthority checks in tenant mode that the person may work on the
// directory at this moment. The administrators of a tenant decide about its own
// directory: it can only give roles they can give already. The installation's
// directory reaches every tenant and needs a platform administrator.
func (f *Federation) ldapAuthority(ctx context.Context, q store.Querier, by LDAPAdmin) error {
	if !f.Service.PlatformOnly() {
		if by.Own {
			return store.ErrNotFound
		}
		return nil
	}
	if by.Token == "" || len(by.Token) > 128 || by.Active == "" {
		return ErrSession
	}
	id, _, err := f.Service.tenantActor(ctx, q, digest(by.Token), by.Actor, by.Active)
	if err != nil {
		return err
	}
	if by.Own && id.user.Role != string(authz.Admin) || !by.Own && !id.PlatformAdmin {
		return authz.ErrRole
	}
	return nil
}

// ReadLDAP is LDAPSettings for a person who may see them.
func (f *Federation) ReadLDAP(ctx context.Context, by LDAPAdmin) (LDAPSettings, error) {
	if err := f.ldapAuthority(ctx, f.db(), by); err != nil {
		return LDAPSettings{}, err
	}
	return f.LDAPSettings(ctx, by.tenant())
}

// checkLDAPTargets says where the groups may give a role. The form follows the
// same rules, and directoryAccess enforces the first one once more.
func (f *Federation) checkLDAPTargets(ctx context.Context, q store.Querier, own bool, groups []store.GroupRole) error {
	for _, g := range groups {
		if !f.Service.PlatformOnly() || own {
			if g.Target != "" {
				return settingInvalid("the groups of this directory give roles here only; leave out the tenant")
			}
		} else if g.Target == store.PlatformTarget {
			if g.Role != string(authz.Admin) {
				return settingInvalid("a group can only be an administrator of the whole installation, not have another role there")
			}
		} else if t, err := store.GetTenant(ctx, q, g.Target); errors.Is(err, store.ErrNotFound) || err == nil && t.State == "deleted" {
			return settingInvalid("choose an existing tenant for the group %s", g.Group)
		} else if err != nil {
			return err
		}
		if f.Service.PlatformOnly() && g.Role == string(authz.Scoped) {
			return settingInvalid("team access through LDAP groups is not available with tenants; choose another role for the group %s", g.Group)
		}
	}
	return nil
}

// grantLDAP writes the role mappings of a directory that is being activated.
func (f *Federation) grantLDAP(ctx context.Context, tx *sql.Tx, s LDAPSettings) error {
	if err := f.checkLDAPTargets(ctx, tx, s.TenantID != "", s.Directory.Groups); err != nil {
		return err
	}
	if err := store.RemoveLDAPMappings(ctx, tx, s.Realm()); err != nil {
		return err
	}
	type grant struct{ target, id string }
	roles, names := map[grant]authz.Role{}, map[grant]string{}
	var order []grant
	for _, g := range s.Directory.Groups {
		at := grant{g.Target, s.groupIDs[g.Group]}
		if s.TenantID != "" {
			at.target = s.TenantID
		}
		if at.id == "" {
			return ldap.GroupIdentity
		}
		if _, known := roles[at]; !known {
			order = append(order, at)
			names[at] = strings.TrimSpace(g.Group)
		}
		roles[at] = directory.Highest(roles[at], authz.Role(g.Role))
	}
	for _, at := range order {
		err := store.CreateTenantRoleMapping(ctx, tx, store.TenantRoleMapping{DirectoryClaim: store.LDAPGroupClaim(s.Realm(), at.id),
			Target: at.target, DisplayName: names[at], Role: string(roles[at]), Created: f.Service.Clock.Now()})
		if errors.Is(err, store.ErrConflict) {
			// The mappings of this directory were removed above, so the limit for
			// one directory depends on this list alone.
			if s.TenantID != "" || len(order) > 32 {
				return settingConflict("one directory can map 32 groups; remove some of them first")
			}
			return settingConflict("the directories that are not of one tenant can map 1024 groups together; remove some of them first")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// changeLDAP runs one change of the settings with its audit entry.
func (f *Federation) changeLDAP(ctx context.Context, by LDAPAdmin, change func(*sql.Tx) (ldapEvent, error)) error {
	s := f.Service
	if !s.PlatformOnly() {
		return s.combinedTx(ctx, func(tx *sql.Tx) error {
			if err := f.ldapAuthority(ctx, tx, by); err != nil {
				return err
			}
			if err := requirePlatformAdmin(ctx, tx, by.Actor); err != nil {
				return err
			}
			made, err := change(tx)
			if err != nil {
				return err
			}
			e, err := made.audit(by.Actor)
			if err != nil {
				return err
			}
			return s.Audit.AppendTx(ctx, tx, e)
		})
	}
	ctx = audit.WithoutActingTeam(ctx)
	var own *TenantDatabase
	if by.Own {
		// The tenant's own journal shows who changes its sign-in, so the change
		// needs the tenant to be open. It needs no other one.
		if f.Tenant == nil {
			return ErrTenantBusy
		}
		cell, release, open, err := f.Tenant(ctx, by.Active)
		if err != nil {
			return err
		}
		if !open {
			return ErrTenantBusy
		}
		defer release()
		own = &cell
	}
	var tenants []string
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := by.Proof.spentFor(tx, by); err != nil {
			return err
		}
		if err := f.ldapAuthority(ctx, tx, by); err != nil {
			return err
		}
		if own != nil && (own.ID != by.Active || !s.Audit.MatchesTenant(ctx, tx, own.ID, own.DB, own.Audit)) {
			return store.ErrConflict
		}
		made, err := change(tx)
		if err != nil {
			return err
		}
		tenants = made.concerned
		e, err := made.audit(by.Actor)
		if err != nil {
			return err
		}
		e = by.describe(e)
		e.Detail["correlationId"] = store.NewID("pair")
		if err := s.Audit.AppendTx(ctx, tx, e); err != nil || own == nil {
			return err
		}
		// The entry in the tenant's log follows from this one in settleTenant.
		s.owe(own.ID, false)
		if !slices.Contains(tenants, own.ID) {
			tenants = append(tenants, own.ID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	f.followUp(ctx, tenants)
	return nil
}

// spentFor admits the one platform transaction that acts on the proof.
func (p *TenantProof) spentFor(tx *sql.Tx, by LDAPAdmin) error {
	if p == nil || p.service == nil || p.personal || p.hash != digest(by.Token) || p.user.ID != by.Actor || p.tenant != by.Active || !p.used.CompareAndSwap(nil, tx) {
		return ErrSession
	}
	return nil
}

// noDirectoryRole is why a directory's account loses a role in a tenant.
const noDirectoryRole = "the directory no longer gives this role"

// endLDAPRealm ends on the platform what the accounts of a directory hold: the
// role mappings, the verified groups, every session and every open
// confirmation. It returns the tenants that have to follow.
func (f *Federation) endLDAPRealm(ctx context.Context, tx *sql.Tx, realm, actor string) ([]string, error) {
	ids, err := store.LDAPUsers(ctx, tx, realm)
	if err != nil {
		return nil, err
	}
	type holder struct {
		store.User
		access directory.Targets
	}
	users := make([]holder, 0, len(ids))
	for _, id := range ids {
		u, err := store.GetUser(ctx, tx, id)
		if err != nil {
			return nil, err
		}
		access, err := storedAccess(ctx, tx, u)
		if err != nil {
			return nil, err
		}
		users = append(users, holder{u, access})
	}
	if err := store.RemoveLDAPMappings(ctx, tx, realm); err != nil {
		return nil, err
	}
	var tenants []string
	for _, u := range users {
		if err := f.endDirectoryAccount(ctx, tx, u.ID); err != nil {
			return nil, err
		}
		concerned, err := f.Service.recordWithdrawal(ctx, tx, actor, noDirectoryRole, u.User, u.access, nil)
		if err != nil {
			return nil, err
		}
		tenants = append(tenants, concerned...)
	}
	slices.Sort(tenants)
	return slices.Compact(tenants), nil
}

func (f *Federation) endDirectoryAccount(ctx context.Context, tx *sql.Tx, id string) error {
	if err := f.Service.revokeDirectory(ctx, tx, id); err != nil {
		return err
	}
	return store.DeleteOpenConfirmations(ctx, tx, id)
}

// ldapAt reads the active directory that a realm names, or refuses in the same
// way for one that does not exist, is switched off or belongs to a tenant that
// is not active.
func (f *Federation) ldapAt(ctx context.Context, q store.Querier, realm string) (LDAPSettings, error) {
	row, err := store.LDAPSignInOf(ctx, q, realm)
	if errors.Is(err, store.ErrNotFound) || err == nil && !row.Active {
		return LDAPSettings{}, ErrCredentials
	}
	if err != nil {
		return LDAPSettings{}, err
	}
	if row.TenantID != "" {
		t, err := store.GetTenant(ctx, q, row.TenantID)
		if err != nil {
			return LDAPSettings{}, err
		}
		held, err := store.TenantSuspendingNow(ctx, q, row.TenantID)
		if err != nil {
			return LDAPSettings{}, err
		}
		if held || t.State != "active" {
			return LDAPSettings{}, ErrCredentials
		}
	}
	return readLDAPSettings(row)
}

// ldapStill refuses an answer of the directory that was asked with settings
// which have changed since.
func (f *Federation) ldapStill(ctx context.Context, q store.Querier, s LDAPSettings) error {
	now, err := f.ldapAt(ctx, q, s.Realm())
	if err == ErrCredentials || err == nil && now.Version != s.Version {
		return ldap.AccountRestriction
	}
	return err
}

func directoryRealm(code string) string {
	if code = strings.ToLower(strings.TrimSpace(code)); code != "" {
		return store.LDAPIdentityTenant + ":" + code
	}
	return store.LDAPIdentityTenant
}

// LDAPDirectoryTenant names the tenant whose directory gets the password at a
// sign-in with this code. It is empty for a code that nobody can sign in with,
// for whatever reason, and says no more than a sign-in would.
func (f *Federation) LDAPDirectoryTenant(ctx context.Context, code string) (string, error) {
	if strings.TrimSpace(code) == "" || len(code) > 64 {
		return "", nil
	}
	s, err := f.ldapAt(ctx, f.db(), directoryRealm(code))
	if err == ErrCredentials {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	t, err := store.GetTenant(ctx, f.db(), s.TenantID)
	return t.Name, err
}

// LoginTenantLDAP signs in through the directory with this code, or through
// the installation's directory without one. Only that directory is asked. A
// wrong code, a directory that is switched off, a tenant that is not active
// and a wrong password have the same answer.
func (f *Federation) LoginTenantLDAP(ctx context.Context, code, login string, password vault.Secret, source string) (Session, error) {
	if !f.Service.PlatformOnly() {
		return Session{}, store.ErrNotFound
	}
	s, err := f.ldapAt(ctx, f.db(), directoryRealm(code))
	if err == ErrCredentials {
		// Not counted by code: a made-up code must not fill the table.
		counted := attempt{tight: "ldap:?\x00" + ratelimit.SourceKey(source)}
		if err := f.Service.slow(ctx, counted); err != nil {
			return Session{}, err
		}
		f.Service.count(false, counted)
		if err := f.ldapDenied(ctx, "anonymous", "session.sign_in", "", source, ldap.Config{}.CanonicalLogin(login), ldap.InvalidCredentials); err != ldap.InvalidCredentials {
			return Session{}, err
		}
		return Session{}, ErrCredentials
	}
	if err != nil {
		return Session{}, err
	}
	name := s.Directory.CanonicalLogin(login)
	counted := f.ldapAttempt(s.Realm(), name, source)
	if err := f.Service.slow(ctx, counted); err != nil {
		return Session{}, err
	}
	who, err := f.checkLDAP(ctx, s, login, password, false)
	var session Session
	if err == nil || err == ldap.NoRole {
		session, err = f.openTenantLDAPSession(ctx, s, who, source)
	}
	f.Service.count(err == nil, counted)
	var reason ldap.Cause
	if errors.As(err, &reason) {
		if err := f.ldapDenied(ctx, "anonymous", "session.sign_in", s.TenantID, source, name, reason); err != reason {
			return Session{}, err
		}
		return Session{}, ErrCredentials
	}
	return session, err
}

// settleLDAP stores what the directory has just confirmed about an account and
// takes away what that no longer supports. access is what is left; without any
// role the caller refuses, but must still commit. tenants have to follow then.
func (f *Federation) settleLDAP(ctx context.Context, tx *sql.Tx, s LDAPSettings, u store.User, who ldap.Identity) (access directory.Targets, tenants []string, err error) {
	before, err := storedAccess(ctx, tx, u)
	if err != nil {
		return nil, nil, err
	}
	access, claims, err := f.ldapAccess(ctx, tx, s, who)
	if err != nil {
		return nil, nil, err
	}
	if assigned(access) {
		if err := f.Service.snapshot(ctx, tx, u.ID, claims); err != nil {
			return nil, nil, err
		}
		if err := store.RecordDirectoryVerification(ctx, tx, u.ID, f.Service.Clock.Now()); err != nil {
			return nil, nil, err
		}
	} else if err := f.endDirectoryAccount(ctx, tx, u.ID); err != nil {
		return nil, nil, err
	}
	tenants, err = f.Service.recordWithdrawal(ctx, tx, u.ID, noDirectoryRole, u, before, access)
	return access, tenants, err
}

func assigned(access directory.Targets) bool {
	for _, role := range access {
		if authz.ValidAccountRole(role) {
			return true
		}
	}
	return false
}

func (f *Federation) ldapAccess(ctx context.Context, q store.Querier, s LDAPSettings, who ldap.Identity) (directory.Targets, []store.DirectoryClaim, error) {
	claims, err := ldapClaims(s, who)
	if err != nil {
		return nil, nil, err
	}
	access, err := directoryAccess(ctx, q, s.Realm(), claims)
	return access, claims, err
}

// openTenantLDAPSession turns the answer of a directory into a session. What
// the answer takes away is committed first, on its own: it counts even if no
// session can be opened, for example because no tenant that is left is open.
func (f *Federation) openTenantLDAPSession(ctx context.Context, s LDAPSettings, who ldap.Identity, source string) (Session, error) {
	session, err := f.Service.newSession()
	if err != nil {
		return Session{}, err
	}
	ctx = audit.WithoutActingTeam(ctx)
	settled, err := f.settleSignIn(ctx, s, who)
	if err != nil {
		return Session{}, err
	}
	again := false
	err = f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := f.ldapStill(ctx, tx, s); err != nil {
			return err
		}
		u, err := store.GetUserByIdentity(ctx, tx, s.Realm(), who.Subject)
		switch {
		case errors.Is(err, store.ErrNotFound):
			if u, err = f.createLDAPUser(ctx, tx, s, who); err != nil {
				return err
			}
		case err != nil:
			return err
		case !settled:
			again = true // another sign-in created the account in the meantime
			return nil
		case u.Disabled || u.Retired:
			return ldap.AccountRestriction
		}
		session.User = u
		session.Expires = f.Service.Clock.Now().Add(directorySession(s.SessionMinutes))
		session.proof = Confirmation{Method: SourceLDAP, At: f.Service.Clock.Now()}
		detail := map[string]any{"method": SourceLDAP, "source": source}
		if s.TenantID != "" {
			detail["directoryTenant"] = s.TenantID
		}
		err = f.Service.storeSession(ctx, tx, &session, detail)
		if errors.Is(err, ErrCredentials) {
			return ldap.AccountRestriction // assigned, but to no active tenant
		}
		return err
	})
	if err != nil {
		return Session{}, err
	}
	if again {
		return f.openTenantLDAPSession(ctx, s, who, source)
	}
	return session, nil
}

// settleSignIn commits what the directory has just confirmed about a known
// account. It reports false for a person who has none yet.
func (f *Federation) settleSignIn(ctx context.Context, s LDAPSettings, who ldap.Identity) (known bool, err error) {
	var refused error
	var tenants []string
	err = f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := f.ldapStill(ctx, tx, s); err != nil {
			return err
		}
		u, err := store.GetUserByIdentity(ctx, tx, s.Realm(), who.Subject)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		known = true
		if u.Disabled || u.Retired {
			return ldap.AccountRestriction
		}
		var access directory.Targets
		if access, tenants, err = f.settleLDAP(ctx, tx, s, u, who); err != nil {
			return err
		}
		if !assigned(access) {
			refused = ldap.NoRole
			return nil
		}
		role, err := f.projectedRole(ctx, tx, access)
		if err != nil {
			return err
		}
		if err := f.Service.directoryFacts(ctx, tx, &u, who.Login, role); err != nil {
			return err
		}
		if u.IDPLogin != who.Login {
			return store.SetUserDirectoryLogin(ctx, tx, u.ID, who.Login)
		}
		return nil
	})
	if err != nil {
		return known, err
	}
	f.followUp(ctx, tenants)
	return known, refused
}

// projectedRole is what users.role says. It follows the default tenant and
// opens nothing by itself.
func (f *Federation) projectedRole(ctx context.Context, tx *sql.Tx, access directory.Targets) (authz.Role, error) {
	projection, err := f.Service.sessionProjection(ctx, tx)
	if err != nil {
		return "", err
	}
	if role := access.RoleFor(projection); authz.ValidAccountRole(role) {
		return role, nil
	}
	return authz.Requester, nil
}

// createLDAPUser adds the account of a person who signs in for the first time.
func (f *Federation) createLDAPUser(ctx context.Context, tx *sql.Tx, s LDAPSettings, who ldap.Identity) (store.User, error) {
	access, claims, err := f.ldapAccess(ctx, tx, s, who)
	if err != nil {
		return store.User{}, err
	}
	if !assigned(access) {
		return store.User{}, ldap.NoRole
	}
	role, err := f.projectedRole(ctx, tx, access)
	if err != nil {
		return store.User{}, err
	}
	u := store.User{ID: store.NewID("usr"), Username: s.Realm() + ":" + who.Subject, Role: string(role), Created: f.Service.Clock.Now(),
		IDPTenant: s.Realm(), IDPSubject: who.Subject, DisplayName: who.Login, IDPLogin: who.Login}
	if err := store.CreateUser(ctx, tx, u); err != nil {
		return store.User{}, err
	}
	detail := map[string]any{"by": SourceLDAP}
	if s.TenantID != "" {
		detail["tenant"] = s.TenantID
	}
	if err := f.Service.Audit.AppendTx(ctx, tx, audit.Event{Actor: u.ID, Action: "user.created", ObjectType: "user", ObjectID: u.ID, Detail: detail}); err != nil {
		return store.User{}, err
	}
	if err := f.Service.snapshot(ctx, tx, u.ID, claims); err != nil {
		return store.User{}, err
	}
	return u, store.RecordDirectoryVerification(ctx, tx, u.ID, f.Service.Clock.Now())
}

// SpendLDAP asks the account's own directory for the password again and uses
// the answer, once, for exactly this action.
func (f *Federation) SpendLDAP(ctx context.Context, token string, user store.User, a TenantAction, source string, password vault.Secret) (*TenantProof, error) {
	s := f.Service
	if !s.PlatformOnly() || UserSource(user) != SourceLDAP || a.TenantID == "" {
		return nil, ErrSession
	}
	settings, err := f.ldapAt(ctx, f.db(), user.IDPTenant)
	if err != nil {
		return nil, err
	}
	counted := confirmAttempt(user.ID)
	if err := s.slow(ctx, counted); err != nil {
		return nil, err
	}
	who, err := f.checkLDAP(ctx, settings, user.IDPLogin, password, false)
	if who.Subject != "" && who.Subject != user.IDPSubject {
		err = ldap.AccountRestriction
	}
	if err == nil || err == ldap.NoRole {
		err = f.refreshLDAP(ctx, settings, user, who, a.TenantID)
	}
	var p *TenantProof
	if err == nil {
		p, err = s.spend(ctx, token, user, a, SourceLDAP, source, func(_ *TenantProof, tx *sql.Tx, _ string) (bool, error) {
			return true, f.ldapStill(ctx, tx, settings)
		})
	}
	s.count(err == nil, counted)
	var reason ldap.Cause
	if errors.As(err, &reason) {
		if err := f.ldapDenied(ctx, user.ID, "session.reauthenticate", a.TenantID, source, settings.Directory.CanonicalLogin(user.IDPLogin), reason); err != reason {
			return nil, err
		}
		return nil, refusedLDAP(reason)
	}
	return p, err
}

// refreshLDAP applies the groups that a confirmation has just read. A person
// whose role in this tenant changed does not confirm with the old one.
func (f *Federation) refreshLDAP(ctx context.Context, s LDAPSettings, user store.User, who ldap.Identity, tenant string) error {
	ctx = audit.WithoutActingTeam(ctx)
	var refused error
	var tenants []string
	err := f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := f.ldapStill(ctx, tx, s); err != nil {
			return err
		}
		u, err := store.GetUser(ctx, tx, user.ID)
		if err != nil {
			return err
		}
		if u.IDPTenant != s.Realm() || u.IDPSubject != who.Subject || u.Disabled || u.Retired {
			return ldap.AccountRestriction
		}
		var access directory.Targets
		if access, tenants, err = f.settleLDAP(ctx, tx, s, u, who); err != nil {
			return err
		}
		if !assigned(access) {
			refused = ldap.NoRole
			return nil
		}
		if string(access.RoleFor(tenant)) != user.Role {
			refused = settingConflict("your directory role changed; reload the console and try again")
		}
		return nil
	})
	if err != nil {
		return err
	}
	f.followUp(ctx, tenants)
	return refused
}
