package authn

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A converted multi-user installation keeps its Microsoft Entra sign-in
// (OIDC or SAML), its directory accounts and its role mappings. It is marked
// by the second row of the platform journal, written by
// PrepareAccountMigration on the default tenant. Directory accounts carry no
// static membership. Each session needs a fresh verified answer. Any grant
// for the default tenant must match the account's stored projection.

func convertedMarker() string {
	data, _ := json.Marshal(map[string]any{DirectoryMigrationKey: true})
	return string(data)
}

// convertedTarget returns the default tenant of an activated platform that
// was prepared as a converted directory profile.
func convertedTarget(ctx context.Context, q store.Querier) (string, bool) {
	target, err := sessionTargetFor(ctx, q, true)
	if err != nil || target == "" {
		return "", false
	}
	const marker = `SELECT EXISTS(SELECT 1 FROM main.audit_log WHERE seq=2 AND CAST(action AS TEXT)='access.prepared'
 AND CAST(object_type AS TEXT)='tenant' AND CAST(object_id AS TEXT)=? AND CAST(outcome AS TEXT)='ok' AND CAST(detail AS TEXT)=?)`
	var ok bool
	if q.QueryRowContext(ctx, marker, target, convertedMarker()).Scan(&ok) != nil || !ok {
		return "", false
	}
	return target, true
}

// ConvertedDirectory reports whether this platform-only service serves the
// converted directory sign-in. It decides routing only, never access.
func (f *Federation) ConvertedDirectory(ctx context.Context) bool {
	if f == nil || f.Service == nil || !f.Service.PlatformOnly() {
		return false
	}
	s, err := f.Settings(ctx)
	if err != nil || !s.Active || (s.Protocol != store.SignInProtocolOIDC && s.Protocol != store.SignInProtocolSAML) {
		return false
	}
	_, ok := convertedTarget(ctx, f.db())
	return ok
}

// The browser binding of a converted flow differs from the ordinary and the
// split SAML bindings, so no other callback can claim it.
func convertedBinding(cookie, state string) string {
	return hex.EncodeToString(deriveBytes(cookie, "converted-browser:"+state))
}

func convertedDepartureReady(ctx context.Context, tx *sql.Tx, s store.SignInSettings) bool {
	current, err := signInSettings(ctx, tx)
	if err != nil || !current.Active || current.Version != s.Version || current.Protocol != s.Protocol {
		return false
	}
	_, ok := convertedTarget(ctx, tx)
	return ok
}

// StartConvertedSignIn begins the sign-in of a person with no session on a
// converted platform, with either configured protocol.
func (f *Federation) StartConvertedSignIn(ctx context.Context) (Departure, error) {
	if !f.Service.PlatformOnly() {
		return Departure{}, store.ErrConflict
	}
	s, err := f.Settings(ctx)
	if err != nil {
		return Departure{}, err
	}
	if !s.Active {
		return Departure{}, entraid.Refuse(entraid.NotConfigured)
	}
	if _, ok := convertedTarget(ctx, f.db()); !ok {
		return Departure{}, store.ErrConflict
	}
	return f.departWith(ctx, s, store.SignInFlow{Purpose: PurposeSignIn, CredentialID: s.SecretID}, "", true)
}

// ConvertedAccess is what a verified answer grants, resolved inside the
// platform transaction: the active tenants and their roles, and whether the
// session is a platform administrator.
type ConvertedAccess struct {
	DefaultTenant string
	Tenants       map[string]authz.Role
	PlatformAdmin bool
}

// ConvertedSignInPlan belongs to the owner of the live platform and cells.
// Check runs inside the platform writer after the identity, its projection
// and its grants have been verified, and before any session, snapshot or
// journal row is written. Check each reached cell's fence, the migrated
// identity in the original cell and absence of independent access in added
// cells. Never mutate or commit the platform transaction here.
type ConvertedSignInPlan struct {
	Check func(context.Context, *sql.Tx, store.User, ConvertedAccess) error
}

// SignInConverted finishes a converted-profile flow. Refusals are in the
// Arrival; the error is for failures of this server. Never issue a cookie on
// an error.
func (f *Federation) SignInConverted(ctx context.Context, in Callback, p ConvertedSignInPlan) (Arrival, error) {
	if p.Check == nil || f.Service == nil || !f.Service.PlatformOnly() {
		return Arrival{}, store.ErrConflict
	}
	if in.State == "" || len(in.State) > 128 || in.Cookie == "" || len(in.Cookie) > 128 {
		return f.refuseUnknown(ctx, in)
	}
	flow, err := store.GetSignInFlowByState(ctx, f.db(), digest(in.State))
	if errors.Is(err, store.ErrNotFound) {
		return f.refuseUnknown(ctx, in)
	}
	if err != nil {
		return Arrival{}, err
	}
	if subtle.ConstantTimeCompare([]byte(flow.BindingHash), []byte(convertedBinding(in.Cookie, in.State))) != 1 ||
		flow.Purpose != PurposeSignIn || flow.UserID != "" || flow.SessionHash != "" ||
		strings.HasPrefix(flow.CredentialID, "saml:") != (in.SAMLResponse != "") {
		return f.refuseUnknown(ctx, in)
	}
	claimed, err := store.ClaimSignInFlow(ctx, f.db(), flow.ID, f.Service.Clock.Now())
	if err != nil {
		return Arrival{}, err
	}
	if !claimed {
		return f.refuseUnknown(ctx, in)
	}
	out := Arrival{Purpose: flow.Purpose, FlowID: flow.ID}
	err = f.convertedSignIn(ctx, flow, in, p, &out)
	return f.finish(ctx, flow, in, out, err)
}

// convertedAccount accepts only an ordinary directory account that the
// conversion carried over: never a platform SAML guest, a local or LDAP
// account, or one with a static membership.
func convertedAccount(ctx context.Context, q store.Querier, u store.User, who entraid.Identity) bool {
	if UserSource(u) != SourceDirectory || u.IDPTenant != who.Tenant || u.IDPSubject != who.Subject || u.PasswordHash != "" || u.IDPLogin != "" ||
		u.Username != SourceDirectory+":"+who.Tenant+":"+who.Subject || strings.HasPrefix(u.Username, "platform-saml:") || !platformSAMLSessionAllowed(ctx, q, u) {
		return false
	}
	const query = `SELECT (SELECT count(*) FROM main.users WHERE CAST(id AS TEXT)=?1
 OR (CAST(idp_tenant AS TEXT) COLLATE NOCASE=?2 AND CAST(idp_subject AS TEXT) COLLATE NOCASE=?3))=1
 AND NOT EXISTS(SELECT 1 FROM main.tenant_members WHERE CAST(user_id AS TEXT)=?1)`
	var ok bool
	return q.QueryRowContext(ctx, query, u.ID, u.IDPTenant, u.IDPSubject).Scan(&ok) == nil && ok
}

// revokeDirectory ends everything a directory account holds after a verified
// answer that no longer supports it. It does not disable the account.
func (s *Service) revokeDirectory(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sign_in_flows WHERE state IN ('pending','exchanging','confirmed')
 AND session_hash IN (SELECT id_hash FROM sessions WHERE user_id=?)`, id); err != nil {
		return err
	}
	if err := s.snapshot(ctx, tx, id, nil); err != nil {
		return err
	}
	if err := store.DeleteUserSessions(ctx, tx, id); err != nil {
		return err
	}
	if err := store.ClearDirectoryVerification(ctx, tx, id); err != nil {
		return err
	}
	return store.RevokeUserMCPTokens(ctx, tx, id, s.Clock.Now())
}

func (f *Federation) convertedSignIn(ctx context.Context, flow store.SignInFlow, in Callback, p ConvertedSignInPlan, out *Arrival) error {
	s, err := f.Settings(ctx)
	if err != nil {
		return err
	}
	if !s.Active || s.Version != flow.ConfigVersion {
		return entraid.Refuse(entraid.SettingsChanged)
	}
	// The existing verified exchanges: signature, audience, request binding
	// and nonce for SAML or OIDC respectively.
	who, err := f.identity(ctx, s, flow, in)
	if err != nil {
		return err
	}
	session, err := f.Service.newSession()
	if err != nil {
		return err
	}
	var refused error
	err = f.Service.DB.Tx(ctx, func(tx *sql.Tx) error {
		refused = nil
		current, err := signInSettings(ctx, tx)
		if err != nil {
			return err
		}
		if !current.Active || current.Version != flow.ConfigVersion || current.Protocol != s.Protocol {
			return entraid.Refuse(entraid.SettingsChanged)
		}
		if current.TenantID != who.Tenant {
			return entraid.Refuse(entraid.WrongTenant)
		}
		target, ok := convertedTarget(ctx, tx)
		if !ok {
			return store.ErrConflict
		}
		u, err := store.GetUserByIdentity(ctx, tx, who.Tenant, who.Subject)
		if errors.Is(err, store.ErrNotFound) {
			// No account is created on this path.
			return entraid.Refuse(entraid.NoRole)
		}
		if err != nil {
			return err
		}
		if !convertedAccount(ctx, tx, u, who) {
			return store.ErrConflict
		}
		if u.Disabled || u.Retired {
			return &entraid.Problem{Code: entraid.AccountDisabled, Detail: map[string]any{"user": u.ID}}
		}
		mappings, err := store.AllRoleMappings(ctx, tx)
		if err != nil {
			return err
		}
		// Existing app-role-only clients need not request a groups claim.
		// Require complete groups whenever a stored rule can grant access by group.
		strict := EntraRolePolicy(current).GroupMapping
		for _, m := range mappings {
			if m.Source == SourceDirectory && m.Kind == "group" {
				strict = true
			}
		}
		claims, err := entraClaims(current.Protocol, who, strict)
		if err != nil {
			return err
		}
		access := directory.MatchTargets(mappings, claims)
		assigned := false
		for _, r := range access {
			assigned = assigned || authz.ValidAccountRole(r)
		}
		// The migrated projection belongs only to the original tenant.
		// Other tenants use their own freshly matched roles.
		role := access.RoleFor(target)
		if !assigned || role != "" && role != authz.Role(u.Role) {
			// A verified answer that withdraws or changes the role ends what
			// the account holds. A higher role is never taken over silently.
			if err := f.Service.revokeDirectory(ctx, tx, u.ID); err != nil {
				return err
			}
			reason := "unassigned"
			if assigned {
				reason = "projection"
			}
			refused = &entraid.Problem{Code: entraid.NoRole, Detail: map[string]any{"user": u.ID, "reason": reason}}
			return nil
		}
		grant := ConvertedAccess{DefaultTenant: target, Tenants: map[string]authz.Role{}, PlatformAdmin: access[store.PlatformTarget] == authz.Admin}
		tenants, err := store.EnterableTenants(ctx, tx)
		if err != nil {
			return err
		}
		for _, t := range tenants {
			if r := access.RoleFor(t.ID); authz.ValidAccountRole(r) {
				grant.Tenants[t.ID] = r
			}
		}
		if len(grant.Tenants) == 0 {
			// Assigned, but no active tenant: suspension is not withdrawal.
			return &entraid.Problem{Code: entraid.NoRole, Detail: map[string]any{"user": u.ID, "reason": "no_active_tenant"}}
		}
		if err := p.Check(ctx, tx, u, grant); err != nil {
			return &entraid.Problem{Code: entraid.Internal, Detail: map[string]any{"user": u.ID, "reason": "tenant_check"}}
		}
		now := f.Service.Clock.Now()
		if err := f.Service.snapshot(ctx, tx, u.ID, claims); err != nil {
			return err
		}
		if err := store.RecordDirectoryVerification(ctx, tx, u.ID, now); err != nil {
			return err
		}
		session.User = u
		session.Expires = now.Add(directorySession(current.SessionMinutes))
		session.proof = f.Service.directoryProof(who.AuthTime)
		if err := f.Service.storeSession(audit.WithoutActingTeam(ctx), tx, &session, map[string]any{"method": SourceDirectory, "source": in.Source}); err != nil {
			return err
		}
		active := session.ActiveTenantID
		if active == "" || session.Projected || len(session.User.TeamGrants) != 0 || session.PlatformAdmin != grant.PlatformAdmin ||
			grant.Tenants[active] == "" || authz.Role(session.User.Role) != grant.Tenants[active] {
			return store.ErrConflict
		}
		return store.FinishSignInFlow(ctx, tx, flow.ID, store.FlowUsed, "", who.AuthTime)
	})
	if err != nil {
		return err
	}
	if refused != nil {
		return refused
	}
	out.Session = &session
	return nil
}
