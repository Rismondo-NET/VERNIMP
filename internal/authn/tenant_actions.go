package authn

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A confirmation in a tenant spans two databases. The proof belongs to the
// platform, the action to the tenant, and SQLite commits them one after the
// other. The order is fixed:
//
//  1. The platform spends the proof and records what it was spent for. This
//     commits before the tenant is touched.
//  2. The tenant writes the action. In the same transaction it checks the
//     TenantProof and records its ID.
//
// A stop between the two leaves a spent proof and no action: the person
// confirms again. Nothing can repeat step 2, because a TenantProof exists only
// in the memory of the request that spent the proof and admits one
// transaction. The ID joins both audit journals.

// TenantAction is what one confirmation is for: one request in one tenant.
type TenantAction struct {
	TenantID string
	Purpose  string
	// Action names the operation in the platform's audit journal.
	Action string
	// Request is the canonical form of everything the person confirms.
	Request any
	// Personal actions concern the person's own things and are open to other
	// roles than administrators. The write itself checks the role.
	Personal bool
}

// TenantProof is a spent confirmation. It cannot be stored or copied to
// another request.
type TenantProof struct {
	Confirmation
	service    *Service
	hash       string     // of the session
	user       store.User // as the request was checked with
	tenant     string
	generation int
	personal   bool
	used       atomic.Pointer[sql.Tx]
}

// digest binds the request to the tenant and its database generation, so that
// a confirmation given before a restore does not act on the restored tenant.
func (a TenantAction) digest(generation int) (text, hash string, err error) {
	text, _, err = requestDigest(a.Request)
	if err != nil {
		return "", "", err
	}
	_, hash, err = requestDigest(struct {
		Tenant     string `json:"tenant"`
		Generation int    `json:"generation"`
		Purpose    string `json:"purpose"`
		Request    any    `json:"request"`
	}{a.TenantID, generation, a.Purpose, a.Request})
	return text, hash, err
}

// tenantActor reads the session, its active tenant and the current role again.
func (s *Service) tenantActor(ctx context.Context, q store.Querier, hash, userID, tenant string) (tenantIdentity, store.Tenant, error) {
	id, err := s.tenantIdentity(ctx, q, hash)
	if err != nil {
		return id, store.Tenant{}, err
	}
	if id.user.ID != userID || id.ActiveTenantID != tenant {
		return id, store.Tenant{}, ErrSession
	}
	row, err := store.GetTenant(ctx, q, tenant)
	if err != nil {
		return id, row, err
	}
	if row.State != "active" {
		return id, row, ErrSession
	}
	return id, row, nil
}

// spend records one proof for exactly this action. use says whether there is
// one: given just now, which then stands for later actions, or a standing one
// that it puts into p.
func (s *Service) spend(ctx context.Context, token string, user store.User, a TenantAction, method, source string,
	use func(p *TenantProof, tx *sql.Tx, requestHash string) (bool, error)) (*TenantProof, error) {
	if !s.PlatformOnly() || token == "" || len(token) > 128 || a.TenantID == "" || a.Purpose == "" || a.Action == "" || IsSplitSAMLUser(user) {
		return nil, ErrSession
	}
	p := &TenantProof{service: s, hash: digest(token), user: user, tenant: a.TenantID, personal: a.Personal,
		Confirmation: Confirmation{Method: method, ID: store.NewID("cfm")}}
	ok := false
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, row, err := s.tenantActor(ctx, tx, p.hash, user.ID, a.TenantID)
		if err != nil {
			return err
		}
		// The role and the password the request was checked with must still
		// be the current ones.
		if id.user.Role != user.Role || id.user.PasswordHash != user.PasswordHash {
			return ErrSession
		}
		_, hash, err := a.digest(row.Generation)
		if err != nil {
			return err
		}
		if ok, err = use(p, tx, hash); err != nil || !ok {
			return err
		}
		p.generation = row.Generation
		detail := map[string]any{"for": a.Purpose, "source": source, "tenant": a.TenantID, "generation": row.Generation,
			"confirms": a.Action, "request": hash, "confirmationId": p.ID}
		if p.Reused {
			detail["reused"], detail["confirmed_ms"], detail["at_sign_in"] = true, store.Ms(p.At), p.SignIn
		} else {
			p.At = store.T(store.Ms(s.Clock.Now()))
			if err := s.remember(ctx, tx, p.hash, id.user, method, p.At); err != nil {
				return err
			}
		}
		detail["method"] = p.Method
		return s.Audit.AppendTx(audit.WithoutActingTeam(ctx), tx, audit.Event{Actor: user.ID, Action: "session.reauthenticate", ObjectType: "user", ObjectID: user.ID, Detail: detail})
	})
	if err != nil || !ok {
		return nil, err
	}
	return p, nil
}

// SpendPassword records a password that Reauthenticate has just accepted as
// the proof for exactly this action.
func (s *Service) SpendPassword(ctx context.Context, token string, user store.User, a TenantAction, source string) (*TenantProof, error) {
	if UserSource(user) != SourceLocal {
		return nil, ErrSession
	}
	return s.spend(ctx, token, user, a, "password", source, func(*TenantProof, *sql.Tx, string) (bool, error) { return true, nil })
}

// SpendStanding uses the proof this session still holds for one more action. It
// answers nil when there is none. again is the tenant's setting.
func (s *Service) SpendStanding(ctx context.Context, token string, user store.User, a TenantAction, source, again string) (*TenantProof, error) {
	return s.spend(ctx, token, user, a, "", source, func(p *TenantProof, tx *sql.Tx, _ string) (bool, error) {
		c, err := s.StandingConfirmation(ctx, tx, token, user, again)
		c.ID = p.ID
		p.Confirmation = c
		return !c.At.IsZero(), err
	})
}

// SpendTenantConfirmation uses a confirmed Microsoft sign-in, once, for
// exactly this action.
func (f *Federation) SpendTenantConfirmation(ctx context.Context, flowID, token string, user store.User, a TenantAction, source string) (*TenantProof, error) {
	s := f.Service
	if UserSource(user) != SourceDirectory {
		return nil, ErrSession
	}
	p, err := s.spend(ctx, token, user, a, SourceDirectory, source, func(_ *TenantProof, tx *sql.Tx, hash string) (bool, error) {
		return store.UseSignInFlow(ctx, tx, flowID, a.Purpose, user.ID, digest(token), hash, s.Clock.Now().Add(-ConfirmationLifetime))
	})
	if err != nil || p != nil {
		return p, err
	}
	if err := s.Audit.Aggregate(ctx, audit.Event{Actor: user.ID, Action: "session.reauthenticate", Outcome: audit.OutcomeDenied,
		Detail: map[string]any{"method": SourceDirectory, "reason": entraid.ConfirmationUnknown, "source": source, "tenant": a.TenantID}}); err != nil {
		return nil, err
	}
	return nil, entraid.Refuse(entraid.ConfirmationUnknown)
}

// Check admits the one tenant transaction that acts on the proof. It runs
// inside that transaction. The copy of the account in the tenant closes the
// race with a withdrawal, which writes the same row; the platform is read for
// the session itself.
func (p *TenantProof) Check(ctx context.Context, q store.Querier) error {
	tx, ok := q.(*sql.Tx)
	if !ok || p == nil || p.service == nil || (!p.used.CompareAndSwap(nil, tx) && p.used.Load() != tx) {
		return ErrSession
	}
	id, row, err := p.service.tenantActor(ctx, p.service.DB.SQL(), p.hash, p.user.ID, p.tenant)
	if err != nil {
		return err
	}
	if row.Generation != p.generation {
		return ErrSession
	}
	state, err := store.CheckTenantUser(ctx, tx, id.user, id.user.Role)
	if err != nil {
		return err
	}
	if state != store.TenantUserCurrent || !p.personal && id.user.Role != string(authz.Admin) {
		return authz.ErrRole
	}
	if !p.Reused {
		return nil
	}
	again, err := store.ConfirmAgain(ctx, tx)
	if err != nil {
		return err
	}
	return p.Stands(ctx, p.service.DB.SQL(), again)
}

// Stands reads a reused proof again. q reads the platform.
func (p *TenantProof) Stands(ctx context.Context, q store.Querier, again string) error {
	if !p.Reused {
		return nil
	}
	c, err := p.service.standing(ctx, q, p.hash, p.user, again)
	if err == nil && c.At.IsZero() {
		return ErrConfirmAgain
	}
	return err
}

// admitPlatform is Check for an action whose write is on the platform itself.
// The caller has read the session in tx.
func (p *TenantProof) admitPlatform(tx *sql.Tx, s *Service, token, tenant, actor string) error {
	if p == nil || p.service != s || p.personal || p.hash != digest(token) || p.tenant != tenant || p.user.ID != actor || !p.used.CompareAndSwap(nil, tx) {
		return ErrSession
	}
	return nil
}

// ProjectTenantUser brings the tenant's copy of the signed-in account in line
// with the platform. The tenant's transaction is open before the platform is
// read, so an older role never replaces a newer one. changed runs in it after
// the copy was written.
func (s *Service) ProjectTenantUser(ctx context.Context, token, tenant string, cell *store.DB, journal *audit.Writer, changed func(context.Context, *sql.Tx) error) error {
	return s.projectTenantUser(ctx, token, tenant, "", cell, journal, nil, changed)
}

// ProjectTenantMember does the same for another local account with a role in
// this tenant, so that an administrator of the tenant can name it before it
// has signed in there. Every other account is not found.
func (s *Service) ProjectTenantMember(ctx context.Context, token, tenant, user string, cell *store.DB, journal *audit.Writer) error {
	return s.ProjectTenantMemberTx(ctx, token, tenant, user, cell, journal, nil)
}

// ProjectTenantMemberTx copies the account in the caller's tenant transaction.
// With nil it opens its own transaction.
func (s *Service) ProjectTenantMemberTx(ctx context.Context, token, tenant, user string, cell *store.DB, journal *audit.Writer, tx *sql.Tx) error {
	if user == "" {
		return store.ErrNotFound
	}
	return s.projectTenantUser(ctx, token, tenant, user, cell, journal, tx, func(context.Context, *sql.Tx) error { return nil })
}

func (s *Service) projectTenantUser(ctx context.Context, token, tenant, member string, cell *store.DB, journal *audit.Writer, current *sql.Tx, changed func(context.Context, *sql.Tx) error) error {
	if !s.PlatformOnly() || token == "" || len(token) > 128 || cell == nil {
		return ErrSession
	}
	hash := digest(token)
	ctx = audit.WithoutActingTeam(ctx)
	project := func(ct *sql.Tx) error {
		var u store.User
		var role string
		if err := s.DB.Read(ctx, func(tx *sql.Tx) error {
			row, err := store.GetSession(ctx, tx, hash)
			if err != nil {
				return errors.Join(ErrSession, err)
			}
			id, _, err := s.tenantActor(ctx, tx, hash, row.UserID, tenant)
			if err != nil {
				return err
			}
			if IsSplitSAMLUser(id.user) || !s.Audit.MatchesTenant(ctx, tx, tenant, cell, journal) {
				return store.ErrConflict
			}
			u, role = id.user, id.user.Role
			if member == "" || member == u.ID {
				return nil
			}
			if role != string(authz.Admin) {
				return authz.ErrRole
			}
			if u, err = store.GetUser(ctx, tx, member); err != nil {
				return err
			}
			access, err := storedAccess(ctx, tx, u)
			if err != nil {
				return err
			}
			if role = string(access.RoleFor(tenant)); u.External() || !authz.ValidAccountRole(authz.Role(role)) {
				return store.ErrNotFound
			}
			return nil
		}); err != nil {
			return err
		}
		if err := store.PutTenantUser(ctx, ct, u, role); err != nil {
			return err
		}
		return changed(ctx, ct)
	}
	if current != nil {
		return project(current)
	}
	return cell.Tx(ctx, project)
}

// StartTenantConfirmation sends a signed-in directory account to Microsoft to
// confirm exactly one action in its active tenant.
func (f *Federation) StartTenantConfirmation(ctx context.Context, user store.User, token string, a TenantAction) (Departure, error) {
	var none Departure
	if UserSource(user) != SourceDirectory {
		return none, settingConflict("this user confirms with a password")
	}
	if !f.Service.PlatformOnly() || !confirms(a.Purpose) || IsSplitSAMLUser(user) || token == "" || len(token) > 128 {
		return none, entraid.Refuse(entraid.Expired)
	}
	s, err := f.Settings(ctx)
	if err != nil {
		return none, err
	}
	if !s.Active {
		return none, entraid.Refuse(entraid.NotConfigured)
	}
	_, row, err := f.Service.tenantActor(ctx, f.db(), digest(token), user.ID, a.TenantID)
	if err != nil {
		return none, err
	}
	text, hash, err := a.digest(row.Generation)
	if err != nil {
		return none, err
	}
	return f.departWith(ctx, s, store.SignInFlow{Purpose: a.Purpose, CredentialID: s.SecretID, UserID: user.ID, SessionHash: digest(token),
		Request: text, RequestHash: hash}, "", true)
}

// ConfirmConverted finishes a confirmation that StartTenantConfirmation began.
// handled is false when the state belongs to no confirmation; the caller then
// treats the answer as an ordinary sign-in.
func (f *Federation) ConfirmConverted(ctx context.Context, in Callback) (out Arrival, handled bool, err error) {
	if !f.Service.PlatformOnly() || in.State == "" || len(in.State) > 128 || in.Cookie == "" || len(in.Cookie) > 128 {
		return out, false, nil
	}
	flow, err := store.GetSignInFlowByState(ctx, f.db(), digest(in.State))
	if errors.Is(err, store.ErrNotFound) {
		return out, false, nil
	}
	if err != nil {
		return out, true, err
	}
	if !confirms(flow.Purpose) {
		return out, false, nil
	}
	if subtle.ConstantTimeCompare([]byte(flow.BindingHash), []byte(convertedBinding(in.Cookie, in.State))) != 1 ||
		flow.UserID == "" || flow.SessionHash == "" || strings.HasPrefix(flow.CredentialID, "saml:") != (in.SAMLResponse != "") {
		out, err = f.refuseUnknown(ctx, in)
		return out, true, err
	}
	claimed, err := store.ClaimSignInFlow(ctx, f.db(), flow.ID, f.Service.Clock.Now())
	if err != nil {
		return out, true, err
	}
	if !claimed {
		out, err = f.refuseUnknown(ctx, in)
		return out, true, err
	}
	out.Purpose, out.FlowID = flow.Purpose, flow.ID
	out, err = f.finish(ctx, flow, in, out, f.convertedConfirm(ctx, flow, in))
	return out, true, err
}

func (f *Federation) convertedConfirm(ctx context.Context, flow store.SignInFlow, in Callback) error {
	s, err := f.Settings(ctx)
	if err != nil {
		return err
	}
	if !s.Active || s.Version != flow.ConfigVersion {
		return entraid.Refuse(entraid.SettingsChanged)
	}
	who, err := f.identity(ctx, s, flow, in)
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
		u, err := store.GetUser(ctx, tx, flow.UserID)
		if err != nil {
			return err
		}
		if u.IDPTenant != who.Tenant || u.IDPSubject != who.Subject {
			return &entraid.Problem{Code: entraid.OtherAccount, Detail: map[string]any{"objectId": who.Subject}}
		}
		if !convertedAccount(ctx, tx, u, who) {
			return store.ErrConflict
		}
		id, err := f.Service.tenantIdentity(ctx, tx, flow.SessionHash)
		if errors.Is(err, ErrSession) || err == nil && id.user.ID != u.ID {
			return entraid.Refuse(entraid.Expired)
		}
		if err != nil {
			return err
		}
		mappings, err := store.AllRoleMappings(ctx, tx)
		if err != nil {
			return err
		}
		// As at sign-in: a role that can rest on a group needs the complete
		// group list, so an answer that leaves the group out is refused.
		strict := EntraRolePolicy(current).GroupMapping || slices.ContainsFunc(mappings, func(m store.TenantRoleMapping) bool {
			return m.Source == SourceDirectory && m.Kind == "group"
		})
		claims, err := entraClaims(current.Protocol, who, strict)
		if err != nil {
			return err
		}
		access := directory.MatchTargets(mappings, claims)
		role := access.RoleFor(target)
		if role != "" && role != authz.Role(u.Role) || string(access.RoleFor(id.ActiveTenantID)) != id.user.Role {
			if err := f.Service.revokeDirectory(ctx, tx, u.ID); err != nil {
				return err
			}
			refused = &entraid.Problem{Code: entraid.NoRole, Detail: map[string]any{"user": u.ID, "reason": "projection"}}
			return nil
		}
		if err := f.Service.snapshot(ctx, tx, u.ID, claims); err != nil {
			return err
		}
		if err := store.RecordDirectoryVerification(ctx, tx, u.ID, f.Service.Clock.Now()); err != nil {
			return err
		}
		return store.FinishSignInFlow(ctx, tx, flow.ID, store.FlowConfirmed, "", who.AuthTime)
	})
	return errors.Join(err, refused)
}
