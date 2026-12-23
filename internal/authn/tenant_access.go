package authn

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/ldap"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ErrIncompleteGroups is deliberately not a combined sign-in problem code:
// those codes are also directly addressable through the sign-in options API.
var ErrIncompleteGroups = errors.New(`Microsoft did not supply a complete group list. Set the groups claim to "Groups assigned to the application" and assign the relevant groups directly.`)

func entraClaims(protocol string, who entraid.Identity, strict bool) ([]store.DirectoryClaim, error) {
	var limit int
	switch protocol {
	case store.SignInProtocolOIDC:
		limit = 200
	case store.SignInProtocolSAML:
		limit = 150
	default:
		return nil, entraid.Refuse(entraid.ProviderRefused)
	}
	// An unmarked absence is ambiguous, notably for a SAML user with no
	// assigned groups. It is not evidence of an explicitly empty list.
	if who.GroupsOverage || who.Groups == nil || len(who.Groups) > limit {
		if strict {
			if who.Groups == nil && !who.GroupsOverage {
				return nil, errors.Join(ErrIncompleteGroups, entraid.Refuse(entraid.GroupsMissing))
			}
			return nil, ErrIncompleteGroups
		}
		// Combined app-role-only login can succeed without groups. Never cache a
		// partial group list or carry an old group assignment over that sign-in.
		who.Groups = nil
	}
	var facts []store.DirectoryClaim
	for _, g := range who.Groups {
		g = strings.ToLower(g)
		if !entraid.ValidID(g) {
			if strict {
				return nil, ErrIncompleteGroups
			}
			continue
		}
		facts = append(facts, store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: g})
	}
	for _, r := range who.Roles {
		if r != "" && r == strings.TrimSpace(r) {
			facts = append(facts, store.DirectoryClaim{Source: SourceDirectory, Kind: "app_role", Value: r})
		}
	}
	return facts, nil
}

// Distinct from a combined scoped user with no current team grant: that
// refusal has never ended existing sessions.
var errNoLDAPAssignment = errors.New("authn: no remaining LDAP assignment")

func resolveLDAP(ctx context.Context, tx *sql.Tx, s LDAPSettings, who *ldap.Identity, login bool) ([]store.DirectoryClaim, error) {
	target, err := sessionTarget(ctx, tx)
	if err != nil {
		return nil, err
	}
	claims, err := ldapClaims(s, *who)
	if err != nil {
		return nil, err
	}
	if login {
		who.Role, err = signInRole(ctx, tx, target, claims, who.Role)
	} else {
		who.Role, err = verifiedRole(ctx, tx, target, claims, who.Role)
	}
	if err != nil {
		return nil, err
	}
	if target != "" && who.Role == "" {
		return nil, errNoLDAPAssignment
	}
	return claims, nil
}

func ldapClaims(s LDAPSettings, who ldap.Identity) ([]store.DirectoryClaim, error) {
	var facts []store.DirectoryClaim
	for _, g := range who.MatchedGroups {
		id := s.groupIDs[g.Group]
		if id == "" {
			return nil, ldap.GroupIdentity
		}
		facts = append(facts, store.LDAPGroupClaim(s.Realm(), id))
	}
	return facts, nil
}

func (s *Service) snapshot(ctx context.Context, tx *sql.Tx, id string, facts []store.DirectoryClaim) error {
	seen := map[store.DirectoryClaim]bool{}
	unique := make([]store.DirectoryClaim, 0, len(facts))
	for _, c := range facts {
		if !seen[c] {
			unique = append(unique, c)
			seen[c] = true
		}
	}
	return store.ReplacePlatformVerifiedGroups(ctx, tx, id, unique, s.Clock.Now())
}

// Never use a role computed before the sign-in write lock to grant access.
func verifiedRole(ctx context.Context, q store.Querier, target string, facts []store.DirectoryClaim, legacy authz.Role) (authz.Role, error) {
	if target == "" {
		return legacy, nil
	}
	rows, err := store.AllRoleMappings(ctx, q)
	if err != nil {
		return "", err
	}
	return directory.MatchTargets(rows, facts).RoleFor(target), nil
}

func storedAccess(ctx context.Context, q store.Querier, u store.User) (directory.Targets, error) {
	if !u.External() {
		members, err := store.LocalMemberships(ctx, q, u.ID)
		if err != nil {
			return nil, err
		}
		roles := directory.Targets{}
		for _, m := range members {
			roles[m.Target] = authz.Role(m.Role)
		}
		return roles, nil
	}
	groups, err := store.ListPlatformVerifiedGroups(ctx, q, u.ID)
	if err != nil {
		return nil, err
	}
	var facts []store.DirectoryClaim
	for _, g := range groups {
		if g.Source != UserSource(u) {
			return nil, store.ErrConflict
		}
		facts = append(facts, g.DirectoryClaim)
	}
	return directoryAccess(ctx, q, u.IDPTenant, facts)
}

// directoryAccess turns verified claims into roles. Every session, switch,
// confirmation and account rule of a directory account reads its roles here.
// The directory of a tenant grants roles in that tenant and nowhere else,
// whatever mappings are stored: the tenant's administrators choose its
// answers, so an entry for the platform or another tenant counts for nothing.
func directoryAccess(ctx context.Context, q store.Querier, realm string, facts []store.DirectoryClaim) (directory.Targets, error) {
	mappings, err := store.AllRoleMappings(ctx, q)
	if err != nil {
		return nil, err
	}
	access := directory.MatchTargets(mappings, facts)
	if _, own := store.TenantDirectoryID(realm); !own {
		return access, nil
	}
	d, err := store.LDAPSignInOf(ctx, q, realm)
	if errors.Is(err, store.ErrNotFound) {
		return directory.Targets{}, nil
	}
	if err != nil {
		return nil, err
	}
	if role := access[d.TenantID]; d.TenantID != store.PlatformTarget && authz.ValidAccountRole(role) {
		return directory.Targets{d.TenantID: role}, nil
	}
	return directory.Targets{}, nil
}

// In the prepared copy the old users.role column is only a projection. It
// cannot authorize a session left over from before conversion on its own.
func checkProjection(ctx context.Context, q store.Querier, u store.User) error {
	target, err := store.AccessTarget(ctx, q)
	if err != nil || target == "" {
		return err
	}
	access, err := storedAccess(ctx, q, u)
	if err != nil {
		return err
	}
	if access.RoleFor(target) != authz.Role(u.Role) {
		return store.ErrConflict
	}
	return nil
}

// AccessChange runs the existing approval service's ApproverChanged inside
// the same immediate transaction. A missing callback is never a no-op.
type AccessChange func(context.Context, *sql.Tx, string, string, bool) error

func (s *Service) RemoveMapping(ctx context.Context, actor, target string, c store.DirectoryClaim, change AccessChange) error {
	return s.removeAccess(ctx, actor, target, "", &c, change)
}

func (s *Service) RemoveMember(ctx context.Context, actor, target, user string, change AccessChange) error {
	return s.removeAccess(ctx, actor, target, user, nil, change)
}

func (s *Service) removeAccess(ctx context.Context, actor, target, user string, c *store.DirectoryClaim, change AccessChange) error {
	return s.combinedTx(ctx, func(tx *sql.Tx) error {
		cell, err := store.AccessTarget(ctx, tx)
		if err != nil {
			return err
		}
		if cell == "" || (target != cell && target != store.PlatformTarget) || change == nil {
			return store.ErrConflict
		}
		if err := requirePlatformAdmin(ctx, tx, actor); err != nil {
			return err
		}
		ids := []string{user}
		action := "access.member_removed"
		if c != nil {
			action = "access.mapping_removed"
			ids, err = store.ClaimUsers(ctx, tx, *c)
			if err != nil {
				return err
			}
			if err := store.RemoveTenantRoleMapping(ctx, tx, target, *c); err != nil {
				return err
			}
		} else {
			if err := store.RemoveTenantMember(ctx, tx, user, target); err != nil {
				return err
			}
		}
		for _, id := range ids {
			u, err := store.GetUser(ctx, tx, id)
			if err != nil {
				return err
			}
			if u.External() != (c != nil) {
				return store.ErrConflict
			}
			left, err := storedAccess(ctx, tx, u)
			if err != nil {
				return err
			}
			role := left.RoleFor(cell)
			// A second grant can still provide the same authority. Losing the
			// last platform grant is a change even for a direct tenant admin.
			if role == authz.Role(u.Role) && (target != store.PlatformTarget || left[store.PlatformTarget] == authz.Admin) {
				continue
			}
			// This is the sole cell. A removed grant can never promote a stale
			// projection; a higher role must be established by a new sign-in.
			if role != "" && directory.Highest(role, authz.Role(u.Role)) != authz.Role(u.Role) {
				return store.ErrConflict
			}
			if role == "" {
				// No access has no role encoding in this schema. Never automatically
				// re-enable a manually disabled account on a later directory sign-in.
				if err := store.SetUserDisabled(ctx, tx, id, true); err != nil {
					return err
				}
			} else if u.External() {
				if err := store.SetUserDirectoryFacts(ctx, tx, id, string(role), u.DisplayName); err != nil {
					return err
				}
			} else if err := store.SetLocalRole(ctx, tx, id, string(role)); err != nil {
				return err
			}
			if err := store.DeleteUserSessions(ctx, tx, id); err != nil {
				return err
			}
			if err := store.DeleteOpenConfirmations(ctx, tx, id); err != nil {
				return err
			}
			if err := store.RevokeUserMCPTokens(ctx, tx, id, s.Clock.Now()); err != nil {
				return err
			}
			if err := change(ctx, tx, actor, id, role != authz.Admin); err != nil {
				return err
			}
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: "access", ObjectID: target, Detail: map[string]any{"affected": len(ids), "user": user}})
	})
}
