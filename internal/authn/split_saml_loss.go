package authn

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// These are assignment changes under ONE mapping policy, not historical
// entitlement, cell presence, or permission to revoke a particular credential.
type samlAssignmentChange uint8

const (
	samlUnresolved samlAssignmentChange = iota
	samlIncomplete
	samlAccountBlocked
	samlNoPriorGrant
	samlAssigned
	samlRetained
	samlRoleChanged
	samlAssignmentLost
)

type samlJournalState uint8

const (
	samlJournalNotChecked samlJournalState = iota
	samlJournalUnavailable
	samlJournalReady
	samlJournalFenced // read-only maintenance, never admission
)

type samlAssignment struct {
	Role          authz.Role
	PlatformAdmin bool
}

type samlAssignmentDelta struct {
	Target        SAMLRevocationTarget
	Journal       samlJournalState
	Before, After samlAssignment
	Change        samlAssignmentChange
}

func samlGrant(grants directory.Targets, target string) samlAssignment {
	return samlAssignment{Role: grants.RoleFor(target), PlatformAdmin: grants[store.PlatformTarget] == authz.Admin}
}

func (d *samlAssignmentDelta) compare(before, after directory.Targets) {
	d.Before, d.After = samlGrant(before, d.Target.TenantID), samlGrant(after, d.Target.TenantID)
	switch {
	case d.Before.Role == "" && d.After.Role == "":
		d.Change = samlNoPriorGrant // no positive evidence, not proof of absence
	case d.Before.Role == "":
		d.Change = samlAssigned
	case d.After.Role == "":
		d.Change = samlAssignmentLost
	case d.Before != d.After:
		d.Change = samlRoleChanged // includes platform admin -> direct tenant admin
	default:
		d.Change = samlRetained
	}
}

// Keep an explicitly empty, complete assertion distinct from a partial one.
// entraClaims skips malformed app roles, which must not become negative facts.
type samlFacts struct {
	claims  []store.DirectoryClaim
	problem error
}

func checkedSAMLFacts(who entraid.Identity) samlFacts {
	claims, err := entraClaims(store.SignInProtocolSAML, who, true)
	if err != nil {
		return samlFacts{problem: err}
	}
	if len(claims) != len(who.Groups)+len(who.Roles) {
		return samlFacts{problem: entraid.Refuse(entraid.TokenInvalid)}
	}
	for _, claim := range claims {
		if !validSAMLFact(claim) {
			return samlFacts{problem: entraid.Refuse(entraid.TokenInvalid)}
		}
	}
	if claims == nil {
		claims = []store.DirectoryClaim{}
	}
	return samlFacts{claims: claims}
}

// Run after checkPlatformSAML and identity lookup, before replacing or clearing
// the snapshot. Obligations are independent of journal availability.
// Never use users.role, a session, or a pending key as a grant.
func samlAssignmentsTx(ctx context.Context, tx *sql.Tx, targets []SAMLRevocationTarget, u store.User, facts samlFacts) ([]samlAssignmentDelta, error) {
	var before, after directory.Targets
	blocked := u.Disabled || u.Retired
	incomplete := facts.problem != nil || facts.claims == nil
	if !blocked && !incomplete {
		mappings, err := store.AllRoleMappings(ctx, tx)
		if err != nil {
			return nil, err
		}
		for _, m := range mappings {
			if !authz.ValidAccountRole(authz.Role(m.Role)) || (m.Target == store.PlatformTarget && m.Role != string(authz.Admin)) ||
				(m.Source == SourceDirectory && !validSAMLFact(m.DirectoryClaim)) {
				return nil, store.ErrConflict
			}
		}
		old, err := priorSAMLFacts(ctx, tx, u)
		if err != nil {
			return nil, err
		}
		before = directory.MatchTargets(mappings, old)
		after = directory.MatchTargets(mappings, facts.claims)
	}
	out := make([]samlAssignmentDelta, len(targets))
	for i, target := range targets {
		d := &out[i]
		d.Target = target
		switch target.State {
		case SAMLTargetActive, SAMLTargetSuspended, SAMLTargetDeleting:
			// Even a suspended or deleting target can return.
		default:
			// No projection onto a tombstone, absent or different generation.
			continue
		}
		switch {
		case blocked:
			d.Change = samlAccountBlocked
		case incomplete:
			d.Change = samlIncomplete
		default:
			d.compare(before, after)
		}
	}
	return out, nil
}

type samlJournalFence func(context.Context, *Service, int, SAMLRevocationTarget) error

// Probe exactly each active generation. A failed maintenance check is never
// an invitation to fall back to normal readiness or another tenant.
func (s *Service) samlJournalsTx(ctx context.Context, tx *sql.Tx, deltas []samlAssignmentDelta, fence samlJournalFence) error {
	for i := range deltas {
		d := &deltas[i]
		if d.Target.State != SAMLTargetActive {
			continue
		}
		if fence != nil {
			if fence(ctx, s, i, d.Target) != nil {
				return store.ErrConflict
			}
			d.Journal = samlJournalFenced
			continue
		}
		_, err := s.Audit.LoginTenant(ctx, tx, d.Target.TenantID, nil)
		switch {
		case errors.Is(err, store.ErrConflict):
			d.Journal = samlJournalUnavailable
		case err != nil:
			return err
		default:
			d.Journal = samlJournalReady
		}
	}
	return nil
}

func validSAMLFact(c store.DirectoryClaim) bool {
	if c.Source != SourceDirectory {
		return false
	}
	switch c.Kind {
	case "group":
		return entraid.ValidID(c.Value)
	case "app_role":
		return c.Value != "" && len(c.Value) <= 256 && strings.TrimSpace(c.Value) == c.Value
	}
	return false
}

func priorSAMLFacts(ctx context.Context, tx *sql.Tx, u store.User) ([]store.DirectoryClaim, error) {
	if u.ID == "" {
		return nil, nil
	}
	rows, err := store.ListPlatformVerifiedGroups(ctx, tx, u.ID)
	if err != nil {
		return nil, err
	}
	facts := make([]store.DirectoryClaim, len(rows))
	for i, row := range rows {
		if !validSAMLFact(row.DirectoryClaim) || !row.Verified.Equal(rows[0].Verified) {
			return nil, store.ErrConflict
		}
		facts[i] = row.DirectoryClaim
	}
	return facts, nil
}
