package authn

import (
	"context"
	"database/sql"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Deltas cover the full registry and pending generations, never just the
// selectable subset. Guest is diagnostic only, never a provisioning result.
type samlPlatformDecision struct {
	Deltas   []samlAssignmentDelta
	Guest    *samlGuestCandidate
	prepared SAMLGuestPreparation
	pin      samlGuestPin
}

type samlStagedChoice struct {
	TenantSession
	userID string // savepoint-local; never returned in the guest selection
	Role   authz.Role
}

type samlGuestTenant struct {
	SAMLCellGeneration
	Role authz.Role
}

// No user ID, provider facts, team grants, session or legacy projection.
type samlGuestCandidate struct {
	Tenants       []samlGuestTenant
	Selected      samlGuestTenant
	PlatformAdmin bool
}

// A lookup miss alone does not exclude byte-equivalent non-text identity
// keys. Check before creating a provisional user, never as a fallback for an
// existing account with missing or cleared facts.
func checkSAMLGuestAbsent(ctx context.Context, tx *sql.Tx, who entraid.Identity) error {
	var absent bool
	if tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM main.users
		WHERE CAST(idp_tenant AS TEXT) COLLATE BINARY=? AND CAST(idp_subject AS TEXT) COLLATE BINARY=?)`,
		who.Tenant, who.Subject).Scan(&absent) != nil || !absent {
		return store.ErrConflict
	}
	return nil
}

// Called only for a new platform identity with complete facts and no supplied
// pending keys. Absence on the platform does not establish absence in cells.
func (s *Service) samlGuestCandidate(ctx context.Context, tx *sql.Tx, who entraid.Identity, choice samlStagedChoice, deltas []samlAssignmentDelta, plan *SAMLGuestPlan) (*samlGuestCandidate, error) {
	// Historical obligations cannot be resolved by observing a new subject.
	// Even an observed receipt is not completion. Do not infer a clear fence.
	var pending bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log
		WHERE typeof(action)<>'text' OR action IN (?,?))`, SAMLRevocationAction, SAMLRevocationReceiptAction).Scan(&pending); err != nil || pending {
		return nil, err
	}
	u, err := store.GetUserByIdentity(ctx, tx, who.Tenant, who.Subject)
	if err != nil || u.ID != choice.userID || u.Disabled || u.Retired || !samlInternalID(u.ID, "usr_") {
		return nil, store.ErrConflict
	}
	access, err := storedAccess(ctx, tx, u)
	if err != nil {
		return nil, err
	}
	out := &samlGuestCandidate{PlatformAdmin: choice.PlatformAdmin}
	// Both lists are ordered by immutable tenant ID. Cross-check enter's
	// staged projection against the original signed-fact comparison in one pass.
	ids := choice.TenantIDs
	for i, d := range deltas {
		if d.Target.State != SAMLTargetActive || d.After.Role == "" {
			continue
		}
		if len(ids) == 0 || ids[0] != d.Target.TenantID || d.Change != samlAssigned ||
			d.After.PlatformAdmin != choice.PlatformAdmin || d.After != samlGrant(access, d.Target.TenantID) {
			return nil, store.ErrConflict
		}
		ids = ids[1:]
		if plan != nil {
			if d.Journal != samlJournalFenced || plan.checkJournal(ctx, s, i, d.Target) != nil {
				return nil, store.ErrConflict
			}
		} else {
			if d.Journal != samlJournalReady {
				continue
			}
			// A stop flag can change during staging, also for a nonpreferred
			// target. Probe this exact journal without allowing another fallback.
			if _, err := s.Audit.LoginTenant(ctx, tx, d.Target.TenantID, nil); errors.Is(err, store.ErrConflict) {
				continue
			} else if err != nil {
				return nil, err
			}
		}
		tenant := samlGuestTenant{d.Target.SAMLCellGeneration, d.After.Role}
		out.Tenants = append(out.Tenants, tenant)
		if tenant.TenantID == choice.ActiveTenantID {
			out.Selected = tenant
		}
	}
	if len(ids) != 0 || out.Selected.TenantID == "" || out.Selected.Role != choice.Role {
		return nil, store.ErrConflict
	}
	return out, nil
}
