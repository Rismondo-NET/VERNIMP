package authn

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var errSAMLCellRights = errors.New("authn: split SAML cell rights are not reconciled")
var errSAMLCellUnavailable = errors.New("authn: no assigned SAML cell is available")

// platformSAML is deliberately NOT connected to Complete. Its inputs belong
// together: the pre-claim flow and the settings and identity from a successful
// identity check for that very exchange. Only a refusal can commit today.
// It owns the failed flow and its audit; do not finalize them a second time.
// Only a committed denial returns the comparison and optional rolled-back
// guest selection. Neither is durable evidence or permission to sign in.
func (f *Federation) platformSAML(ctx context.Context, checked store.SignInSettings, flow store.SignInFlow, who entraid.Identity, platformID string, pending []SAMLCellGeneration) (samlPlatformDecision, error) {
	return f.decidePlatformSAML(ctx, splitSAMLExchange{checked, flow, who}, platformID, pending, nil, nil)
}

// The diagnostic path supplies neither a guest plan nor a migration binding.
// Only PrepareSAMLGuest can retain a newly staged account; all flows still
// go through the same denial writer.
func (f *Federation) decidePlatformSAML(ctx context.Context, x splitSAMLExchange, platformID string,
	pending []SAMLCellGeneration, plan *SAMLGuestPlan, bound *samlReconcileBinding) (samlPlatformDecision, error) {
	checked, flow, who := x.cfg, x.flow, x.who
	s := f.Service
	if s == nil || !s.PlatformOnly() || s.DB == nil || s.Audit == nil {
		return samlPlatformDecision{}, ErrSession
	}
	ctx = audit.WithoutActingTeam(ctx)
	var decision samlPlatformDecision
	var refusal error
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		projection, err := s.sessionProjection(ctx, tx)
		if err != nil {
			return err
		}
		if err := s.checkPlatformSAML(ctx, tx, checked, flow, who); err != nil {
			return err
		}
		u, err := store.GetUserByIdentity(ctx, tx, who.Tenant, who.Subject)
		if errors.Is(err, store.ErrNotFound) {
			u = store.User{}
		} else if err != nil {
			return err
		} else if !samlInternalID(u.ID, "usr_") {
			return store.ErrConflict
		}
		targets, err := SAMLRevocationTargetsTx(ctx, tx, platformID, pending)
		if err != nil {
			return err
		}
		// Bind before creating any obligation or considering a guest. An
		// established but now disabled account still requires quarantine.
		if bound != nil && (plan != nil || len(pending) != 0 || !bound.matches(ctx, tx, u, targets)) {
			return store.ErrConflict
		}
		facts := checkedSAMLFacts(who)
		// A guest plan never applies to quarantine or to pending work.
		if u.ID != "" || len(pending) != 0 || facts.problem != nil {
			plan = nil
		}
		var fence samlJournalFence
		switch {
		case plan != nil:
			if len(plan.Pending) != 0 || len(plan.Cells) != len(targets) {
				return store.ErrConflict
			}
			fence = plan.checkJournal
		case bound != nil:
			fence = bound.checkJournal
		}
		deltas, err := samlAssignmentsTx(ctx, tx, targets, u, facts)
		if err != nil {
			return err
		}
		// A changed account is ineligible for first-sign-in confirmation.
		// Quarantine it without selecting a cell or claiming a fenced journal,
		// even when the cell registration has disappeared.
		quarantineOnly := bound != nil && !bound.neutral
		if !quarantineOnly {
			if err := s.samlJournalsTx(ctx, tx, deltas, fence); err != nil {
				return err
			}
		}
		decision.Deltas = deltas
		// The candidate savepoint must not undo obligations for the account
		// whose previous snapshot the outer denial is about to invalidate.
		if u.ID != "" {
			if err := s.samlRevocationIntentsTx(ctx, tx, u.ID, deltas); err != nil {
				return err
			}
		}
		switch {
		case u.Disabled || u.Retired:
			refusal = entraid.Refuse(entraid.AccountDisabled)
		case facts.problem != nil:
			refusal = facts.problem
		case quarantineOnly:
			refusal = entraid.Refuse(entraid.Internal)
		default:
			claims := facts.claims
			role, err := signInRole(ctx, tx, projection, claims, "")
			if err != nil {
				return err
			}
			if role == "" {
				refusal = entraid.Refuse(entraid.NoRole)
				for _, d := range deltas {
					if d.After.Role != "" {
						refusal = errSAMLCellUnavailable
						break
					}
				}
				break
			}
			var before int64
			if plan != nil {
				before, err = plan.start(ctx, tx, flow, who)
				if err != nil {
					return err
				}
			}
			// Keep the writer lock across candidate rollback and denial. An
			// existing session must not survive a partial loss of authority.
			if _, err := tx.ExecContext(ctx, `SAVEPOINT saml_candidate`); err != nil {
				return err
			}
			var choice samlStagedChoice
			choice, refusal = f.stagePlatformSAML(ctx, tx, projection, u, who, claims, role, fence)
			switch refusal {
			case errSAMLCellRights:
				if bound != nil && (choice.userID != u.ID || choice.ActiveTenantID != bound.generation.TenantID ||
					len(choice.TenantIDs) != 1 || choice.TenantIDs[0] != choice.ActiveTenantID ||
					len(deltas) != 1 || deltas[0].After != (samlAssignment{choice.Role, choice.PlatformAdmin}) ||
					deltas[0].Journal != samlJournalFenced || bound.checkJournal(ctx, s, 0, deltas[0].Target) != nil) {
					return store.ErrConflict
				}
				if u.ID == "" && len(pending) == 0 {
					decision.Guest, err = s.samlGuestCandidate(ctx, tx, who, choice, deltas, plan)
					if err != nil {
						return err
					}
				}
			case errSAMLCellUnavailable:
				// No usable destination; commit only the denial below.
			case nil:
				return ErrSession
			default:
				return refusal
			}
			if plan != nil && decision.Guest != nil {
				if err := s.checkPlatformSAML(ctx, tx, checked, flow, who); err != nil {
					return err
				}
				if err := s.denyPlatformSAML(ctx, tx, flow, who, "", refusal); err != nil {
					return err
				}
				decision.pin, err = plan.finish(ctx, tx, s, before, flow, who, claims, string(role), choice.userID, deltas)
				if err != nil {
					return err
				}
				decision.prepared = SAMLGuestPreparation{UserID: choice.userID, Selected: decision.Guest.Selected.SAMLCellGeneration}
				_, err := tx.ExecContext(ctx, `RELEASE saml_candidate`)
				return err
			}
			if _, err := tx.ExecContext(ctx, `ROLLBACK TO saml_candidate; RELEASE saml_candidate`); err != nil {
				return err
			}
		}
		if err := s.denyPlatformSAML(ctx, tx, flow, who, u.ID, refusal); err != nil {
			return err
		}
		if bound != nil && !quarantineOnly {
			if err := bound.recheck(ctx, tx, s, deltas[0]); err != nil {
				return err
			}
			if refusal == errSAMLCellRights {
				return bound.pin(ctx, tx)
			}
		}
		return nil
	})
	if err != nil {
		return samlPlatformDecision{}, err
	}
	return decision, refusal
}

func checkPlatformSAMLSettings(ctx context.Context, tx *sql.Tx, checked store.SignInSettings, flow store.SignInFlow, who entraid.Identity) error {
	cfg, err := signInSettings(ctx, tx)
	if err != nil {
		return err
	}
	credential, _ := activeCredential(cfg)
	if !cfg.Active || !checked.Active || cfg.Protocol != store.SignInProtocolSAML || checked.Protocol != cfg.Protocol ||
		cfg.Version != flow.ConfigVersion || checked.Version != cfg.Version || checked.TenantID != cfg.TenantID ||
		cfg.SAMLEntityID == "" || checked.SAMLEntityID != cfg.SAMLEntityID || checked.SAMLSigningCertificate != cfg.SAMLSigningCertificate ||
		credential == "" || credential != flow.CredentialID {
		return entraid.Refuse(entraid.SettingsChanged)
	}
	if who.Tenant != cfg.TenantID {
		return entraid.Refuse(entraid.WrongTenant)
	}
	if !entraid.ValidID(who.Tenant) || !entraid.ValidID(who.Subject) || who.AuthTime.IsZero() {
		return entraid.Refuse(entraid.TokenIdentity)
	}
	return nil
}

func (s *Service) checkPlatformSAML(ctx context.Context, tx *sql.Tx, checked store.SignInSettings, flow store.SignInFlow, who entraid.Identity) error {
	if err := checkPlatformSAMLSettings(ctx, tx, checked, flow, who); err != nil {
		return err
	}
	current, err := store.GetSignInFlow(ctx, tx, flow.ID)
	if err != nil {
		return err
	}
	now := s.Clock.Now()
	if flow.State != store.FlowPending || flow.Purpose != PurposeSignIn || flow.UserID != "" || flow.SessionHash != "" ||
		flow.Request != "" || flow.RequestHash != "" || flow.StateHash == "" || flow.BindingHash == "" ||
		flow.Result != "" || flow.Problem != "" || !flow.AuthTime.IsZero() || now.Before(flow.Created) || !now.Before(flow.Expires) {
		return entraid.Refuse(entraid.Expired)
	}
	flow.State = store.FlowExchanging
	if current != flow {
		return entraid.Refuse(entraid.Expired)
	}
	return nil
}

// stagePlatformSAML must roll back except for a separately confirmed first
// guest. Existing users still require cell team, approval and MCP reconciliation.
// Journal availability alone is not evidence of any of these. Never call
// storeSession here: SessionEntry also writes outside the platform transaction.
func (f *Federation) stagePlatformSAML(ctx context.Context, tx *sql.Tx, projection string, u store.User, who entraid.Identity, claims []store.DirectoryClaim, role authz.Role, fence samlJournalFence) (samlStagedChoice, error) {
	s := f.Service
	if u.ID == "" {
		if err := checkSAMLGuestAbsent(ctx, tx, who); err != nil {
			return samlStagedChoice{}, err
		}
		u = samlGuestUser(who, store.NewID("usr"), string(role))
		u.Created = s.Clock.Now()
		if err := store.CreateUser(ctx, tx, u); err != nil {
			return samlStagedChoice{}, err
		}
		if err := s.appendSAMLDecisionTx(ctx, tx, audit.Event{Actor: u.ID, Action: "user.created", ObjectType: "user", ObjectID: u.ID, Outcome: audit.OutcomeOK,
			Detail: map[string]any{"role": u.Role, "by": SourceDirectory}}); err != nil {
			return samlStagedChoice{}, err
		}
	} else if err := f.facts(ctx, tx, &u, who, role); err != nil {
		return samlStagedChoice{}, err
	}
	if err := s.snapshot(ctx, tx, u.ID, claims); err != nil {
		return samlStagedChoice{}, err
	}
	choice, err := enter(ctx, tx, &u, projection, "", true)
	if err != nil {
		return samlStagedChoice{}, err
	}
	// Maintenance needs every binding, not a fallback to a login-ready cell.
	// The caller rechecks the exact selection against the fenced deltas.
	if fence == nil {
		target, err := s.Audit.LoginTenant(ctx, tx, choice.ActiveTenantID, choice.TenantIDs)
		if errors.Is(err, store.ErrConflict) {
			return samlStagedChoice{}, errSAMLCellUnavailable
		}
		if err != nil {
			return samlStagedChoice{}, err
		}
		if target != choice.ActiveTenantID {
			choice, err = enter(ctx, tx, &u, projection, target, false)
			if err != nil {
				return samlStagedChoice{}, err
			}
		}
	}
	return samlStagedChoice{TenantSession: choice, userID: u.ID, Role: authz.Role(u.Role)}, errSAMLCellRights
}

// Quarantine only this verified identity's platform access. The snapshot is
// live authority for storedAccess, not an archive. Invalidate it even on an
// incomplete answer, without claiming that the directory reported no roles.
// This does not revoke any cell credential or approval.
func (s *Service) denyPlatformSAML(ctx context.Context, tx *sql.Tx, flow store.SignInFlow, who entraid.Identity, id string, refusal error) error {
	code, known := ProblemCode(refusal)
	if !known {
		code = entraid.Internal
		if errors.Is(refusal, ErrIncompleteGroups) {
			code = entraid.GroupOverage
		}
	}
	if err := store.InvalidateSignInTest(ctx, tx, flow.ConfigVersion, who.Tenant, who.Subject); err != nil {
		return err
	}
	if id != "" {
		if err := s.snapshot(ctx, tx, id, nil); err != nil {
			return err
		}
		if err := store.DeleteUserSessions(ctx, tx, id); err != nil {
			return err
		}
		if err := store.DeleteOpenConfirmations(ctx, tx, id); err != nil {
			return err
		}
		if err := store.ClearDirectoryVerification(ctx, tx, id); err != nil {
			return err
		}
	}
	if err := store.FinishSignInFlow(ctx, tx, flow.ID, store.FlowFailed, code, time.Time{}); err != nil {
		return err
	}
	finished, err := store.GetSignInFlow(ctx, tx, flow.ID)
	if err != nil {
		return err
	}
	flow.State, flow.Problem = store.FlowFailed, code
	if finished != flow {
		return store.ErrConflict
	}
	e := audit.Event{Actor: "anonymous", Action: "session.sign_in", Outcome: audit.OutcomeDenied,
		Detail: map[string]any{"method": SourceDirectory, "for": PurposeSignIn, "reason": code}}
	if id != "" {
		e.ObjectType, e.ObjectID = "user", id
	}
	switch refusal {
	case errSAMLCellRights:
		e.Detail["cell"] = "unreconciled"
	case errSAMLCellUnavailable:
		e.Detail["cell"] = "unavailable"
	}
	return s.appendSAMLDecisionTx(ctx, tx, e)
}
