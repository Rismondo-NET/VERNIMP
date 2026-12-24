package authn

import (
	"context"
	"database/sql"
	"reflect"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SplitSAMLSignInPlan belongs to the owner of the pinned platform. Hold
// publication, restore and account changes fenced through the result. Check
// must establish physical binding, journal readiness and independent absence
// of account, username, references and approvals in each cell. Check gets
// the verified assignment's target: a tenant ID, or store.PlatformTarget for
// a platform-wide grant. Only the cells that grant reaches must prove they
// have no running or unresolved work; a known scheduled retry still gives the
// viewer no job authority. Identity, revocation and binding evidence is
// required from every cell. It runs inside the platform writer and must
// never mutate or commit it.
type SplitSAMLSignInPlan struct {
	PlatformHead audit.Head                                                                     `json:"-"`
	Check        func(context.Context, *sql.Tx, SAMLRevocationTarget, store.User, string) error `json:"-"`
}

// SignInSplitSAML is the callback entry. Unlike pure verification it also
// consumes authenticated incomplete group responses for denial only. Neither
// a bad signature nor an unbound identity can trigger account invalidation.
func (f *Federation) SignInSplitSAML(ctx context.Context, in Callback, p SplitSAMLSignInPlan) (Arrival, error) {
	if p.Check == nil || !guestHandoffHead(p.PlatformHead) {
		return Arrival{}, store.ErrConflict
	}
	d, err := f.verifySplitSAML(ctx, in, &p)
	if err != nil {
		return Arrival{}, store.ErrConflict
	}
	return d.SignIn(ctx, f, p)
}

// SignIn consumes the private exchange instead of Consume. A nil error with
// a Problem is a committed refusal. Errors may outlive a durable claim, cell
// intent or session. Never replay, use Complete or issue a cookie on error.
func (d VerifiedSplitSAML) SignIn(ctx context.Context, f *Federation, p SplitSAMLSignInPlan) (Arrival, error) {
	e := d.entry
	if e == nil || e.spent.Swap(true) || !e.current(ctx, f) || p.Check == nil || !guestHandoffHead(p.PlatformHead) {
		return Arrival{}, store.ErrConflict
	}
	s := f.Service
	out := Arrival{Purpose: PurposeSignIn, FlowID: e.x.flow.ID}
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if !e.current(ctx, f) || !e.matches(ctx, tx, store.FlowExchanging) || s.checkPlatformSAML(ctx, tx, e.x.cfg, e.x.flow, e.x.who) != nil ||
			ValidateSplitSAMLSettings(e.x.cfg, f.RedirectURI, s.Clock) != nil {
			return store.ErrConflict
		}
		work, err := SAMLRevocationWorkTx(ctx, tx, e.instance, p.PlatformHead)
		var clean bool
		const noPreparation = `SELECT NOT EXISTS(SELECT 1 FROM main.audit_log WHERE action IN (?,?,?,?,?,?,?))`
		if err != nil || len(work) != 0 || tx.QueryRowContext(ctx, noPreparation, SAMLRevocationReceiptAction,
			SAMLGuestPreparedAction, SAMLGuestStagedAction, SAMLGuestStagedReceiptAction, SAMLGuestViewerIntentAction,
			samlGuestViewerAction, SAMLGuestViewerReceiptAction).Scan(&clean) != nil || !clean {
			return store.ErrConflict
		}
		targets, err := SAMLRevocationTargetsTx(ctx, tx, e.instance, nil)
		if err != nil || len(targets) == 0 {
			return store.ErrConflict
		}
		u, pin, err := e.platformAccount(ctx, tx)
		if err != nil {
			return store.ErrConflict
		}
		fresh := pin == ""
		grant, err := platformSAMLAssignment(ctx, tx, e.x.cfg, e.claims)
		denial := e.problem != nil || err != nil
		if !fresh {
			// Even a newly signed response for the current configuration
			// must prove a fresh authentication after the last release.
			var stale bool
			if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM main.audit_log
 WHERE action=? AND object_id=? AND ts_ms>=?)`, platformSAMLUnlocked, u.ID, store.Ms(e.x.who.AuthTime)).Scan(&stale) != nil || stale {
				return store.ErrConflict
			}
			want := samlGuestUser(e.x.who, u.ID, string(authz.Viewer))
			denial = denial || grant.fingerprint != pin || want.DisplayName != u.DisplayName ||
				(!currentPlatformSAML(ctx, tx, u) && !e.afterPlatformRotation(ctx, tx, u))
		}
		writeCtx := audit.WithoutActingTeam(ctx)
		if denial {
			id := u.ID
			if fresh {
				id = ""
			}
			if e.refusePlatform(writeCtx, tx, s, id) != nil || !e.current(ctx, f) {
				return store.ErrConflict
			}
			out.Problem = entraid.NoRole
			return nil
		}
		// Suspension is not withdrawal of a group. Refuse entry without
		// permanently disabling an otherwise unchanged assignment.
		if !slices.ContainsFunc(targets, func(t SAMLRevocationTarget) bool {
			return t.State == SAMLTargetActive && (grant.target == store.PlatformTarget || t.TenantID == grant.target)
		}) {
			return store.ErrConflict
		}
		if fresh {
			u.Created = store.T(store.Ms(s.Clock.Now()))
			if !cleanGuestPrefix(ctx, tx, u.ID, p.PlatformHead.Seq) {
				return store.ErrConflict
			}
		}
		var before, after, prior int64
		if tx.QueryRowContext(ctx, "SELECT total_changes(),(SELECT count(*) FROM main.platform_verified_groups WHERE CAST(user_id AS TEXT)=?)", u.ID).Scan(&before, &prior) != nil || fresh && prior != 0 {
			return store.ErrConflict
		}
		// The grant was resolved from the verified claims in this
		// transaction. Never pass a target the session cannot enter.
		if grant.target == "" {
			return store.ErrConflict
		}
		for _, target := range targets {
			if !e.current(ctx, f) || p.Check(ctx, tx, target, u, grant.target) != nil {
				return store.ErrConflict
			}
		}
		if !e.current(ctx, f) || tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&after) != nil || before != after {
			return store.ErrConflict
		}
		want := prior + int64(len(e.claims))
		if fresh {
			if store.CreateUser(ctx, tx, u) != nil || s.appendSAMLDecisionTx(writeCtx, tx, platformSAMLEvent(e.instance, u, grant)) != nil {
				return store.ErrConflict
			}
			want += 2
		}
		if s.snapshot(ctx, tx, u.ID, e.claims) != nil || !currentPlatformSAML(ctx, tx, u) || !e.current(ctx, f) ||
			tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&after) != nil || after-before != want {
			return store.ErrConflict
		}
		session, err := s.newSession()
		if err != nil {
			return store.ErrConflict
		}
		session.User = u
		session.Expires = store.T(store.Ms(s.Clock.Now())).Add(directorySession(e.x.cfg.SessionMinutes))
		if tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&before) != nil ||
			s.storeSession(writeCtx, tx, &session, viewerSignInDetail()) != nil ||
			store.FinishSignInFlow(ctx, tx, e.x.flow.ID, store.FlowUsed, "", e.x.who.AuthTime) != nil ||
			tx.QueryRowContext(ctx, "SELECT total_changes()").Scan(&after) != nil || after-before != 5 ||
			!e.checkLogin(ctx, tx, s, session, grant, p.PlatformHead, fresh) || !e.current(ctx, f) {
			return store.ErrConflict
		}
		out.Session = &session
		return nil
	})
	if err != nil || !e.current(ctx, f) {
		return Arrival{}, store.ErrConflict
	}
	return out, nil
}

// A changed grant cannot upgrade an existing session. Disable the registered
// identity and drop all its prior authority in this transaction. A later
// assertion alone must never re-enable a withdrawn account.
func (e *verifiedSplitEntry) refusePlatform(ctx context.Context, tx *sql.Tx, s *Service, id string) error {
	if id != "" {
		if store.SetUserDisabled(ctx, tx, id, true) != nil || store.ReplaceVerifiedTeamGroups(ctx, tx, id, SourceDirectory, nil) != nil ||
			store.RevokeUserMCPTokens(ctx, tx, id, s.Clock.Now()) != nil {
			return store.ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sign_in_flows WHERE state IN ('pending','exchanging','confirmed')
   AND session_hash IN (SELECT id_hash FROM sessions WHERE user_id=?)`, id); err != nil {
			return store.ErrConflict
		}
	}
	if err := s.denyPlatformSAML(ctx, tx, e.x.flow, e.x.who, id, entraid.Refuse(entraid.NoRole)); err != nil {
		return store.ErrConflict
	}
	if id != "" {
		const query = `SELECT EXISTS(SELECT 1 FROM users WHERE id=?1 AND disabled=1 AND directory_verified_ms IS NULL)
 AND NOT EXISTS(SELECT 1 FROM sessions WHERE CAST(user_id AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM mcp_tokens WHERE CAST(user_id AS TEXT)=?1 AND revoked_ms IS NULL)
 AND NOT EXISTS(SELECT 1 FROM verified_team_groups WHERE CAST(user_id AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM platform_verified_groups WHERE CAST(user_id AS TEXT)=?1)
 AND NOT EXISTS(SELECT 1 FROM sign_in_flows WHERE CAST(user_id AS TEXT)=?1 AND state IN ('pending','exchanging','confirmed'))`
		var ok bool
		if tx.QueryRowContext(ctx, query, id).Scan(&ok) != nil || !ok {
			return store.ErrConflict
		}
	}
	return nil
}

func (e *verifiedSplitEntry) checkLogin(ctx context.Context, tx *sql.Tx, s *Service, out Session, g platformSAMLGrant, head audit.Head, fresh bool) bool {
	if !IsSplitSAMLUser(out.User) || out.Projected || !out.proof.At.IsZero() || len(out.User.TeamGrants) != 0 || out.User.Role != string(g.role) ||
		out.PlatformAdmin != (g.target == store.PlatformTarget) || (!out.PlatformAdmin && (g.role != authz.Viewer || out.ActiveTenantID != g.target || !slices.Equal(out.TenantIDs, []string{g.target}))) ||
		!e.matches(ctx, tx, store.FlowUsed) {
		return false
	}
	id, err := s.tenantIdentity(ctx, tx, digest(out.Token))
	if err != nil || !reflect.DeepEqual(id.user, out.User) || id.ActiveTenantID != out.ActiveTenantID ||
		id.PlatformAdmin != out.PlatformAdmin || !slices.Equal(id.TenantIDs, out.TenantIDs) || id.row.CSRFHash != digest(out.CSRF) ||
		!id.row.Expires.Equal(out.Expires) || !id.row.LastSeen.Equal(id.row.Created) || id.row.Created.Before(store.T(store.Ms(e.x.who.AuthTime))) {
		return false
	}
	seq := head.Seq
	if fresh {
		seq++
	}
	const suffix = `SELECT json_extract(e.detail,'$.correlationId') FROM main.audit_log e JOIN main.audit_log a ON a.seq=e.seq+1
 WHERE e.seq=?1+1 AND a.seq=(SELECT max(seq) FROM main.audit_log)
 AND e.actor=?2 AND e.object_id=?3 AND e.object_type='tenant' AND e.action='session.tenant_entered' AND e.outcome='ok'
 AND a.actor=?2 AND a.object_id=?2 AND a.object_type='user' AND a.action='session.sign_in' AND a.outcome='ok'
 AND json_extract(a.detail,'$.method')=?4`
	var pair string
	return tx.QueryRowContext(ctx, suffix, seq, out.User.ID, out.ActiveTenantID, SourceDirectory).Scan(&pair) == nil && samlInternalID(pair, "pair_") && audit.CheckSnapshot(ctx, tx, head.Seq, head.Hash) == nil
}
