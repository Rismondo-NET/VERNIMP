package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/directory"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLGuestHandoffExpectation is private operational input. Keep the original
// successful handoff, independently checking its user, projection and heads.
// Pin Before, PendingFlow, the full registry (target order) and AllRoleMappings
// before preparation. Bind the provider pair, optional signed name (empty if
// absent), entity and complete distinct claims to that same verified exchange.
// Never infer these from the snapshot or log the pins. Now is the app clock.
type SAMLGuestHandoffExpectation struct {
	Handoff                               SAMLGuestHandoff          `json:"-"`
	Before                                audit.Head                `json:"-"`
	PendingFlow                           store.SignInFlow          `json:"-"`
	IDPTenant, IDPSubject, Name, EntityID string                    `json:"-"`
	Claims                                []store.DirectoryClaim    `json:"-"`
	Targets                               []SAMLRevocationTarget    `json:"-"`
	Mappings                              []store.TenantRoleMapping `json:"-"`
	Pending                               []SAMLCellGeneration      `json:"-"`
	Now                                   time.Time                 `json:"-"`
}

// CheckSAMLGuestHandoffTx verifies only the platform half of an uninterrupted
// first-guest handoff. The app must open a fresh query-only transaction on the
// pinned physical file and keep all fences, journal and cell checks in force.
// A snapshot cannot establish freshness, historical cell absence, authority to
// write, completion or admission. Never replay the original failed exchange.
func CheckSAMLGuestHandoffTx(ctx context.Context, tx *sql.Tx, expected SAMLGuestHandoffExpectation) error {
	h := expected.Handoff
	work, err := ReadSAMLRevocationReceiptsTx(ctx, tx, h.Projection.Target.PlatformInstanceID, h.PlatformHead)
	if err != nil || len(work) != 0 {
		return store.ErrConflict
	}
	return expected.handoffState(ctx, tx, h.PlatformHead.Rows)
}

// Call only after authenticating the actual end and excluding prior work.
// The staged reader additionally verifies the single following receipt.
func (e SAMLGuestHandoffExpectation) handoffState(ctx context.Context, tx *sql.Tx, rows int) error {
	return e.handoffExchanges(ctx, tx, rows, nil)
}

func (e SAMLGuestHandoffExpectation) handoffExchanges(ctx context.Context, tx *sql.Tx, rows int, next *store.SignInFlow) error {
	h, f := e.Handoff, e.PendingFlow
	p, head := h.Projection, h.PlatformHead
	if ctx == nil || ctx.Err() != nil || tx == nil || len(e.Pending) != 0 || len(e.Claims) == 0 ||
		!samlInternalID(h.UserID, "usr_") || !entraid.ValidID(e.IDPTenant) || !entraid.ValidID(e.IDPSubject) ||
		e.EntityID == "" || e.Now.Before(f.Created) || !e.Now.Before(f.Expires) ||
		p.Target.State != SAMLTargetActive || !authz.ValidAccountRole(p.Role) ||
		!samlInternalID(p.CellInstanceID, "inst_") || p.CellInstanceID == p.Target.PlatformInstanceID ||
		!guestHandoffHead(e.Before) || !guestHandoffHead(h.CellHead) || h.CellHead.Hash == e.Before.Hash ||
		h.CellHead.Hash == head.Hash || head.Seq < 4 || head.Seq-3 != e.Before.Seq {
		return store.ErrConflict
	}
	if !guestHandoffHead(head) || !exactSAMLExchanges(ctx, tx, f, e.IDPTenant, next) ||
		!cleanGuestPrefix(ctx, tx, h.UserID, e.Before.Seq) {
		return store.ErrConflict
	}
	role, err := e.guestProjection(ctx, tx)
	if err != nil || !e.guestStorage(ctx, tx, role) {
		return store.ErrConflict
	}
	who := entraid.Identity{Tenant: e.IDPTenant, Subject: e.IDPSubject, Name: e.Name}
	state, err := samlGuestStateTx(ctx, tx, f, who, e.Claims, string(role), h.UserID)
	if err != nil || state.count != len(e.Claims) || !e.guestHistory(ctx, tx, state, role, rows) || ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}

func guestHandoffHead(h audit.Head) bool {
	return h.Seq > 0 && int64(h.Rows) == h.Seq && h.Hash != audit.GenesisHash && len(h.Hash) == 64 &&
		strings.Trim(h.Hash, "0123456789abcdef") == ""
}

// Compare every generation (even unmapped ones), then compute tenant and
// legacy default roles separately. No fabricated prior user or Ready verdict.
func (e SAMLGuestHandoffExpectation) guestProjection(ctx context.Context, tx *sql.Tx) (authz.Role, error) {
	p := e.Handoff.Projection
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return "", store.ErrConflict
	}
	version, err := store.SchemaVersion(ctx, tx)
	if err != nil || version != latest {
		return "", store.ErrConflict
	}
	registry, err := samlTargetRegistryTx(ctx, tx, p.Target.PlatformInstanceID)
	if err != nil || len(registry) != len(e.Targets) || registry[p.Target.TenantID] != p.Target {
		return "", store.ErrConflict
	}
	var last, defaultID string
	for _, target := range e.Targets {
		if target.TenantID <= last || registry[target.TenantID] != target || target.State != SAMLTargetActive ||
			target.SchemaVersion != latest || target.StateSince.After(e.Now) {
			return "", store.ErrConflict
		}
		last = target.TenantID
		if target.Default {
			defaultID = target.TenantID
		}
	}
	mappings, err := store.AllRoleMappings(ctx, tx)
	if err != nil || !slices.Equal(mappings, e.Mappings) {
		return "", store.ErrConflict
	}
	for _, m := range mappings {
		if !authz.ValidAccountRole(authz.Role(m.Role)) || (m.Target == store.PlatformTarget && m.Role != string(authz.Admin)) ||
			(m.Source == SourceDirectory && !validSAMLFact(m.DirectoryClaim)) || m.Created.After(e.Now) {
			return "", store.ErrConflict
		}
	}
	access := directory.MatchTargets(mappings, e.Claims)
	if len(access) != 1 || access[p.Target.TenantID] != p.Role || access[store.PlatformTarget] != "" {
		return "", store.ErrConflict
	}
	return signInRole(ctx, tx, defaultID, e.Claims, "")
}

// Store reads decode byte strings and collapse request/team-only flags into
// one projected role. Require the actual row to be the writer's encoding.
func (e SAMLGuestHandoffExpectation) guestStorage(ctx context.Context, tx *sql.Tx, role authz.Role) bool {
	raw := role
	if role == authz.Requester || role == authz.Scoped {
		raw = authz.Viewer
	}
	const query = `SELECT (SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND sql GLOB 'CREATE TABLE *'
		AND name IN ('users','sign_in_settings','sign_in_flows','tenant_members','platform_verified_groups',
			'verified_team_groups','team_member_sources','sessions','approvals','mcp_tokens','schema_migrations','tenant_role_mappings'))=12
		AND EXISTS(SELECT 1 FROM main.sign_in_settings WHERE saml_entity_id=?1)
		AND (SELECT count(*) FROM main.users WHERE CAST(username AS TEXT)=?2)=1
		AND EXISTS(SELECT 1 FROM main.users WHERE id=?3 AND username COLLATE BINARY=?2 AND role=?4
			AND request_only=?5 AND team_only=?6 AND disabled=0 AND retired=0 AND typeof(created_ms)='integer')
		AND NOT EXISTS(SELECT 1 FROM main.tenant_role_mappings WHERE tenant_id IS NOT nullif(target,'platform')
			OR typeof(target)<>'text' OR typeof(source)<>'text' OR typeof(kind)<>'text' OR typeof(value)<>'text'
			OR typeof(display_name)<>'text' OR typeof(role)<>'text' OR typeof(created_ms)<>'integer')`
	var ok bool
	return tx.QueryRowContext(ctx, query, e.EntityID, SourceDirectory+":"+e.IDPTenant+":"+e.IDPSubject,
		e.Handoff.UserID, string(raw), role == authz.Requester, role == authz.Scoped).Scan(&ok) == nil && ok
}

// The authenticated end alone is insufficient: require the exact three
// adjacent events following the independently retained prefix. Creation and
// verification use separate clock reads and need not share a millisecond.
func (e SAMLGuestHandoffExpectation) guestHistory(ctx context.Context, tx *sql.Tx, state samlGuestState, role authz.Role, rows int) bool {
	created, err := json.Marshal(map[string]any{"role": string(role), "by": SourceDirectory})
	if err != nil || state.created.Before(e.PendingFlow.Created) {
		return false
	}
	denied, err := json.Marshal(map[string]any{"method": SourceDirectory, "for": PurposeSignIn,
		"reason": entraid.Internal, "cell": "unreconciled"})
	if err != nil {
		return false
	}
	const query = `SELECT d.hash FROM main.audit_log b
		JOIN main.audit_log c ON c.seq=b.seq+1 AND c.prev_hash=b.hash
		JOIN main.audit_log d ON d.seq=c.seq+1 AND d.prev_hash=c.hash
		JOIN main.audit_log h ON h.seq=d.seq+1 AND h.prev_hash=d.hash
		WHERE b.seq=?1 AND b.hash=?2 AND c.actor=?3 AND c.action='user.created' AND c.object_type='user'
		AND c.object_id=?3 AND c.outcome=?4 AND c.detail=?5 AND d.actor='anonymous' AND d.action='session.sign_in'
		AND d.object_type='' AND d.object_id='' AND d.outcome=?6 AND d.detail=?7
		AND typeof(c.hash)='text' AND typeof(d.hash)='text' AND typeof(c.ts_ms)='integer'
		AND typeof(d.ts_ms)='integer' AND typeof(h.ts_ms)='integer' AND b.ts_ms<=c.ts_ms
		AND c.ts_ms BETWEEN ?8 AND ?9 AND d.ts_ms BETWEEN ?9 AND h.ts_ms AND h.ts_ms<=?10`
	h := e.Handoff
	var prev audit.Head
	return tx.QueryRowContext(ctx, query, e.Before.Seq, e.Before.Hash, h.UserID, audit.OutcomeOK, string(created),
		audit.OutcomeDenied, string(denied), store.Ms(state.created), store.Ms(state.verified), store.Ms(e.Now)).Scan(&prev.Hash) == nil &&
		guestEventMatches(ctx, tx, h.PlatformHead, prev, h.event(e.PendingFlow.ConfigVersion), rows)
}
