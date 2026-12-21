package authn

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Private to one verified exchange. Neither the assertion nor directory facts
// need to cross the API boundary to confirm the commit.
type samlGuestPin struct {
	head  audit.Head
	role  string
	state samlGuestState
}

type samlGuestState struct {
	created, verified time.Time
	count             int
}

// Called only with the validated identity of the signed exchange.
func samlGuestUser(who entraid.Identity, id, role string) store.User {
	name := who.Name
	if name == "" {
		name = "Microsoft user " + who.Subject[:8]
	}
	return store.User{ID: id, Username: SourceDirectory + ":" + who.Tenant + ":" + who.Subject,
		IDPTenant: who.Tenant, IDPSubject: who.Subject, Role: role, DisplayName: name}
}

// Use the same signed expectations on both sides of commit. The stored legacy
// projection may differ from the role on the selected tenant.
func samlGuestStateTx(ctx context.Context, tx *sql.Tx, flow store.SignInFlow, who entraid.Identity,
	claims []store.DirectoryClaim, role, userID string) (samlGuestState, error) {
	return guestIdentityTx(ctx, tx, flow, who, claims, role, userID, "")
}

// Only the private post-entry reader supplies a session hash, and must also
// authenticate that exact row, tenant, policy and terminal exchange.
func guestIdentityTx(ctx context.Context, tx *sql.Tx, flow store.SignInFlow, who entraid.Identity,
	claims []store.DirectoryClaim, role, userID, sessionHash string) (samlGuestState, error) {
	var none samlGuestState
	u, err := store.GetUserByIdentity(ctx, tx, who.Tenant, who.Subject)
	want := samlGuestUser(who, userID, role)
	if err != nil || u.ID != want.ID || u.Username != want.Username || u.DisplayName != want.DisplayName ||
		u.IDPTenant != want.IDPTenant || u.IDPSubject != want.IDPSubject || u.Role != role ||
		u.Disabled || u.Retired || u.PasswordHash != "" || u.IDPLogin != "" {
		return none, store.ErrConflict
	}
	flow.State, flow.Problem = store.FlowFailed, entraid.Internal
	got, err := store.GetSignInFlow(ctx, tx, flow.ID)
	if err != nil || got != flow {
		return none, store.ErrConflict
	}
	facts, err := store.ListPlatformVerifiedGroups(ctx, tx, userID)
	if err != nil || len(facts) == 0 || len(facts) > len(claims) {
		return none, store.ErrConflict
	}
	remaining := make(map[store.DirectoryClaim]bool, len(claims))
	for _, claim := range claims {
		remaining[claim] = true
	}
	for _, row := range facts {
		if !remaining[row.DirectoryClaim] || !validSAMLFact(row.DirectoryClaim) || !row.Verified.Equal(facts[0].Verified) {
			return none, store.ErrConflict
		}
		delete(remaining, row.DirectoryClaim)
	}
	// Count byte-equivalent rows too: a second non-text key is not absence.
	// Sessions for other platform accounts are unrelated to this exchange.
	const check = `SELECT (SELECT count(*) FROM main.users WHERE CAST(id AS TEXT)=?1 OR
		(CAST(idp_tenant AS TEXT)=?2 AND CAST(idp_subject AS TEXT)=?3))=1
		AND EXISTS(SELECT 1 FROM main.users WHERE id=?1 AND directory_verified_ms IS NULL
			AND typeof(username)='text' AND typeof(display_name)='text' AND password_hash='' AND idp_login='')
		AND (SELECT count(*) FROM main.sign_in_flows WHERE CAST(id AS TEXT)=?5 OR CAST(state_hash AS TEXT)=?6)=1
		AND EXISTS(SELECT 1 FROM main.sign_in_flows WHERE id=?5 AND state_hash=?6 AND state=?7 AND problem=?8
			AND user_id='' AND session_hash='' AND result='' AND auth_time_ms IS NULL)
		AND (SELECT count(*) FROM main.sessions WHERE CAST(user_id AS TEXT)=?1)=(?9<>'')
		AND (?9='' OR EXISTS(SELECT 1 FROM main.sessions WHERE user_id=?1 AND id_hash=?9))
		AND NOT EXISTS(SELECT 1 FROM main.sign_in_flows WHERE CAST(user_id AS TEXT)=?1)
		AND NOT EXISTS(SELECT 1 FROM main.sign_in_settings WHERE CAST(tested_subject AS TEXT)=?3)
		AND (SELECT count(*) FROM main.platform_verified_groups WHERE CAST(user_id AS TEXT)=?1)=?4
		AND NOT EXISTS(SELECT 1 FROM main.platform_verified_groups WHERE user_id=?1 AND
			(typeof(source)<>'text' OR typeof(kind)<>'text' OR typeof(value)<>'text' OR typeof(verified_ms)<>'integer'))`
	var exact bool
	if len(remaining) != 0 || tx.QueryRowContext(ctx, check, userID, who.Tenant, who.Subject, len(facts),
		flow.ID, flow.StateHash, flow.State, flow.Problem, sessionHash).Scan(&exact) != nil || !exact {
		return none, store.ErrConflict
	}
	return samlGuestState{created: u.Created, verified: facts[0].Verified, count: len(facts)}, nil
}

// Only after commit. Never close a live platform or registered cell handle
// if an opener violates its contract.
func (p SAMLGuestPlan) readPlatform(ctx context.Context, s *Service, check func(*sql.Tx) error) error {
	if ctx.Err() != nil || p.OpenPlatformReader == nil || s.DB == nil || s.DB.Path() == "" {
		return store.ErrConflict
	}
	live := s.DB
	reader, err := p.OpenPlatformReader(ctx)
	if !p.ownsReader(reader, live) || (s.DB != nil && reader.SQL() == s.DB.SQL()) {
		return store.ErrConflict
	}
	if err != nil || ctx.Err() != nil || s.DB != live || reader.Path() != live.Path() {
		_ = reader.Close()
		return store.ErrConflict
	}
	err = reader.Tx(ctx, func(tx *sql.Tx) error {
		if !samlReceiptReader(ctx, tx) || !samlTargetPlatform(ctx, tx, p.PlatformInstanceID, true) {
			return store.ErrConflict
		}
		return check(tx)
	})
	if closeErr := reader.Close(); err != nil || closeErr != nil || ctx.Err() != nil || s.DB != live {
		return store.ErrConflict
	}
	return nil
}

func (p SAMLGuestPlan) confirm(ctx context.Context, s *Service, cfg store.SignInSettings, flow store.SignInFlow,
	who entraid.Identity, out samlPlatformDecision) error {
	return p.readPlatform(ctx, s, func(tx *sql.Tx) error {
		if !out.pin.matchesHead(ctx, tx, p.PlatformHead) {
			return store.ErrConflict
		}
		return p.confirmState(ctx, tx, s, splitSAMLExchange{cfg, flow, who}, out)
	})
}

// The same signed facts, exact failed exchange and full original registry
// must survive both preparation and any later handoff in this operation.
func (p SAMLGuestPlan) confirmState(ctx context.Context, tx *sql.Tx, s *Service, x splitSAMLExchange, out samlPlatformDecision) error {
	pin, flow, who := out.pin, x.flow, x.who
	if checkPlatformSAMLSettings(ctx, tx, x.cfg, flow, who) != nil {
		return store.ErrConflict
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return store.ErrConflict
	}
	version, err := store.SchemaVersion(ctx, tx)
	if err != nil || version != latest {
		return store.ErrConflict
	}
	facts := checkedSAMLFacts(who)
	state, err := samlGuestStateTx(ctx, tx, flow, who, facts.claims, pin.role, out.prepared.UserID)
	if err != nil || state != pin.state || facts.problem != nil {
		return store.ErrConflict
	}
	// Recompute the original first-guest comparison (no prior account),
	// including unassigned generations, using the freshly observed policy.
	registry, err := samlTargetRegistryTx(ctx, tx, p.PlatformInstanceID)
	if err != nil || len(p.Pending) != 0 || len(registry) != len(out.Deltas) || len(registry) != len(p.Cells) {
		return store.ErrConflict
	}
	targets := make([]SAMLRevocationTarget, len(out.Deltas))
	for i, c := range p.Cells {
		targets[i] = registry[c.TenantID]
		if targets[i] != out.Deltas[i].Target {
			return store.ErrConflict
		}
	}
	// Recheck every live maintenance binding, including unmapped cells.
	deltas, err := samlAssignmentsTx(ctx, tx, targets, store.User{}, facts)
	if err != nil || s.samlJournalsTx(ctx, tx, deltas, p.checkJournal) != nil ||
		!slices.Equal(deltas, out.Deltas) || !s.Clock.Now().Before(flow.Expires) {
		return store.ErrConflict
	}
	return nil
}

func (pin samlGuestPin) matchesHead(ctx context.Context, tx *sql.Tx, before audit.Head) bool {
	h := pin.head
	var exact bool
	return h.Seq == before.Seq+2 && h.Rows == before.Rows+2 && int64(h.Rows) == h.Seq &&
		tx.QueryRowContext(ctx, `SELECT count(*)=? AND max(seq)=? FROM main.audit_log`, h.Rows, h.Seq).Scan(&exact) == nil && exact &&
		audit.CheckSnapshot(ctx, tx, h.Seq, h.Hash) == nil
}
