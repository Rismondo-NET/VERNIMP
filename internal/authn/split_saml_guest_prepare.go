package authn

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLGuestCell is an independently pinned expectation of absence, not a
// caller's verdict. DB and Audit must be the live registered pair. The actual
// check uses a separate, fresh query-only connection, never a supplied snapshot.
type SAMLGuestCell struct {
	SAMLCellGeneration
	CellInstanceID string
	Head           audit.Head
	DB             *store.DB
	// OpenReader transfers a fresh query-only handle for this fenced cell only.
	OpenReader func(context.Context) (*store.DB, error)
	Audit      *audit.Writer
}

// SAMLGuestAbsenceCheck must independently confirm the exact physical file,
// generation, identity pair, absence (including approval references) and head
// from a fresh fenced view. Never log the binding, write, or call the platform
// again. Even a nil result cannot substitute for the separate store check.
type SAMLGuestAbsenceCheck func(context.Context, SAMLRevocationTarget, store.SplitCellDirectoryBinding, audit.Head) error

// SAMLGuestJournalCheck is the app's read-only maintenance binding, never a
// login readiness check. Under the held publication and admission fences it
// must revalidate the exact active generation, default, file and live DB/writer
// pair, closed gates and healthy chains on every call. Compare pointers only;
// never write, rebind a journal or acquire another platform connection.
type SAMLGuestJournalCheck func(context.Context, SAMLRevocationTarget, *store.DB, *audit.Writer) error

// SAMLGuestPlan must cover the entire registry in SAMLRevocationTargetsTx
// order, including tenants without a mapping. Pending is additional known work,
// not a replacement for reading the platform's independently anchored history.
type SAMLGuestPlan struct {
	PlatformInstanceID string
	PlatformHead       audit.Head
	// OpenPlatformReader transfers a fresh query-only handle after commit.
	// The app must bind it to the same fenced physical file and verified schema;
	// a matching path alone cannot detect a file replacement. Never reuse a pool.
	OpenPlatformReader func(context.Context) (*store.DB, error)
	Pending            []SAMLCellGeneration
	Cells              []SAMLGuestCell
	CheckJournal       SAMLGuestJournalCheck
	Check              SAMLGuestAbsenceCheck

	// Set only by PrepareSAMLGuestHandoff on its own copy, before claim.
	projection *SAMLGuestProjection
}

// SAMLGuestPreparation identifies a committed, freshly confirmed platform account.
// It is neither admission evidence nor permission to materialize cell grants.
type SAMLGuestPreparation struct {
	UserID   string
	Selected SAMLCellGeneration
}

// PrepareSAMLGuest is an isolated provisioning operation, NOT a callback route.
// The app must fence admission, writes, restore and publication across ALL cells,
// independently pin files, schemas, generations, instances and current heads and
// keep those fences through commit and fresh readback. Never infer expected
// absence from a failed withdrawal. Do not retry an uncertain commit blindly.
// Even on success the sign-in is denied; never pass this exchange to Complete.
// A conflict is not proof of rollback: an existing account follows the normal
// quarantine path, a claimed exchange can remain exchanging, or the account
// can already be committed if fresh confirmation fails. Keep the fence closed
// and reconcile independently; never replay the exchange.
func (f *Federation) PrepareSAMLGuest(ctx context.Context, in Callback, plan SAMLGuestPlan) (SAMLGuestPreparation, error) {
	_, out, err := f.prepareSAMLGuest(ctx, in, &plan)
	return out.prepared, err
}

// Both operations own exactly one signed exchange. Never reconstruct this
// evidence from a caller-supplied preparation or a previously failed flow.
func (f *Federation) prepareSAMLGuest(ctx context.Context, in Callback, plan *SAMLGuestPlan) (splitSAMLExchange, samlPlatformDecision, error) {
	plan.Cells, plan.Pending = slices.Clone(plan.Cells), slices.Clone(plan.Pending)
	x, err := f.claimSplitSAML(ctx, in, nil)
	if err != nil {
		return splitSAMLExchange{}, samlPlatformDecision{}, store.ErrConflict
	}
	s, live, writer := f.Service, f.Service.DB, f.Service.Audit
	out, err := f.decidePlatformSAML(ctx, x, plan.PlatformInstanceID, plan.Pending, plan, nil)
	if err != errSAMLCellRights || out.prepared.UserID == "" || f.Service != s || s.DB != live || s.Audit != writer ||
		plan.confirm(ctx, s, x.cfg, x.flow, x.who, out) != nil || f.Service != s || s.DB != live || s.Audit != writer {
		return splitSAMLExchange{}, samlPlatformDecision{}, store.ErrConflict
	}
	return x, out, nil
}

// Keep the exact pending row together with the settings and signed identity
// checked against it. No isolated operation accepts a preclaimed callback.
type splitSAMLExchange struct {
	cfg  store.SignInSettings
	flow store.SignInFlow
	who  entraid.Identity
}

func (f *Federation) claimSplitSAML(ctx context.Context, in Callback, expected *store.SplitSAMLAccount) (splitSAMLExchange, error) {
	return f.claimPinnedSplitSAML(ctx, in, expected, nil)
}

// When an independent browser pin is available, compare the entire row
// before verifying and claiming. Never claim a different pending exchange.
func (f *Federation) claimPinnedSplitSAML(ctx context.Context, in Callback, expected *store.SplitSAMLAccount, pin *store.SignInFlow) (splitSAMLExchange, error) {
	var none splitSAMLExchange
	if ctx == nil || ctx.Err() != nil || f == nil || f.Service == nil || !f.Service.PlatformOnly() ||
		f.Service.DB == nil || f.db() == nil || f.Service.Audit == nil || f.Service.Clock == nil || f.RedirectURI == "" ||
		in.State == "" || len(in.State) > 128 || in.Cookie == "" || len(in.Cookie) > 128 || in.SAMLResponse == "" {
		return none, store.ErrConflict
	}
	flow, err := store.GetSignInFlowByState(ctx, f.db(), digest(in.State))
	if err != nil || (pin != nil && flow != *pin) || flow.State != store.FlowPending || flow.Purpose != PurposeSignIn ||
		subtle.ConstantTimeCompare([]byte(flow.BindingHash), []byte(digest(in.Cookie))) != 1 {
		return none, store.ErrConflict
	}
	cfg, err := f.Settings(ctx)
	if err != nil || !cfg.Active || cfg.Protocol != store.SignInProtocolSAML || cfg.Version != flow.ConfigVersion {
		return none, store.ErrConflict
	}
	who, err := f.identity(ctx, cfg, flow, in)
	if err != nil || (expected != nil && (who.Tenant != expected.IDPTenant || who.Subject != expected.IDPSubject)) {
		return none, store.ErrConflict
	}
	claimed, err := store.ClaimSignInFlow(ctx, f.db(), flow.ID, f.Service.Clock.Now())
	if err != nil || !claimed {
		return none, store.ErrConflict
	}
	return splitSAMLExchange{cfg, flow, who}, nil
}

// Check the pinned prefix before the provisional user.created row exists.
// A verified empty work list still does not establish absence in any cell.
func (p SAMLGuestPlan) start(ctx context.Context, tx *sql.Tx, flow store.SignInFlow, who entraid.Identity) (int64, error) {
	var baseline int64
	var dirty, readOnly bool
	if p.OpenPlatformReader == nil || tx.QueryRowContext(ctx, `PRAGMA read_uncommitted`).Scan(&dirty) != nil || dirty ||
		tx.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&readOnly) != nil || readOnly ||
		tx.QueryRowContext(ctx, `SELECT total_changes() + count(*) FROM main.sign_in_settings
			WHERE version=? AND tenant_id=? AND tested_subject=?`, flow.ConfigVersion, who.Tenant, who.Subject).Scan(&baseline) != nil {
		return 0, store.ErrConflict
	}
	work, err := SAMLRevocationWorkTx(ctx, tx, p.PlatformInstanceID, p.PlatformHead)
	if err != nil || len(work) != 0 {
		return 0, store.ErrConflict
	}
	return baseline, nil
}

// A missing or lost maintenance binding is a conflict, not a reason to try
// another tenant or consult a journal's ordinary Ready function.
func (p SAMLGuestPlan) checkJournal(ctx context.Context, s *Service, n int, target SAMLRevocationTarget) error {
	if p.CheckJournal == nil || ctx.Err() != nil || n >= len(p.Cells) || target.State != SAMLTargetActive ||
		target.PlatformInstanceID != p.PlatformInstanceID {
		return store.ErrConflict
	}
	c := p.Cells[n]
	if c.SAMLCellGeneration != target.SAMLCellGeneration {
		return store.ErrConflict
	}
	return p.CheckJournal.verify(ctx, s, target, c.DB, c.Audit)
}

// Only the app can verify the live cell pair and closed gates. Do not call
// MatchesTenant here: it requires ordinary admission to be open.
func (check SAMLGuestJournalCheck) verify(ctx context.Context, s *Service, target SAMLRevocationTarget, db *store.DB, writer *audit.Writer) error {
	if check == nil || ctx.Err() != nil || target.State != SAMLTargetActive || db == nil || db.SQL() == nil || s.DB == nil ||
		db.SQL() == s.DB.SQL() || writer == nil || writer == s.Audit ||
		check(ctx, target, db, writer) != nil || ctx.Err() != nil {
		return store.ErrConflict
	}
	return nil
}

// Broken openers cannot transfer ownership of any borrowed live pool.
func (p SAMLGuestPlan) ownsReader(reader, platform *store.DB) bool {
	if reader == nil || reader.SQL() == nil || platform == nil || reader.SQL() == platform.SQL() {
		return false
	}
	for _, c := range p.Cells {
		if c.DB != nil && reader.SQL() == c.DB.SQL() {
			return false
		}
	}
	return true
}

func (p SAMLGuestPlan) checkCell(ctx context.Context, platform *store.DB, c SAMLGuestCell, schema int, b store.SplitCellDirectoryBinding) error {
	if c.OpenReader == nil {
		return store.ErrConflict
	}
	reader, err := c.OpenReader(ctx)
	if !p.ownsReader(reader, platform) {
		return store.ErrConflict
	}
	if err != nil || reader.Path() != c.DB.Path() {
		_ = reader.Close()
		return store.ErrConflict
	}
	err = reader.Tx(ctx, func(tx *sql.Tx) error {
		if store.CheckSplitCellDirectoryAbsent(ctx, tx, b, SourceDirectory) != nil {
			return store.ErrConflict
		}
		version, err := store.SchemaVersion(ctx, tx)
		var exact bool
		if err != nil || version != schema || tx.QueryRowContext(ctx, `SELECT count(*)=? AND max(seq)=? FROM main.audit_log`,
			c.Head.Rows, c.Head.Seq).Scan(&exact) != nil || !exact || audit.CheckSnapshot(ctx, tx, c.Head.Seq, c.Head.Hash) != nil {
			return store.ErrConflict
		}
		return nil
	})
	if closeErr := reader.Close(); err != nil || closeErr != nil {
		return store.ErrConflict
	}
	return nil
}

// Fail closed even for an unassigned, stopped, suspended or tombstoned cell.
// Neither a selectable subset nor one instance presented twice is sufficient.
func (p SAMLGuestPlan) checkCells(ctx context.Context, tx *sql.Tx, s *Service, deltas []samlAssignmentDelta, userID string, who entraid.Identity) error {
	latest, err := store.LatestSchemaVersion()
	if err != nil || p.Check == nil || len(p.Cells) == 0 || len(p.Cells) != len(deltas) || len(p.Pending) != 0 {
		return store.ErrConflict
	}
	version, err := store.SchemaVersion(ctx, tx)
	if err != nil || version != latest {
		return store.ErrConflict
	}
	seen := make(map[string]bool, len(p.Cells))
	bindings := make([]store.SplitCellDirectoryBinding, len(p.Cells))
	for n, c := range p.Cells {
		d := deltas[n]
		if d.Target.SchemaVersion != latest || d.Journal != samlJournalFenced || seen[c.CellInstanceID] ||
			!samlInternalID(c.CellInstanceID, "inst_") || c.CellInstanceID == p.PlatformInstanceID || c.Head.Seq < 1 ||
			int64(c.Head.Rows) != c.Head.Seq || len(c.Head.Hash) != 64 || strings.Trim(c.Head.Hash, "0123456789abcdef") != "" ||
			c.Head.Hash == p.PlatformHead.Hash || c.Head.Hash == audit.GenesisHash || p.checkJournal(ctx, s, n, d.Target) != nil {
			return store.ErrConflict
		}
		seen[c.CellInstanceID] = true
		bindings[n] = c.binding(userID, who)
	}
	// Finish every independent check before opening the final store readers.
	for n, c := range p.Cells {
		if ctx.Err() != nil || p.Check(ctx, deltas[n].Target, bindings[n], c.Head) != nil {
			return store.ErrConflict
		}
	}
	return p.readCells(ctx, s, deltas, bindings)
}

func (c SAMLGuestCell) binding(userID string, who entraid.Identity) store.SplitCellDirectoryBinding {
	return store.SplitCellDirectoryBinding{PlatformInstanceID: c.PlatformInstanceID, TenantID: c.TenantID,
		CellInstanceID: c.CellInstanceID, UserID: userID, IDPTenant: who.Tenant, IDPSubject: who.Subject, Source: SourceDirectory}
}

// Reopen the exact same cell files under the uninterrupted maintenance fence.
func (p SAMLGuestPlan) readCells(ctx context.Context, s *Service, deltas []samlAssignmentDelta, bindings []store.SplitCellDirectoryBinding) error {
	for n, c := range p.Cells {
		if p.checkJournal(ctx, s, n, deltas[n].Target) != nil || p.checkCell(ctx, s.DB, c, deltas[n].Target.SchemaVersion, bindings[n]) != nil {
			return store.ErrConflict
		}
	}
	// The last reader may have outlived an earlier cell's binding.
	for n, d := range deltas {
		if p.checkJournal(ctx, s, n, d.Target) != nil {
			return store.ErrConflict
		}
	}
	return nil
}

// Check the complete candidate and denied flow after all callbacks. The only
// writes are one user, one row per distinct fact, two audit rows, the failed
// flow and (only for this same subject) invalidation of a prior sign-in test.
func (p SAMLGuestPlan) finish(ctx context.Context, tx *sql.Tx, s *Service, before int64, flow store.SignInFlow, who entraid.Identity,
	claims []store.DirectoryClaim, role, userID string, deltas []samlAssignmentDelta) (samlGuestPin, error) {
	if p.projection != nil && (p.projection.selected(p.Cells, deltas) < 0 ||
		!cleanGuestHandoff(ctx, tx, userID, flow.ID, p.PlatformHead.Seq)) {
		return samlGuestPin{}, store.ErrConflict
	}
	if p.checkCells(ctx, tx, s, deltas, userID, who) != nil {
		return samlGuestPin{}, store.ErrConflict
	}
	state, err := samlGuestStateTx(ctx, tx, flow, who, claims, role, userID)
	if err != nil || !s.Clock.Now().Before(flow.Expires) {
		return samlGuestPin{}, store.ErrConflict
	}
	// Pin the actual end inside the writer, after both exact event checks.
	// A later reader must not choose its own anchor, even at the same height.
	pin := samlGuestPin{state: state, role: role}
	var exact bool
	if tx.QueryRowContext(ctx, `SELECT total_changes()-?=?, count(*), max(seq),
		(SELECT hash FROM main.audit_log ORDER BY seq DESC LIMIT 1) FROM main.audit_log`,
		before, 4+state.count).Scan(&exact, &pin.head.Rows, &pin.head.Seq, &pin.head.Hash) != nil || !exact ||
		pin.head.Seq != p.PlatformHead.Seq+2 || pin.head.Rows != p.PlatformHead.Rows+2 ||
		audit.CheckSnapshot(ctx, tx, p.PlatformHead.Seq, p.PlatformHead.Hash) != nil || ctx.Err() != nil {
		return samlGuestPin{}, store.ErrConflict
	}
	return pin, nil
}
