package authn

import (
	"context"
	"database/sql"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// SAMLReconcilePlan belongs to the first sign-in of an independently verified
// migrated account. The app must exclude concurrent admission, publication,
// restore and writes throughout. CellDB and CellAudit are borrowed live pins.
// CheckJournal must verify them under closed gates on every call, including
// inside the platform writer. No callback receives exchange data.
// After commit the app independently authenticates the exact head and
// intent, then transfers a new query-only pool bound to the same physical
// platform file and verified schema. A path match alone cannot establish
// that binding. Never transfer a live pool.
type SAMLReconcilePlan struct {
	Account            store.SplitSAMLAccount                                          `json:"-"`
	Generation         SAMLCellGeneration                                              `json:"-"`
	CellDB             *store.DB                                                       `json:"-"`
	CellAudit          *audit.Writer                                                   `json:"-"`
	CheckJournal       SAMLGuestJournalCheck                                           `json:"-"`
	CommittedEvidence  func(context.Context) (audit.Head, SAMLRevocationIntent, error) `json:"-"`
	OpenPlatformReader func(context.Context) (*store.DB, error)                        `json:"-"`
}

// DenySAMLReconcile is internal, not a callback route. Nil confirms ONLY a
// denial with one open reconciliation obligation. It never admits a session
// or proves cell state. On conflict a claim or the denial may already be
// durable. A matched but no longer neutral account is quarantined without
// relying on a cell journal; that denial never confirms this operation.
// Keep fences closed and reconcile independently; never replay, finalize
// again or pass this callback to Complete.
func (f *Federation) DenySAMLReconcile(ctx context.Context, in Callback, plan SAMLReconcilePlan) error {
	a, key := plan.Account, plan.Generation
	if a.State != store.SplitSAMLAccountEnabled || !samlInternalID(a.UserID, "usr_") ||
		!entraid.ValidID(a.IDPTenant) || !entraid.ValidID(a.IDPSubject) || key.Generation != 1 ||
		!samlInternalID(key.PlatformInstanceID, "inst_") || !key.validFor(key.PlatformInstanceID) ||
		plan.CheckJournal == nil || plan.CellDB == nil || plan.CellDB.SQL() == nil || plan.CellAudit == nil ||
		plan.CommittedEvidence == nil || plan.OpenPlatformReader == nil {
		return store.ErrConflict
	}
	x, err := f.claimSplitSAML(ctx, in, &a)
	if err != nil {
		return store.ErrConflict
	}
	s, live, writer := f.Service, f.Service.DB, f.Service.Audit
	current := func() bool {
		return ctx.Err() == nil && f.Service == s && s.DB == live && s.Audit == writer && s.PlatformOnly()
	}
	bound := samlReconcileBinding{account: a, generation: key, db: plan.CellDB, writer: plan.CellAudit,
		check: plan.CheckJournal, current: current}
	out, err := f.decidePlatformSAML(ctx, x, key.PlatformInstanceID, nil, nil, &bound)
	// A reconcile intent alone cannot distinguish a new assignment from
	// retained or absent access. Require the actual signed decision as well.
	if err != errSAMLCellRights || !current() || live.Path() == "" || !bound.neutral || out.Guest != nil || len(out.Deltas) != 1 {
		return store.ErrConflict
	}
	d := out.Deltas[0]
	if d.Change != samlAssigned || d.Journal != samlJournalFenced || d.Before != (samlAssignment{}) || d.After.PlatformAdmin ||
		bound.checkJournal(ctx, s, 0, d.Target) != nil {
		return store.ErrConflict
	}
	head, intent, err := plan.CommittedEvidence(ctx)
	if err != nil || !current() || head != bound.head || intent.Hash != bound.intentHash {
		return store.ErrConflict
	}
	expected := SAMLReconcileExpectation{Account: a, Generation: key, Head: head, Intent: intent, PendingFlow: x.flow}
	reader, err := plan.OpenPlatformReader(ctx)
	// Never close a borrowed cell or platform pool, even if the opener
	// incorrectly returns it after rebinding the service.
	if reader == nil || reader.SQL() == nil || reader.SQL() == live.SQL() || reader.SQL() == plan.CellDB.SQL() ||
		(s.DB != nil && reader.SQL() == s.DB.SQL()) ||
		(f.Service != nil && f.Service.DB != nil && reader.SQL() == f.Service.DB.SQL()) {
		return store.ErrConflict
	}
	if err != nil || !current() || reader.Path() != live.Path() {
		_ = reader.Close()
		return store.ErrConflict
	}
	err = reader.Tx(ctx, func(tx *sql.Tx) error {
		if err := CheckSAMLReconcileTx(ctx, tx, expected); err != nil {
			return err
		}
		if err := checkPlatformSAMLSettings(ctx, tx, x.cfg, x.flow, x.who); err != nil {
			return err
		}
		return bound.recheck(ctx, tx, s, d)
	})
	if closeErr := reader.Close(); err != nil || closeErr != nil || !current() {
		return store.ErrConflict
	}
	return nil
}

// Writer-local observations, never used as the independent evidence.
type samlReconcileBinding struct {
	account    store.SplitSAMLAccount
	generation SAMLCellGeneration
	db         *store.DB
	writer     *audit.Writer
	check      SAMLGuestJournalCheck
	current    func() bool
	neutral    bool
	head       audit.Head
	intentHash string
}

func (b *samlReconcileBinding) matches(ctx context.Context, tx *sql.Tx, u store.User, targets []SAMLRevocationTarget) bool {
	if u.ID == "" || u.ID != b.account.UserID || u.IDPTenant != b.account.IDPTenant || u.IDPSubject != b.account.IDPSubject ||
		len(targets) != 1 || targets[0].SAMLCellGeneration != b.generation || !targets[0].Default || targets[0].State != SAMLTargetActive {
		return false
	}
	// Do not let quarantine itself turn a previously non-neutral account
	// into apparent evidence of a first sign-in. Still perform quarantine.
	b.neutral = samlReconcileAccount(ctx, tx, b.account)
	return true
}

func (b *samlReconcileBinding) checkJournal(ctx context.Context, s *Service, n int, target SAMLRevocationTarget) error {
	if n != 0 || target.SAMLCellGeneration != b.generation || !target.Default || !b.current() ||
		b.check.verify(ctx, s, target, b.db, b.writer) != nil || !b.current() {
		return store.ErrConflict
	}
	return nil
}

// At the end of the writer and of the fresh reader, compare the entire
// registry row, not just the generation passed to the app's live check.
func (b *samlReconcileBinding) recheck(ctx context.Context, tx *sql.Tx, s *Service, d samlAssignmentDelta) error {
	registry, err := samlTargetRegistryTx(ctx, tx, b.generation.PlatformInstanceID)
	if err != nil || len(registry) != 1 || registry[b.generation.TenantID] != d.Target || d.Journal != samlJournalFenced {
		return store.ErrConflict
	}
	return b.checkJournal(ctx, s, 0, d.Target)
}

func (b *samlReconcileBinding) pin(ctx context.Context, tx *sql.Tx) error {
	return tx.QueryRowContext(ctx, `SELECT seq, hash, prev_hash, (SELECT count(*) FROM main.audit_log)
		FROM main.audit_log ORDER BY seq DESC LIMIT 1`).Scan(&b.head.Seq, &b.head.Hash, &b.intentHash, &b.head.Rows)
}
