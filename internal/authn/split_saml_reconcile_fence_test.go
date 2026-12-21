package authn

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func TestSplitSAMLReconcileClosedJournal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	p := newReconcileCallback(t, samldouble.Login{Groups: []string{accessGroup}})
	s := p.service
	blocked := func() {
		t.Helper()
		before := p.readyCalls
		accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
			if id, err := s.Audit.LoginTenant(ctx, tx, splitFirst, nil); id != "" || err != store.ErrConflict {
				return errors.New("ordinary tenant selection admitted a closed journal")
			}
			if s.Audit.MatchesTenant(ctx, tx, splitFirst, p.cell.DB, p.cell.Audit) ||
				s.Audit.SessionEntry(ctx, tx, p.root.ID, "", splitFirst) != store.ErrConflict {
				return errors.New("maintenance binding authorized normal entry")
			}
			return nil
		}))
		if p.readyCalls == before || p.gateOpen {
			t.Fatal("control did not exercise closed admission")
		}
	}
	blocked()
	before := p.readyCalls
	checked := false
	check := p.plan.CheckJournal
	p.plan.CheckJournal = func(ctx context.Context, target SAMLRevocationTarget, db *store.DB, w *audit.Writer) error {
		err := check(ctx, target, db, w)
		checked = err == nil
		return err
	}
	s.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
		if e.Action == SAMLRevocationAction && !checked {
			t.Fatal("wrote an intent before checking the binding")
		}
		return nil
	})
	accessOK(t, p.fed.DenySAMLReconcile(ctx, p.in, p.plan))
	if p.readyCalls != before {
		t.Fatal("maintenance consulted ordinary readiness")
	}
	blocked()
	p.check(t, store.FlowFailed, entraid.Internal, 2, 1, 1)
	tx := samlReceiptSnapshot(t, s)
	accessOK(t, CheckSAMLReconcileTx(ctx, tx, p.want))
	accessOK(t, tx.Rollback())
	if samlCount(t, p.cell.DB.SQL(), `SELECT (SELECT count(*) FROM users)+(SELECT count(*) FROM sessions)`) != 0 {
		t.Fatal("denial created a cell account or session")
	}
}

func TestSplitSAMLReconcileJournalFence(t *testing.T) {
	t.Parallel()
	fresh := reconcileCases(t)
	for _, mode := range []string{"ready without check", "missing DB", "missing writer", "platform DB", "platform writer",
		"foreign DB", "foreign writer", "wrong default", "stale generation", "gate open", "check error", "service rebound",
		"lost at intent", "lost at denial", "lost without assignment", "registry drift in writer"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			login := samldouble.Login{Groups: []string{accessGroup}}
			if mode == "lost without assignment" {
				login.Groups = []string{idfixture.UUID(15)}
			}
			p := fresh(t, login)
			state := store.FlowExchanging
			switch mode {
			case "ready without check":
				p.gateOpen, p.plan.CheckJournal, state = true, nil, store.FlowPending
			case "missing DB":
				p.plan.CellDB, state = nil, store.FlowPending
			case "missing writer":
				p.plan.CellAudit, state = nil, store.FlowPending
			case "platform DB", "platform writer":
				if mode == "platform DB" {
					p.plan.CellDB = p.service.DB
				} else {
					p.plan.CellAudit = p.service.Audit
				}
				p.plan.CheckJournal = func(context.Context, SAMLRevocationTarget, *store.DB, *audit.Writer) error {
					t.Fatal("passed a platform handle as a cell pin")
					return nil
				}
			case "foreign DB", "foreign writer":
				other := newTestJournal(t)
				if mode == "foreign DB" {
					p.plan.CellDB = other.DB
				} else {
					p.plan.CellAudit = other.Audit
				}
			case "wrong default", "stale generation":
				j := p.journals[splitFirst]
				if mode == "wrong default" {
					j.Default = false
				} else {
					j.Generation++
				}
				p.journals[splitFirst] = j
			case "gate open":
				p.gateOpen = true
			case "check error":
				p.plan.CheckJournal = func(context.Context, SAMLRevocationTarget, *store.DB, *audit.Writer) error {
					return errors.New("synthetic binding error")
				}
			case "service rebound":
				check := p.plan.CheckJournal
				other := p.cell.service()
				p.plan.CheckJournal = func(ctx context.Context, target SAMLRevocationTarget, db *store.DB, w *audit.Writer) error {
					p.fed.Service = other
					return check(ctx, target, db, w)
				}
			case "lost at intent", "lost at denial", "lost without assignment", "registry drift in writer":
				p.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
					switch e.Action {
					case SAMLRevocationAction:
						if mode == "lost at intent" {
							delete(p.journals, splitFirst)
						}
					case "session.sign_in":
						switch mode {
						case "lost at intent":
							t.Fatal("continued past selection after losing the journal")
						case "lost at denial", "lost without assignment":
							delete(p.journals, splitFirst)
						case "registry drift in writer":
							_, err := tx.ExecContext(ctx, `UPDATE tenants SET state_ms=state_ms+1`)
							return err
						}
					}
					return nil
				})
			}
			if p.fed.DenySAMLReconcile(ctx, p.in, p.plan) != store.ErrConflict || p.readyCalls != 0 {
				t.Fatal("unbound maintenance succeeded, exposed an error or consulted Ready")
			}
			p.check(t, state, "", 0, 0, 0)
		})
	}
}

func TestSplitSAMLReconcileFenceAfterCommit(t *testing.T) {
	t.Parallel()
	fresh := reconcileCases(t)
	for _, mode := range []string{"before evidence", "during evidence", "reader reopened gate", "registry drift"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := fresh(t, samldouble.Login{Groups: []string{accessGroup}})
			wantEvidence, wantOpens := 1, 1
			switch mode {
			case "before evidence":
				wantEvidence, wantOpens = 0, 0
				// Withdraw the registration after the last successful writer
				// check. The next live check must precede independent evidence.
				denied := false
				p.service.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
					denied = e.Action == "session.sign_in"
					return nil
				})
				check := p.plan.CheckJournal
				p.plan.CheckJournal = func(ctx context.Context, target SAMLRevocationTarget, db *store.DB, w *audit.Writer) error {
					err := check(ctx, target, db, w)
					if denied {
						delete(p.journals, splitFirst)
					}
					return err
				}
			case "during evidence":
				evidence := p.plan.CommittedEvidence
				p.plan.CommittedEvidence = func(ctx context.Context) (audit.Head, SAMLRevocationIntent, error) {
					h, i, err := evidence(ctx)
					delete(p.journals, splitFirst)
					return h, i, err
				}
			case "reader reopened gate", "registry drift":
				open := p.plan.OpenPlatformReader
				p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
					if mode == "reader reopened gate" {
						p.gateOpen = true
					} else {
						_, err := p.service.DB.SQL().ExecContext(ctx, `UPDATE tenants SET state_ms=state_ms+1`)
						accessOK(t, err)
					}
					return open(ctx)
				}
			}
			if p.fed.DenySAMLReconcile(ctx, p.in, p.plan) != store.ErrConflict || p.readyCalls != 0 {
				t.Fatal("lost maintenance binding confirmed or fell back to admission")
			}
			p.check(t, store.FlowFailed, entraid.Internal, 2, wantEvidence, wantOpens)
			if wantEvidence == 0 {
				rows := p.decisionRows(t, p.before, 2)
				checkSAMLIntent(t, rows[0], p.want.Account.UserID, splitFirst, 1, "", "reconcile")
				if rows[1].Action != "session.sign_in" || rows[1].Outcome != audit.OutcomeDenied || rows[1].Detail["cell"] != "unreconciled" {
					t.Fatal("missing committed denial")
				}
			} else {
				// Even with valid platform evidence the maintenance result is
				// unconfirmed. In particular, the generation alone cannot pin state_ms.
				tx := samlReceiptSnapshot(t, p.service)
				accessOK(t, CheckSAMLReconcileTx(ctx, tx, p.want))
				accessOK(t, tx.Rollback())
			}
		})
	}
}
