package authn

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

// Both tenants map the signed group. Neither mapping may override the block.
func (f splitSAMLFixture) blockedExchange(t *testing.T) (store.User, checkedSAML, audit.Head) {
	t.Helper()
	ctx := t.Context()
	u := f.oldGuest(t)
	f.lossMapping(t, splitSecond, accessGroup, authz.Admin)
	accessOK(t, store.SetUserDisabled(ctx, f.service.DB.SQL(), u.ID, true))
	c := f.checked(t, samldouble.Login{Groups: []string{accessGroup}})
	if c.who.Tenant != u.IDPTenant || c.who.Subject != u.IDPSubject || len(c.who.Groups) != 1 || c.who.Groups[0] != accessGroup {
		t.Fatal("verified response did not identify the expected guest and group")
	}
	before, err := f.service.Audit.Head(ctx)
	accessOK(t, err)
	return u, c, before
}

func checkBlockedExchange(t *testing.T, tx *sql.Tx, u store.User, c checkedSAML, committed bool) {
	t.Helper()
	ctx := t.Context()
	current, err := store.GetUserByIdentity(ctx, tx, u.IDPTenant, u.IDPSubject)
	accessOK(t, err)
	if current.ID != u.ID || !current.Disabled || samlCount(t, tx, `SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("account block changed or a session was issued")
	}
	flow, err := store.GetSignInFlow(ctx, tx, c.flow.ID)
	accessOK(t, err)
	want := c.flow
	want.State = store.FlowExchanging // the claim precedes the decision transaction
	groups, err := store.ListPlatformVerifiedGroups(ctx, tx, u.ID)
	accessOK(t, err)
	verified := samlCount(t, tx, `SELECT count(*) FROM users WHERE id=? AND directory_verified_ms IS NOT NULL`, u.ID)
	if committed {
		want.State, want.Problem = store.FlowFailed, entraid.AccountDisabled
		if len(groups) != 0 || verified != 0 {
			t.Fatal("committed denial retained directory facts")
		}
	} else if len(groups) != 1 || groups[0].Value != accessGroup || verified != 1 {
		t.Fatal("rollback lost pre-decision directory facts")
	}
	if flow != want {
		t.Fatal("unexpected persisted exchange state or authentication result")
	}
}

func TestSplitSAMLTwoCellsCommit(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	second := f.activate(t)
	u, c, before := f.blockedExchange(t)
	stale := samlReceiptSnapshot(t, f.service)
	initial, err := ReadSAMLRevocationIntentsTx(ctx, stale, f.platformID, before)
	accessOK(t, err)
	if len(initial) != 0 {
		t.Fatal("unexpected prior obligations")
	}
	checkBlockedExchange(t, stale, u, c, false)

	deltas, err := c.changes(t)
	if code, ok := ProblemCode(err); !ok || code != entraid.AccountDisabled || len(deltas) != 2 {
		t.Fatal("expected a blocked decision covering both tenants")
	}
	rows := f.decisionRows(t, before, 3)
	denied := rows[2]
	if denied.Actor != "anonymous" || denied.Action != "session.sign_in" || denied.Outcome != audit.OutcomeDenied ||
		denied.ObjectType != "user" || denied.ObjectID != u.ID || len(denied.Detail) != 3 || denied.Detail["reason"] != entraid.AccountDisabled ||
		denied.Detail["method"] != SourceDirectory || denied.Detail["for"] != PurposeSignIn {
		t.Fatal("missing final account-bound denial")
	}
	head := audit.Head{Seq: denied.Seq, Hash: denied.Hash, Rows: before.Rows + 3}
	requireSAMLReadConflict(t, ctx, stale, f.platformID, head)
	accessOK(t, stale.Rollback())
	fresh := samlReceiptSnapshot(t, f.service)
	requireSAMLReadConflict(t, ctx, fresh, f.platformID, before)
	intents, err := ReadSAMLRevocationIntentsTx(ctx, fresh, f.platformID, head)
	accessOK(t, err)
	if len(intents) != 2 {
		t.Fatal("fresh reader did not recover both obligations")
	}
	for n, tenant := range []string{splitFirst, splitSecond} {
		d := deltas[n]
		key := SAMLCellGeneration{f.platformID, tenant, 1}
		if d.Target.SAMLCellGeneration != key || d.Target.State != SAMLTargetActive || d.Journal != samlJournalReady ||
			d.Change != samlAccountBlocked || d.Before != (samlAssignment{}) || d.After != (samlAssignment{}) {
			t.Fatal("expected an active blocked target without a role")
		}
		pair := checkSAMLIntent(t, rows[n], u.ID, tenant, 1, "", "account_blocked")
		want := SAMLRevocationIntent{SAMLCellGeneration: key, UserID: u.ID, CorrelationID: pair,
			Reason: SAMLRevokeBlocked, Seq: before.Seq + int64(n) + 1, Hash: rows[n].Hash}
		if intents[n] != want || pair != intents[0].CorrelationID {
			t.Fatal("fresh intent lost its chain position, binding or shared correlation")
		}
	}
	checkBlockedExchange(t, fresh, u, c, true)
	// A second reader must still find both intents, with no cell evidence.
	observations, err := ReadSAMLRevocationReceiptsTx(ctx, samlReceiptSnapshot(t, f.service), f.platformID, head)
	accessOK(t, err)
	if len(observations) != len(intents) {
		t.Fatal("reading the decision consumed an obligation")
	}
	for n, r := range observations {
		want := SAMLRevocationWork{Intent: intents[n], Target: deltas[n].Target}
		if r != (SAMLRevocationReceipt{Work: want}) {
			t.Fatal("denial changed the target or implied a cell observation")
		}
	}
	if samlCount(t, second.DB.SQL(), `SELECT count(*) FROM audit_log`) != 0 {
		t.Fatal("unexpected tenant journal write")
	}
}

func TestSplitSAMLTwoCellsRollback(t *testing.T) {
	for _, stop := range []string{SAMLRevocationAction, "session.sign_in"} {
		t.Run(stop, func(t *testing.T) {
			ctx := t.Context()
			f := prepareSplitSAML(t)
			f.activate(t)
			u, c, before := f.blockedExchange(t)
			failure := errors.New("fixture observer failure")
			seen := 0
			f.service.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
				if e.Action == SAMLRevocationAction {
					seen++
				}
				if seen == 2 && e.Action == stop {
					return failure
				}
				return nil
			})
			out, err := c.changes(t)
			if _, refusal := ProblemCode(err); !errors.Is(err, failure) || refusal || out != nil {
				t.Fatal("transaction failure returned a decision or missed the rollback boundary")
			}
			f.decisionRows(t, before, 0)
			fresh := samlReceiptSnapshot(t, f.service)
			intents, err := ReadSAMLRevocationIntentsTx(ctx, fresh, f.platformID, before)
			accessOK(t, err)
			if len(intents) != 0 {
				t.Fatal("partial batch survived rollback")
			}
			checkBlockedExchange(t, fresh, u, c, false)
		})
	}
}
