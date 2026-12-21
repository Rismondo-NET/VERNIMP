package approval

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (f *directoryApprovals) checkGiven(t *testing.T, got Given, singles []string) {
	t.Helper()
	if len(got.SingleUse) != len(singles) || len(got.Standing) != len(f.standing) {
		t.Fatal("wrong number of returned approvals")
	}
	for i, a := range got.SingleUse {
		if a.ID != singles[i] || a.State != StateRevoked || a.RevokedBy != f.peer || !a.Revoked.Equal(f.at) {
			t.Fatal("wrong single-use withdrawal or attribution")
		}
	}
	for i, a := range got.Standing {
		if a.ID != f.standing[i] || a.State != StateActive || a.approver() != f.binding.UserID ||
			(i == 0) != a.hasNoEnd() || (i == 1 && (a.CreatedBy != f.peer || a.ConfirmedBy() != f.binding.UserID)) {
			t.Fatal("wrong standing responsibility or lifetime")
		}
	}
}

func (f *directoryApprovals) checkAlerts(t *testing.T, q store.Querier, want ...string) {
	t.Helper()
	alerts, err := store.ListAlerts(t.Context(), q)
	if err != nil || len(alerts) != len(want) {
		t.Fatal("unexpected number of alerts")
	}
	seen := map[string]bool{}
	for _, a := range alerts {
		if a.ObjectType != "approval" || a.Condition != ConditionApproverDisabled || a.State != "open" ||
			a.Occurrences != 1 || !a.Opened.Equal(f.at) || !a.Updated.Equal(f.at) ||
			!strings.Contains(a.Message, "stays in force") || strings.Contains(a.Message, "no end date") != (a.ObjectID != f.standing[1]) {
			t.Fatal("unexpected alert episode or lifetime")
		}
		seen[a.ObjectID] = true
	}
	for _, id := range want {
		if !seen[id] {
			t.Fatal("missing standing approval alert")
		}
	}
}

// The caller has independently established full loss. The service itself
// neither binds the external subject nor writes the account projection.
func (f *directoryApprovals) withdraw(t *testing.T, tx *sql.Tx) (Given, error) {
	t.Helper()
	ctx, id := t.Context(), f.binding.UserID
	f.requireAdmin(t, tx, false)
	if err := store.SetUserDisabled(ctx, tx, id, true); err != nil {
		return Given{}, err
	}
	f.requireAdmin(t, tx, true)
	return f.s.ApproverChanged(ctx, tx, f.peer, id, true)
}

func (f *directoryApprovals) fresh(t *testing.T, withdrawn bool) audit.Head {
	t.Helper()
	ctx := t.Context()
	db, err := store.OpenReadOnly(ctx, f.s.DB.Path())
	if err != nil {
		t.Fatal("new tenant reader failed")
	}
	defer db.Close()
	q := db.SQL()
	f.checkGrants(t, q, withdrawn)
	for _, id := range []string{f.binding.UserID, f.peer} {
		u, err := store.GetUser(ctx, q, id)
		if err != nil || u.Role != "admin" || u.Disabled != (withdrawn && id == f.binding.UserID) ||
			u.IDPTenant != f.binding.IDPTenant || (id == f.binding.UserID && u.IDPSubject != f.binding.IDPSubject) {
			t.Fatal("unexpected committed tenant account")
		}
	}
	w := audit.New(db, f.clk)
	h, err := w.Head(ctx)
	if err != nil || w.CheckAnchor(ctx, f.head.Seq, f.head.Hash) != nil {
		t.Fatal("invalid chain or lost initial anchor")
	}
	if !withdrawn {
		f.checkAlerts(t, q)
		if h != f.head {
			t.Fatal("provisional audit survived rollback")
		}
		return h
	}
	f.checkAlerts(t, q, f.standing...)
	rows, err := w.Rows(ctx, f.head.Seq, 100)
	if err != nil || len(rows) != 4 || h.Rows != f.head.Rows+4 || h.Seq != f.head.Seq+4 {
		t.Fatal("wrong audit delta")
	}
	for i, row := range rows {
		if row.ObjectType != "approval" || row.TimeMs != store.Ms(f.at) || row.Outcome != audit.OutcomeOK {
			t.Fatal("wrong event time, type or outcome")
		}
		if i < 2 {
			detail := map[string]any{"kind": SingleUse, "action": ActionForceRenew, "given_by": f.binding.UserID, "why": ConditionApproverDisabled}
			if row.Action != "approval.revoked" || row.Actor != f.peer || row.ObjectID != f.singles[i] || !reflect.DeepEqual(row.Detail, detail) {
				t.Fatal("incorrect revocation audit")
			}
		} else if row.Action != "alert.opened" || row.Actor != "system" || row.ObjectID != f.standing[i-2] ||
			!reflect.DeepEqual(row.Detail, map[string]any{"condition": ConditionApproverDisabled}) {
			t.Fatal("incorrect opening audit")
		}
	}
	return h
}

func TestSplitDirectoryApproverChanged(t *testing.T) {
	ctx, f := t.Context(), newDirectoryApprovals(t)
	f.fresh(t, false)
	err := f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		crossed := f.binding
		crossed.UserID = f.peer
		if p, err := store.LookupSplitCellDirectory(ctx, tx, crossed, authn.SourceDirectory); err != store.ErrConflict || p.State != store.SplitCellDirectoryUnknown {
			t.Fatal("crossed binding reached approval boundary")
		}
		got, err := f.withdraw(t, tx)
		if err != nil {
			return err
		}
		f.checkGiven(t, got, f.singles)
		return nil
	})
	if err != nil {
		t.Fatal("tenant withdrawal failed")
	}
	h := f.fresh(t, true)
	f.clk.Advance(time.Second)
	err = f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		f.requireAdmin(t, tx, true)
		got, err := f.s.ApproverChanged(ctx, tx, f.peer, f.binding.UserID, true)
		if err == nil {
			f.checkGiven(t, got, nil)
		}
		return err
	})
	if err != nil || f.fresh(t, true) != h {
		t.Fatal("repeat changed the withdrawal journal")
	}
}

// Counterexamples to using the flag as a substitute for the stored account
// change. Neither intentionally incomplete sequence is allowed to commit.
func TestSplitDirectoryApproverOrdering(t *testing.T) {
	ctx, f := t.Context(), newDirectoryApprovals(t)
	stop := errors.New("end of ordering control")
	err := f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		f.requireAdmin(t, tx, false)
		got, err := f.s.ApproverChanged(ctx, tx, f.peer, f.binding.UserID, true)
		if err != nil {
			return err
		}
		f.checkGiven(t, got, f.singles)
		f.checkGrants(t, tx, true)
		f.requireAdmin(t, tx, false)
		f.checkAlerts(t, tx)
		return stop
	})
	if err != stop {
		t.Fatal("flag-only control failed")
	}
	f.fresh(t, false)

	err = f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		f.requireAdmin(t, tx, false)
		if err := store.SetUserDisabled(ctx, tx, f.binding.UserID, true); err != nil {
			return err
		}
		f.requireAdmin(t, tx, true)
		// Even a call for the still-active peer sweeps the whole cell.
		got, err := f.s.ApproverChanged(ctx, tx, "system", f.peer, false)
		if err != nil || len(got.SingleUse) != 0 || len(got.Standing) != 0 {
			t.Fatal("alert sweep returned a withdrawal")
		}
		f.checkAlerts(t, tx, f.standing...)
		got, err = f.s.ApproverChanged(ctx, tx, f.peer, f.binding.UserID, false)
		if err != nil || len(got.SingleUse) != 0 || len(got.Standing) != 0 {
			t.Fatal("false flag returned grants for a disabled account")
		}
		f.checkGrants(t, tx, false)
		f.checkAlerts(t, tx, f.standing...)
		return stop
	})
	if err != stop {
		t.Fatal("alert-only control failed")
	}
	f.fresh(t, false)
}

func TestSplitDirectoryApproverRollback(t *testing.T) {
	for _, observer := range []bool{false, true} {
		name := "caller"
		if observer {
			name = "last-alert-observer"
		}
		t.Run(name, func(t *testing.T) {
			ctx, f := t.Context(), newDirectoryApprovals(t)
			stop := errors.New("fixture refusal")
			if observer {
				f.s.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
					if e.Action == "alert.opened" && e.ObjectID == f.standing[1] {
						return stop
					}
					return nil
				})
			}
			err := f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
				got, err := f.withdraw(t, tx)
				if (observer && err != stop) || (!observer && err != nil) {
					t.Fatal("refusal at unexpected boundary")
				}
				f.checkGiven(t, got, f.singles)
				f.checkGrants(t, tx, true)
				f.checkAlerts(t, tx, f.standing...)
				var n int
				if tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE seq>?`, f.head.Seq).Scan(&n) != nil || n != 4 ||
					audit.CheckSnapshot(ctx, tx, f.head.Seq, f.head.Hash) != nil {
					t.Fatal("expected four provisional audit events and intact anchor")
				}
				if err != nil {
					return err
				}
				return stop
			})
			if err != stop {
				t.Fatal("missing caller rollback")
			}
			f.fresh(t, false)
		})
	}
}
