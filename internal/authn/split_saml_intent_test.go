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

// Use a separate reader after the writer returned, not the observer's view of
// uncommitted events. Head also verifies the unmodified audit hash chain.
func (f splitSAMLFixture) decisionRows(t *testing.T, before audit.Head, count int) []audit.Row {
	t.Helper()
	ctx := t.Context()
	db, err := store.OpenReadOnly(ctx, f.service.DB.Path())
	accessOK(t, err)
	defer db.Close()
	reader := audit.New(db, f.clk)
	head, err := reader.Head(ctx)
	accessOK(t, err)
	if head.Rows != before.Rows+count || head.Seq != before.Seq+int64(count) || (count == 0 && head != before) {
		t.Fatal("unexpected committed audit suffix")
	}
	rows, err := reader.Rows(ctx, before.Seq, count+1)
	accessOK(t, err)
	if len(rows) != count || (count > 0 && rows[0].PrevHash != before.Hash) {
		t.Fatal("decision does not extend the original head")
	}
	return rows
}

func checkSAMLIntent(t *testing.T, row audit.Row, user, tenant string, generation int, previous, reason string) string {
	t.Helper()
	d := row.Detail
	pair, _ := d["correlationId"].(string)
	if row.Actor != "system" || row.Action != "directory.saml_revocation" || row.Outcome != "intended" ||
		row.ObjectType != "user" || row.ObjectID != user || len(d) != 5 || !samlInternalID(pair, "pair_") ||
		d["tenantId"] != tenant || d["generation"] != float64(generation) || d["previousRole"] != previous || d["reason"] != reason {
		t.Fatal("wrong intent binding, reason, or detail outside the allowlist")
	}
	return pair
}

func TestSplitSAMLIntentCommit(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	second := f.activate(t)
	u := f.oldGuest(t)
	f.outstanding(t, u)
	f.lossMapping(t, splitSecond, accessGroup, authz.Admin)
	f.lossMapping(t, splitSecond, splitOtherGroup, authz.Requester)
	q := f.service.DB.SQL()
	accessOK(t, store.ChangeTenantState(ctx, q, splitFirst, "active", "suspended", f.clk.Now()))
	c := f.checked(t, samldouble.Login{Name: "Synthetic", Groups: []string{splitOtherGroup}, Roles: []string{"fixture-role"}})
	missing := SAMLCellGeneration{f.platformID, splitMissing, 4}
	other := SAMLCellGeneration{f.platformID, splitFirst, 9}
	// Also guards the first replacement *inside* the rolled-back candidate.
	_, err := q.ExecContext(ctx, `CREATE TRIGGER require_intents BEFORE DELETE ON platform_verified_groups
		WHEN (SELECT count(*) FROM audit_log WHERE action='directory.saml_revocation' AND object_id=OLD.user_id)<>4
		BEGIN SELECT RAISE(ABORT,'early replacement'); END`)
	accessOK(t, err)
	before, err := f.service.Audit.Head(ctx)
	accessOK(t, err)
	out, err := c.changes(t, missing, other, missing)
	if err != errSAMLCellRights || len(out) != 4 {
		t.Fatal("expected candidate rollback and committed denial")
	}
	f.checkOutstanding(t, u, 0)
	c.state(t, store.FlowFailed, entraid.Internal)
	if again, err := c.changes(t); err == nil || again != nil {
		t.Fatal("second decision on a finished flow")
	}
	rows := f.decisionRows(t, before, 5)
	pair := checkSAMLIntent(t, rows[0], u.ID, splitFirst, 1, "operator", "assignment_lost")
	if checkSAMLIntent(t, rows[1], u.ID, splitFirst, 9, "", "unresolved_generation") != pair ||
		checkSAMLIntent(t, rows[2], u.ID, splitMissing, 4, "", "unresolved_generation") != pair ||
		checkSAMLIntent(t, rows[3], u.ID, splitSecond, 1, "admin", "role_changed") != pair ||
		rows[4].Action != "session.sign_in" || rows[4].Outcome != audit.OutcomeDenied || rows[4].ObjectID != u.ID {
		t.Fatal("incomplete correlation or missing denial")
	}
	if samlCount(t, second.DB.SQL(), `SELECT count(*) FROM audit_log`) != 0 || samlCount(t, q, `SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("unexpected cell event or login")
	}
}

func TestSplitSAMLIntentEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, previous, reason string
		login                  samldouble.Login
	}{
		{"offline", "operator", "assignment_lost", samldouble.Login{Groups: []string{splitOtherGroup}}},
		{"retained", "operator", "reconcile", samldouble.Login{Groups: []string{accessGroup}}},
		{"incomplete", "", "incomplete", samldouble.Login{GroupsOverage: true}},
		{"blocked", "", "account_blocked", samldouble.Login{Groups: []string{accessGroup}}},
		{"candidate only", "", "", samldouble.Login{Groups: []string{accessGroup}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := prepareSplitSAML(t)
			f.activate(t)
			var u store.User
			if tc.name != "candidate only" {
				u = f.oldGuest(t)
			}
			switch tc.name {
			case "offline":
				f.service.Audit.BindTenantJournals(map[string]audit.TenantJournal{})
			case "blocked":
				accessOK(t, store.SetUserDisabled(ctx, f.service.DB.SQL(), u.ID, true))
			}
			c := f.checked(t, tc.login)
			before, err := f.service.Audit.Head(ctx)
			accessOK(t, err)
			if out, err := c.changes(t); err == nil || len(out) != 2 {
				t.Fatal("expected committed denial")
			}
			if u.ID == "" {
				row := f.decisionRows(t, before, 1)[0]
				if row.Action != "session.sign_in" || row.Outcome != audit.OutcomeDenied || row.ObjectID != "" {
					t.Fatal("invented an obligation for a rolled-back new account")
				}
				return
			}
			rows := f.decisionRows(t, before, 3)
			pair := checkSAMLIntent(t, rows[0], u.ID, splitFirst, 1, tc.previous, tc.reason)
			other := "reconcile"
			if tc.name == "blocked" || tc.name == "incomplete" {
				other = tc.reason
			}
			if checkSAMLIntent(t, rows[1], u.ID, splitSecond, 1, "", other) != pair {
				t.Fatal("inconsistent batch")
			}
			if tc.name == "offline" {
				// Now the old facts have gone. A new assertion cannot erase the
				// first batch or inherit its previously observed role.
				next := f.checked(t, samldouble.Login{Groups: []string{accessGroup}})
				if next.run(t) != errSAMLCellUnavailable {
					t.Fatal("unexpected second exchange")
				}
				all := f.decisionRows(t, before, 6)
				if all[2].Hash != rows[2].Hash || checkSAMLIntent(t, all[3], u.ID, splitFirst, 1, "", "reconcile") == pair {
					t.Fatal("the new batch replaced or reused the first")
				}
			}
		})
	}
}

func TestSplitSAMLIntentPlatformAdminLoss(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	f.activate(t)
	u := f.oldGuest(t)
	f.lossMapping(t, store.PlatformTarget, accessGroup, authz.Admin)
	c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	before, err := f.service.Audit.Head(ctx)
	accessOK(t, err)
	if code, _ := ProblemCode(c.run(t)); code != entraid.NoRole {
		t.Fatal("expected refusal without staging")
	}
	rows := f.decisionRows(t, before, 3)
	if checkSAMLIntent(t, rows[0], u.ID, splitFirst, 1, "admin", "assignment_lost") !=
		checkSAMLIntent(t, rows[1], u.ID, splitSecond, 1, "admin", "assignment_lost") {
		t.Fatal("platform admin loss was not recorded for both tenants")
	}
	c.state(t, store.FlowFailed, entraid.NoRole)
}

func TestSplitSAMLIntentInternalUser(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	f.activate(t)
	// A linked row does not make a provider identifier an internal account ID.
	accessOK(t, store.CreateUser(ctx, f.service.DB.SQL(), store.User{
		ID: accessGuest, Username: "fixture", Role: string(authz.Viewer), Created: f.clk.Now(),
		IDPTenant: accessDirectory, IDPSubject: accessGuest,
	}))
	c := f.checked(t, samldouble.Login{Groups: []string{accessGroup}})
	before, err := f.service.Audit.Head(ctx)
	accessOK(t, err)
	if out, err := c.changes(t); !errors.Is(err, store.ErrConflict) || out != nil {
		t.Fatal("accepted a provider ID as an audit object")
	}
	f.decisionRows(t, before, 0)
	c.state(t, store.FlowExchanging, "")
}

func TestSplitSAMLIntentRollback(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"abort second", "ignore second", "observer", "ignore denial", "flow", "invalid target", "wrong binding"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f := prepareSplitSAML(t)
			f.activate(t)
			u := f.oldGuest(t)
			f.outstanding(t, u)
			f.lossMapping(t, splitSecond, accessGroup, authz.Admin)
			c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
			var trigger string
			var pending []SAMLCellGeneration
			switch mode {
			case "abort second", "ignore second":
				raise := "RAISE(ABORT,'fixture failure')"
				if mode == "ignore second" {
					raise = "RAISE(IGNORE)"
				}
				trigger = `CREATE TRIGGER interrupt_batch BEFORE INSERT ON audit_log WHEN NEW.action='directory.saml_revocation'
					AND EXISTS(SELECT 1 FROM audit_log WHERE action=NEW.action) BEGIN SELECT ` + raise + `; END`
			case "ignore denial":
				trigger = `CREATE TRIGGER ignore_denial BEFORE INSERT ON audit_log WHEN NEW.action='session.sign_in' BEGIN SELECT RAISE(IGNORE); END`
			case "flow":
				trigger = `CREATE TRIGGER ignore_flow BEFORE UPDATE ON sign_in_flows WHEN NEW.state='failed' BEGIN SELECT RAISE(IGNORE); END`
			case "invalid target":
				pending = []SAMLCellGeneration{{f.platformID, accessDirectory, 1}}
			case "wrong binding":
				c.flow.BindingHash = digest(store.NewID("fixture"))
			}
			if trigger != "" {
				_, err := f.service.DB.SQL().ExecContext(ctx, trigger)
				accessOK(t, err)
			}
			observed := 0
			failure := errors.New("fixture projection failure")
			f.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
				if e.Action == "directory.saml_revocation" {
					observed++
					old, err := store.ListPlatformVerifiedGroups(ctx, tx, u.ID)
					if err != nil || len(old) != 1 || old[0].Value != accessGroup {
						return errors.New("previous facts already lost")
					}
					if mode == "observer" && observed == 2 {
						return failure
					}
				}
				return nil
			})
			before, err := f.service.Audit.Head(ctx)
			accessOK(t, err)
			out, err := c.changes(t, pending...)
			if err == nil || out != nil {
				t.Fatal("transaction failure returned a committed result")
			}
			switch mode {
			case "wrong binding":
				if code, _ := ProblemCode(err); code != entraid.Expired || observed != 0 {
					t.Fatal("mismatched exchange wrote an intent")
				}
			case "abort second":
				if observed != 1 {
					t.Fatal("did not reach the second insert")
				}
			case "observer":
				if !errors.Is(err, failure) || observed != 2 {
					t.Fatal("observer did not see both intents and prior facts")
				}
			default:
				if !errors.Is(err, store.ErrConflict) || (mode != "invalid target" && observed != 2) {
					t.Fatal("missing readback or incorrect rollback boundary")
				}
			}
			f.decisionRows(t, before, 0)
			c.state(t, store.FlowExchanging, "")
			f.checkOutstanding(t, u, 1)
		})
	}
}
