package authn

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func (c checkedSAML) changes(t *testing.T, pending ...SAMLCellGeneration) ([]samlAssignmentDelta, error) {
	t.Helper()
	decision, err := c.decision(t, pending...)
	return decision.Deltas, err
}

func (f splitSAMLFixture) lossMapping(t *testing.T, target, group string, role authz.Role) {
	t.Helper()
	accessOK(t, store.CreateTenantRoleMapping(t.Context(), f.service.DB.SQL(), store.TenantRoleMapping{
		Target: target, Role: string(role), DisplayName: "Fixture", Created: f.clk.Now(),
		DirectoryClaim: store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: group},
	}))
}

func TestSplitSAMLLossPerTarget(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	second := f.activate(t)
	u := f.oldGuest(t)
	f.outstanding(t, u)
	c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	// Both mappings arrive after assertion verification. Only the locked
	// policy sees the old second grant and its lower replacement.
	f.lossMapping(t, splitSecond, accessGroup, authz.Admin)
	f.lossMapping(t, splitSecond, splitOtherGroup, authz.Requester)
	q := f.service.DB.SQL()
	row, err := store.GetTenant(ctx, q, splitFirst)
	accessOK(t, err)
	accessOK(t, f.service.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.PublishTenantGeneration(ctx, tx, splitFirst, 1, 7, row.SchemaVersion)
	}))
	old := SAMLCellGeneration{f.platformID, splitFirst, 1}
	missing := SAMLCellGeneration{f.platformID, splitMissing, 4}
	out, err := c.changes(t, missing, old)
	if err != errSAMLCellRights || len(out) != 4 {
		t.Fatal("expected refusal with all generations")
	}
	for _, i := range []int{0, 2} {
		if out[i].Change != samlUnresolved || out[i].Journal != samlJournalNotChecked || out[i].Before != (samlAssignment{}) || out[i].After != (samlAssignment{}) {
			t.Fatal("borrowed a current role for an unresolved generation")
		}
	}
	if out[0].Target.SAMLCellGeneration != old || out[2].Target.SAMLCellGeneration != missing {
		t.Fatal("missing pending generation")
	}
	lost, changed := out[1], out[3]
	if lost.Target.TenantID != splitFirst || lost.Target.Generation != 7 || lost.Journal != samlJournalUnavailable ||
		lost.Change != samlAssignmentLost || lost.Before.Role != authz.Operator || lost.After.Role != "" {
		t.Fatal("wrong loss or stale journal accepted; placeholder is not a grant")
	}
	if changed.Target.TenantID != splitSecond || changed.Journal != samlJournalReady || changed.Change != samlRoleChanged ||
		changed.Before.Role != authz.Admin || changed.Before.PlatformAdmin || changed.After.Role != authz.Requester {
		t.Fatal("downgrade misclassified as loss")
	}
	f.checkOutstanding(t, u, 0)
	c.state(t, store.FlowFailed, entraid.Internal)
	if samlCount(t, second.DB.SQL(), `SELECT count(*) FROM audit_log`) != 0 {
		t.Fatal("unexpected cell journal write")
	}
	if replay, err := c.changes(t); err == nil || replay != nil {
		t.Fatal("replayed flow returned deltas")
	}
}

func TestSplitSAMLLossEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		login   samldouble.Login
		change  samlAssignmentChange
		problem string
	}{
		{"loss", samldouble.Login{Groups: []string{splitOtherGroup}}, samlAssignmentLost, entraid.NoRole},
		{"mapping removed", samldouble.Login{Groups: []string{splitOtherGroup}}, samlNoPriorGrant, entraid.NoRole},
		{"no snapshot", samldouble.Login{Groups: []string{splitOtherGroup}}, samlNoPriorGrant, entraid.NoRole},
		{"new account", samldouble.Login{Groups: []string{accessGroup}}, samlAssigned, entraid.Internal},
		{"missing", samldouble.Login{Roles: []string{entraid.RoleViewer}}, samlIncomplete, entraid.GroupsMissing},
		{"overage", samldouble.Login{GroupsOverage: true}, samlIncomplete, entraid.GroupOverage},
		{"invalid group", samldouble.Login{Groups: []string{"invalid"}}, samlIncomplete, entraid.GroupOverage},
		{"filtered role", samldouble.Login{Groups: []string{splitOtherGroup}, Roles: []string{" padded "}}, samlIncomplete, entraid.TokenInvalid},
		{"blocked", samldouble.Login{Groups: []string{splitOtherGroup}}, samlAccountBlocked, entraid.AccountDisabled},
		{"suspended", samldouble.Login{Groups: []string{accessGroup}}, samlRetained, entraid.Internal},
		{"offline", samldouble.Login{Groups: []string{accessGroup}}, samlRetained, entraid.Internal},
		{"app role", samldouble.Login{Groups: []string{splitOtherGroup}, Roles: []string{entraid.RoleViewer}}, samlRoleChanged, entraid.Internal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f := prepareSplitSAML(t)
			f.activate(t)
			var u store.User
			if tc.name != "new account" {
				u = f.oldGuest(t)
			}
			q := f.service.DB.SQL()
			c := f.checked(t, tc.login)
			state, journal := SAMLTargetActive, samlJournalReady
			switch tc.name {
			case "mapping removed":
				accessOK(t, store.RemoveTenantRoleMapping(ctx, q, splitFirst, store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup}))
			case "no snapshot":
				accessOK(t, f.service.DB.Tx(ctx, func(tx *sql.Tx) error { return f.service.snapshot(ctx, tx, u.ID, nil) }))
			case "blocked":
				accessOK(t, store.SetUserDisabled(ctx, q, u.ID, true))
			case "suspended":
				accessOK(t, store.ChangeTenantState(ctx, q, splitFirst, "active", "suspended", f.clk.Now()))
				state, journal = SAMLTargetSuspended, samlJournalNotChecked
			case "offline":
				f.service.Audit.BindTenantJournals(map[string]audit.TenantJournal{})
				journal = samlJournalUnavailable
			}
			out, err := c.changes(t)
			if err == nil || len(out) != 2 || out[0].Target.TenantID != splitFirst || out[0].Target.State != state ||
				out[0].Journal != journal || out[0].Change != tc.change || out[1].Change == samlAssignmentLost {
				t.Fatal("unexpected assignment evaluation")
			}
			if (tc.change == samlIncomplete || tc.change == samlAccountBlocked) &&
				(out[0].Before != (samlAssignment{}) || out[0].After != (samlAssignment{}) || out[1].Change != tc.change) {
				t.Fatal("derived a role from incomplete facts or a blocked account")
			}
			c.state(t, store.FlowFailed, tc.problem)
		})
	}
}

func TestSplitSAMLLossPlatformAdmin(t *testing.T) {
	for _, gained := range []bool{false, true} {
		f := prepareSplitSAML(t)
		f.activate(t)
		f.oldGuest(t)
		c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
		if gained {
			f.lossMapping(t, store.PlatformTarget, splitOtherGroup, authz.Admin)
		} else {
			f.lossMapping(t, store.PlatformTarget, accessGroup, authz.Admin)
			f.lossMapping(t, splitSecond, splitOtherGroup, authz.Admin)
		}
		out, err := c.changes(t)
		if err != errSAMLCellRights || len(out) != 2 {
			t.Fatal("expected two pending reconciliation targets")
		}
		for _, d := range out {
			if d.Before.PlatformAdmin == gained || d.After.PlatformAdmin != gained {
				t.Fatal("platform scope not distinguished from direct tenant admin")
			}
		}
		if gained {
			if out[0].Change != samlRoleChanged || out[1].Change != samlAssigned || out[0].After.Role != authz.Admin || out[1].After.Role != authz.Admin {
				t.Fatal("platform admin must cover both targets")
			}
		} else if out[0].Change != samlAssignmentLost || out[1].Change != samlRoleChanged || out[1].After.Role != authz.Admin {
			t.Fatal("direct admin survives loss of platform admin only in its own tenant")
		}
	}
}

func TestSplitSAMLLossReplacement(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	f.activate(t)
	f.oldGuest(t)
	f.lossMapping(t, splitFirst, splitOtherGroup, authz.Operator)
	f.lossMapping(t, splitSecond, accessGroup, authz.Scoped)
	accessOK(t, store.ChangeTenantState(ctx, f.service.DB.SQL(), splitSecond, "active", "suspended", f.clk.Now()))
	c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}, Roles: []string{entraid.RoleViewer}})
	out, err := c.changes(t)
	if err != errSAMLCellRights || len(out) != 2 || out[0].Change != samlRetained || out[0].After.Role != authz.Operator ||
		out[1].Target.State != SAMLTargetSuspended || out[1].Journal != samlJournalNotChecked ||
		out[1].Change != samlAssignmentLost || out[1].Before.Role != authz.Scoped {
		t.Fatal("claim replacement, suspension and effective role loss were not independent")
	}
}

func TestSplitSAMLLossInvalidSnapshot(t *testing.T) {
	for name, change := range map[string]string{
		"source":        `UPDATE platform_verified_groups SET source='ldap'`,
		"invalid group": `UPDATE platform_verified_groups SET value='invalid'`,
		"mixed snapshots": `INSERT INTO platform_verified_groups(user_id,source,kind,value,verified_ms)
			SELECT user_id,source,'app_role','Fixture.Reader',verified_ms+1 FROM platform_verified_groups`,
	} {
		t.Run(name, func(t *testing.T) {
			f := prepareSplitSAML(t)
			f.activate(t)
			f.oldGuest(t)
			c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
			_, err := f.service.DB.SQL().ExecContext(t.Context(), change)
			accessOK(t, err)
			if out, err := c.changes(t); !errors.Is(err, store.ErrConflict) || out != nil {
				t.Fatal("ambiguous prior evidence returned a loss decision")
			}
			c.state(t, store.FlowExchanging, "")
		})
	}
}

func TestSplitSAMLLossEmptyFacts(t *testing.T) {
	// The signing double omits empty slices. Exercise this distinction at
	// the checked identity boundary, not by modifying a signed exchange.
	withEmpty := checkedSAMLFacts(entraid.Identity{Groups: []string{}})
	missing := checkedSAMLFacts(entraid.Identity{})
	if withEmpty.problem != nil || withEmpty.claims == nil || len(withEmpty.claims) != 0 ||
		!errors.Is(missing.problem, ErrIncompleteGroups) || missing.claims != nil {
		t.Fatal("empty and missing facts are not interchangeable")
	}
}

func TestSplitSAMLLossRollback(t *testing.T) {
	ctx := t.Context()
	f := prepareSplitSAML(t)
	f.activate(t)
	u := f.oldGuest(t)
	f.outstanding(t, u)
	c := f.checked(t, samldouble.Login{Groups: []string{splitOtherGroup}})
	wrong := c
	wrong.platformID = store.NewID("inst")
	if out, err := wrong.changes(t); !errors.Is(err, store.ErrConflict) || out != nil {
		t.Fatal("foreign installation returned an assignment comparison")
	}
	_, err := f.service.DB.SQL().ExecContext(ctx, `CREATE TRIGGER fail_loss BEFORE INSERT ON audit_log
		WHEN NEW.action='session.sign_in' BEGIN SELECT RAISE(ABORT,'fixture failure'); END`)
	accessOK(t, err)
	if out, err := c.changes(t); err == nil || out != nil {
		t.Fatal("assignment comparison escaped failed transaction")
	}
	c.state(t, store.FlowExchanging, "")
	f.checkOutstanding(t, u, 1)
}
