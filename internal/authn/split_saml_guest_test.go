package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func (f splitSAMLFixture) checkNoGuest(t *testing.T, second TenantAccess) {
	t.Helper()
	tx := samlReceiptSnapshot(t, f.service)
	if samlCount(t, tx, `SELECT (SELECT count(*) FROM sessions) + (SELECT count(*) FROM users WHERE idp_subject<>'')
		+ (SELECT count(*) FROM platform_verified_groups)`) != 0 || samlCount(t, second.DB.SQL(), `SELECT count(*) FROM audit_log`) != 0 {
		t.Fatal("guest, facts, session or tenant journal entry survived staging")
	}
}

func TestSplitSAMLGuestCandidate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		first, second authz.Role
		platform      bool
	}{
		{"two roles", authz.Operator, authz.Admin, false},
		{"explicit platform", authz.Admin, authz.Admin, true},
		{"only second", "", authz.Viewer, false},
		{"only first", authz.Operator, "", false},
		{"only unassigned ready", "", "", false},
		{"suspended default", "", authz.Admin, false},
		{"offline default", "", authz.Admin, false},
		{"stale journal", authz.Operator, "", false},
		{"second stopped during staging", authz.Operator, "", false},
		{"none ready", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			f, second := activeGuestPlatform(t)
			group := accessGroup
			if tc.name == "only second" {
				group = splitOtherGroup // default's requester placeholder must not grant access
			}
			c := f.checked(t, samldouble.Login{Groups: []string{group}})
			// Apply policy after signature verification. Selection must use the
			// same writer snapshot as the provisional account, not earlier policy.
			switch tc.name {
			case "explicit platform":
				f.lossMapping(t, store.PlatformTarget, group, authz.Admin)
			case "only second":
				f.lossMapping(t, splitSecond, group, authz.Viewer)
			case "only first", "only unassigned ready":
				// Only the default has a mapping, regardless of availability.
			default:
				f.lossMapping(t, splitSecond, group, authz.Admin)
			}
			switch tc.name {
			case "suspended default":
				accessOK(t, store.ChangeTenantState(ctx, f.service.DB.SQL(), splitFirst, "active", "suspended", f.clk.Now()))
			case "offline default", "only unassigned ready":
				f.service.Audit.BindTenantJournals(map[string]audit.TenantJournal{
					splitSecond: {Writer: second.Audit, Generation: 1, Ready: func() bool { return true }},
				})
			case "stale journal":
				row, err := store.GetTenant(ctx, f.service.DB.SQL(), splitSecond)
				accessOK(t, err)
				accessOK(t, f.service.DB.Tx(ctx, func(tx *sql.Tx) error {
					return store.PublishTenantGeneration(ctx, tx, splitSecond, 1, 2, row.SchemaVersion)
				}))
			case "second stopped during staging":
				first := newTestJournal(t)
				ready := true
				f.service.Audit.BindTenantJournals(map[string]audit.TenantJournal{
					splitFirst:  {Writer: first.Audit, Generation: 1, Default: true, Ready: func() bool { return true }},
					splitSecond: {Writer: second.Audit, Generation: 1, Ready: func() bool { return ready }},
				})
				f.service.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
					if e.Action == "user.created" {
						ready = false
					}
					return nil
				})
			case "none ready":
				f.service.Audit.BindTenantJournals(map[string]audit.TenantJournal{})
			}
			before, err := f.service.Audit.Head(ctx)
			accessOK(t, err)
			out, err := c.decision(t)
			if len(out.Deltas) != 2 {
				t.Fatal("selection narrowed the comparison")
			}
			var want []samlGuestTenant
			for i, role := range []authz.Role{tc.first, tc.second} {
				if role != "" {
					id := []string{splitFirst, splitSecond}[i]
					want = append(want, samlGuestTenant{SAMLCellGeneration{f.platformID, id, 1}, role})
				}
			}
			if len(want) == 0 {
				if err != errSAMLCellUnavailable || out.Guest != nil {
					t.Fatal("unavailable tenants returned a guest")
				}
			} else if err != errSAMLCellRights || out.Guest == nil || !slices.Equal(out.Guest.Tenants, want) ||
				out.Guest.PlatformAdmin != tc.platform || out.Guest.Selected != want[0] {
				t.Fatal("wrong guest roles, selection, availability or platform scope")
			}
			c.state(t, store.FlowFailed, entraid.Internal)
			row := f.decisionRows(t, before, 1)[0]
			if row.Action != "session.sign_in" || row.Outcome != audit.OutcomeDenied || row.ObjectID != "" {
				t.Fatal("expected only an anonymous denial, not a durable guest")
			}
			f.checkNoGuest(t, second)
			if again, err := c.decision(t); err == nil || again.Guest != nil || again.Deltas != nil {
				t.Fatal("finished flow returned another selection")
			}
		})
	}
}

func TestSplitSAMLGuestBoundaries(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"missing groups", "no assignment", "current pending", "missing pending", "other account history", "existing without facts", "blocked"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f, _ := activeGuestPlatform(t)
			login := samldouble.Login{Groups: []string{accessGroup}}
			if mode == "missing groups" {
				login = samldouble.Login{Roles: []string{entraid.RoleAdmin}}
			} else if mode == "no assignment" {
				login.Groups = []string{splitOtherGroup}
			}
			c := f.checked(t, login)
			var pending []SAMLCellGeneration
			var existing store.User
			var prior []SAMLRevocationWork
			wantDeltas := 2
			problem := entraid.Internal
			switch mode {
			case "missing groups":
				problem = entraid.GroupsMissing
			case "no assignment":
				problem = entraid.NoRole
			case "current pending":
				pending = []SAMLCellGeneration{{f.platformID, splitFirst, 1}}
			case "missing pending":
				pending = []SAMLCellGeneration{{f.platformID, splitMissing, 3}}
				wantDeltas++
			case "other account history":
				other := f.oldGuestFor(t, splitOtherGroup)
				accessOK(t, store.SetUserDisabled(ctx, f.service.DB.SQL(), other.ID, true))
				blocked := f.checked(t, samldouble.Login{ObjectID: other.IDPSubject, Groups: []string{accessGroup}})
				if code, _ := ProblemCode(blocked.run(t)); code != entraid.AccountDisabled {
					t.Fatal("expected the other account's committed denial")
				}
				_, prior = samlReceiptWork(t, f.service, f.platformID)
				if len(prior) != 2 {
					t.Fatal("missing historical obligations")
				}
			case "existing without facts", "blocked":
				// Account creation between verification and the writer must win.
				existing = f.oldGuest(t)
				if mode == "blocked" {
					accessOK(t, store.SetUserDisabled(ctx, f.service.DB.SQL(), existing.ID, true))
					problem = entraid.AccountDisabled
				} else {
					accessOK(t, f.service.DB.Tx(ctx, func(tx *sql.Tx) error {
						return f.service.snapshot(ctx, tx, existing.ID, nil)
					}))
				}
			}
			out, err := c.decision(t, pending...)
			if err == nil || out.Guest != nil || len(out.Deltas) != wantDeltas ||
				(problem == entraid.Internal && err != errSAMLCellRights) {
				t.Fatal("a refusal or prior obligation became a first-time selection")
			}
			c.state(t, store.FlowFailed, problem)
			_, work := samlReceiptWork(t, f.service, f.platformID)
			if existing.ID == "" {
				if !slices.Equal(work, prior) {
					t.Fatal("guest changed historical obligations")
				}
			} else if len(work) != 2 || work[0].Intent.UserID != existing.ID || work[1].Intent.UserID != existing.ID ||
				work[0].Intent.TenantID != splitFirst || work[1].Intent.TenantID != splitSecond {
				t.Fatal("existing identity bypassed the revocation writer")
			}
			if samlCount(t, f.service.DB.SQL(), `SELECT count(*) FROM sessions`) != 0 {
				t.Fatal("guest boundary issued a session")
			}
		})
	}
}

func TestSplitSAMLGuestRollback(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"denial", "disabled during staging", "different secondary role", "ambiguous identity"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			f, second := activeGuestPlatform(t)
			f.lossMapping(t, splitSecond, accessGroup, authz.Admin)
			c := f.checked(t, samldouble.Login{Groups: []string{accessGroup}})
			q := f.service.DB.SQL()
			if mode == "ambiguous identity" {
				u := f.oldGuest(t)
				_, err := q.ExecContext(ctx, `UPDATE users SET idp_subject=CAST(idp_subject AS BLOB), username='fixture' WHERE id=?`, u.ID)
				accessOK(t, err)
			}
			failure := errors.New("fixture denial failure")
			f.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
				if mode == "denial" && e.Action == "session.sign_in" {
					return failure
				}
				if e.Action == "user.created" {
					switch mode {
					case "disabled during staging":
						return store.SetUserDisabled(ctx, tx, e.ObjectID, true)
					case "different secondary role":
						claim := store.DirectoryClaim{Source: SourceDirectory, Kind: "group", Value: accessGroup}
						if err := store.RemoveTenantRoleMapping(ctx, tx, splitSecond, claim); err != nil {
							return err
						}
						return store.CreateTenantRoleMapping(ctx, tx, store.TenantRoleMapping{Target: splitSecond,
							Role: string(authz.Viewer), DisplayName: "Fixture", Created: f.clk.Now(), DirectoryClaim: claim})
					}
				}
				return nil
			})
			before, err := f.service.Audit.Head(ctx)
			accessOK(t, err)
			want := store.ErrConflict
			if mode == "denial" {
				want = failure
			}
			if out, err := c.decision(t); !errors.Is(err, want) || out.Guest != nil || out.Deltas != nil {
				t.Fatal("failed decision leaked candidate or missed the expected conflict")
			}
			c.state(t, store.FlowExchanging, "")
			f.decisionRows(t, before, 0)
			if mode == "ambiguous identity" {
				if samlCount(t, q, `SELECT count(*) FROM users WHERE idp_subject<>''`) != 1 || samlCount(t, q, `SELECT count(*) FROM sessions`) != 0 {
					t.Fatal("ambiguous identity was replaced or admitted")
				}
			} else {
				f.checkNoGuest(t, second)
			}
		})
	}
}
