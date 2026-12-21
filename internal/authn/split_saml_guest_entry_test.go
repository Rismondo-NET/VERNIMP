package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func (p *guestPrepareFixture) projection(t *testing.T, n int, role authz.Role) SAMLGuestProjection {
	t.Helper()
	c := p.plan.Cells[n]
	row, err := store.GetTenant(t.Context(), p.service.DB.SQL(), c.TenantID)
	accessOK(t, err)
	return SAMLGuestProjection{Target: SAMLRevocationTarget{SAMLCellGeneration: c.SAMLCellGeneration, State: SAMLTargetActive,
		Default: row.Default, StateSince: row.StateSince, SchemaVersion: row.SchemaVersion}, CellInstanceID: c.CellInstanceID, Role: role}
}

func (p *guestPrepareFixture) noGuestEntry(t *testing.T) {
	t.Helper()
	if p.readyCalls != 0 {
		t.Fatal("unexpected admission probe")
	}
	p.noGuestSession(t)
}

func (p *guestPrepareFixture) noGuestSession(t *testing.T) {
	t.Helper()
	if samlCount(t, p.service.DB.SQL(), `SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("unexpected platform session")
	}
	for _, c := range p.plan.Cells {
		if samlCount(t, c.DB.SQL(), `SELECT (SELECT count(*) FROM sessions)+(SELECT count(*) FROM audit_log WHERE action LIKE 'session.%')`) != 0 {
			t.Fatal("unexpected cell entry")
		}
	}
}

func TestSplitSAMLGuestHandoff(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"default", "nondefault"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			group, role, n := accessGroup, authz.Operator, 0
			if mode == "nondefault" {
				group, role, n = splitOtherGroup, authz.Viewer, 1
			}
			p := newGuestPrepare(t, samldouble.Login{Groups: []string{group}})
			if n == 1 {
				p.lossMapping(t, splitSecond, group, role)
			}
			expected := p.projection(t, n, role)
			open := p.plan.OpenPlatformReader
			var readers, cellReaders []*store.DB
			for i, c := range p.plan.Cells {
				p.plan.Cells[i].OpenReader = func(ctx context.Context) (*store.DB, error) {
					if len(cellReaders) != len(readers)*len(p.plan.Cells)+i || len(p.bindings) != len(p.plan.Cells) {
						t.Fatal("missing independent checks or wrong cell read phase")
					}
					r, err := c.OpenReader(ctx)
					cellReaders = append(cellReaders, r)
					return r, err
				}
			}
			p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				p.decisionRows(t, p.plan.PlatformHead, 2+len(readers))
				r, err := open(ctx)
				readers = append(readers, r)
				return r, err
			}
			h, err := p.fed.PrepareSAMLGuestHandoff(ctx, p.in, p.plan, expected)
			accessOK(t, err)
			if len(readers) != 2 || len(cellReaders) != 3*len(p.plan.Cells) || len(p.bindings) != 2 || h.UserID != p.bindings[n].UserID ||
				h.Projection != expected || h.CellHead != p.plan.Cells[n].Head {
				t.Fatal("missing fresh confirmation or wrong selected cell")
			}
			seen := make(map[*sql.DB]bool)
			for _, r := range append(readers, cellReaders...) {
				if seen[r.SQL()] || r.SQL().PingContext(ctx) == nil {
					t.Fatal("reader reused or still open")
				}
				seen[r.SQL()] = true
			}
			for _, v := range []any{h, expected} {
				raw, err := json.Marshal(v)
				if err != nil || string(raw) != "{}" {
					t.Fatal("operational evidence escaped into JSON")
				}
			}
			rows := p.decisionRows(t, p.plan.PlatformHead, 3)
			if rows[0].Action != "user.created" || rows[0].ObjectID != h.UserID || rows[1].Action != "session.sign_in" ||
				rows[1].Outcome != audit.OutcomeDenied || rows[1].Detail["cell"] != "unreconciled" || rows[1].ObjectID != "" ||
				rows[2].Action != "directory.saml_guest_prepared" || rows[2].Actor != "system" || rows[2].Outcome != "prepared" ||
				rows[2].ObjectType != "user" || rows[2].ObjectID != h.UserID || rows[2].PrevHash != rows[1].Hash {
				t.Fatal("handoff did not follow the original denial")
			}
			d := rows[2].Detail
			target := expected.Target
			if len(d) != 12 || d["platformInstanceId"] != p.platformID || d["tenantId"] != target.TenantID || d["generation"] != float64(1) ||
				d["default"] != target.Default || d["schemaVersion"] != float64(target.SchemaVersion) || d["stateSinceMs"] != float64(store.Ms(target.StateSince)) ||
				d["cellInstanceId"] != expected.CellInstanceID || d["cellHash"] != h.CellHead.Hash || d["cellSeq"] != float64(h.CellHead.Seq) ||
				d["cellRows"] != float64(h.CellHead.Rows) || d["role"] != string(role) || d["configVersion"] != float64(p.flow.ConfigVersion) {
				t.Fatal("incorrect handoff evidence or unexpected audit field")
			}
			head, work := samlReceiptWork(t, p.service, p.platformID)
			if head != h.PlatformHead || len(work) != 0 {
				t.Fatal("wrong platform head or fabricated revocation")
			}
			for _, c := range p.plan.Cells {
				after, err := c.Audit.Head(ctx)
				if err != nil || after != c.Head || samlCount(t, c.DB.SQL(), `SELECT count(*) FROM users`) != 0 {
					t.Fatal("handoff wrote a cell")
				}
			}
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
			if again, err := p.fed.PrepareSAMLGuestHandoff(ctx, p.in, p.plan, expected); err != store.ErrConflict || again != (SAMLGuestHandoff{}) {
				t.Fatal("reused original exchange")
			}
			p.decisionRows(t, head, 0)
			p.noGuestEntry(t)
		})
	}
}

// A genuine second exchange is not a first guest, even when the ordinary
// journals are ready and the new assertion gives exactly the prepared role.
func TestSplitSAMLGuestHandoffNextExchange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	login := samldouble.Login{Groups: []string{accessGroup}}
	p := newGuestPrepare(t, login)
	expected := p.projection(t, 0, authz.Operator)
	h, err := p.fed.PrepareSAMLGuestHandoff(ctx, p.in, p.plan, expected)
	accessOK(t, err)
	p.noGuestEntry(t)
	p.gateOpen = true
	fed, flow, in := p.pendingSAML(t, login)
	if flow.ID == p.flow.ID || flow.BindingHash == p.flow.BindingHash || flow.StateHash == p.flow.StateHash {
		t.Fatal("expected a separate browser exchange")
	}
	p.plan.PlatformHead = h.PlatformHead
	got, err := fed.PrepareSAMLGuestHandoff(ctx, in, p.plan, expected)
	if err != store.ErrConflict || got != (SAMLGuestHandoff{}) || p.readyCalls == 0 || len(p.bindings) != len(p.plan.Cells) {
		t.Fatal("existing guest did not follow the ordinary refusal path")
	}
	checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
	checkedSAML{fed: fed, flow: flow}.state(t, store.FlowFailed, entraid.Internal)
	rows := p.decisionRows(t, h.PlatformHead, 3)
	_, work := samlReceiptWork(t, p.service, p.platformID)
	if len(work) != 2 || work[0].Intent.PreviousRole != authz.Operator || work[1].Intent.PreviousRole != "" ||
		rows[2].Action != "session.sign_in" || rows[2].Outcome != audit.OutcomeDenied || rows[2].ObjectID != h.UserID ||
		rows[2].Detail["cell"] != "unreconciled" || samlCount(t, p.service.DB.SQL(), `SELECT count(*) FROM platform_verified_groups WHERE user_id=?`, h.UserID) != 0 {
		t.Fatal("missing account-bound denial or retained platform authority")
	}
	for i, w := range work {
		if w.Intent.UserID != h.UserID || w.Intent.Reason != SAMLRevokeReconcile || w.Intent.SAMLCellGeneration != p.plan.Cells[i].SAMLCellGeneration ||
			w.Intent.Hash != rows[i].Hash || w.Intent.CorrelationID != work[0].Intent.CorrelationID {
			t.Fatal("missing per-generation reconciliation")
		}
	}
	p.noGuestSession(t)
}

func TestSplitSAMLGuestHandoffCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"first read", "write error", "extra write", "lost at event", "lost after commit", "later head", "session", "new assignment", "changed fact", "other cell head", "same cell user", "borrowed platform", "borrowed sibling", "competing flow", "expired"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := newGuestPrepare(t, samldouble.Login{Groups: []string{accessGroup}})
			expected := p.projection(t, 0, authz.Operator)
			q := p.service.DB.SQL()
			open, reads, writes := p.plan.OpenPlatformReader, 0, 0
			wantReads, wantWrites, count := 2, 1, 3
			switch mode {
			case "first read":
				wantReads, wantWrites, count = 1, 0, 2
			case "write error", "extra write", "lost at event":
				wantReads, count = 1, 2
			case "later head":
				count = 4
			}
			p.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
				if e.Action != SAMLGuestPreparedAction {
					return nil
				}
				writes++
				if reads != 1 {
					t.Fatal("recorded before confirmed preparation")
				}
				switch mode {
				case "write error":
					return store.ErrConflict
				case "extra write":
					_, err := tx.ExecContext(ctx, `UPDATE users SET display_name='changed' WHERE id=?`, p.root.ID)
					return err
				case "lost at event":
					delete(p.journals, splitSecond)
				}
				return nil
			})
			cellOpen := p.plan.Cells[0].OpenReader
			p.plan.Cells[0].OpenReader = func(ctx context.Context) (*store.DB, error) {
				if reads == 2 {
					switch mode {
					case "borrowed platform":
						return p.service.DB, nil
					case "borrowed sibling":
						return p.plan.Cells[1].DB, nil
					}
				}
				return cellOpen(ctx)
			}
			p.plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				reads++
				if reads == 1 && mode == "first read" {
					return nil, store.ErrConflict
				}
				if reads == 2 {
					id := p.bindings[0].UserID
					switch mode {
					case "lost after commit":
						p.gateOpen = true
					case "later head":
						accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
					case "session":
						p.readSession(t, id)
					case "new assignment":
						p.lossMapping(t, splitSecond, accessGroup, authz.Viewer)
					case "changed fact":
						_, err := q.ExecContext(ctx, `UPDATE platform_verified_groups SET value=? WHERE user_id=?`, splitOtherGroup, id)
						accessOK(t, err)
					case "other cell head":
						accessOK(t, p.plan.Cells[1].Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
					case "same cell user":
						u, err := store.GetUser(ctx, q, id)
						accessOK(t, err)
						accessOK(t, store.CreateUser(ctx, p.plan.Cells[0].DB.SQL(), u))
					case "competing flow":
						_, err := p.fed.StartSignIn(ctx)
						accessOK(t, err)
					case "expired":
						p.clk.Advance(SignInFlowLifetime)
					}
				}
				return open(ctx)
			}
			h, err := p.fed.PrepareSAMLGuestHandoff(ctx, p.in, p.plan, expected)
			if err != store.ErrConflict || h != (SAMLGuestHandoff{}) || writes != wantWrites || reads != wantReads || len(p.bindings) != 2 {
				t.Fatal("unconfirmed handoff, wrong commit boundary or retry")
			}
			rows := p.decisionRows(t, p.plan.PlatformHead, count)
			if rows[1].Outcome != audit.OutcomeDenied || (count >= 3 && rows[2].Action != SAMLGuestPreparedAction) ||
				samlCount(t, q, `SELECT count(*) FROM users WHERE id=?`, p.bindings[0].UserID) != 1 ||
				samlCount(t, q, `SELECT count(*) FROM users WHERE display_name='changed'`) != 0 {
				t.Fatal("changed durable preparation or committed observer side effect")
			}
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, store.FlowFailed, entraid.Internal)
			if mode == "session" {
				if samlCount(t, q, `SELECT count(*) FROM sessions`) != 1 {
					t.Fatal("compensated a later write")
				}
			} else {
				p.noGuestEntry(t)
			}
		})
	}
}

func TestSplitSAMLGuestHandoffSelection(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"role", "tenant", "generation", "default", "timestamp", "instance", "two assignments", "platform admin", "missing gate", "history", "prior handoff", "concurrent sign-in", "unverified"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			p := newGuestPrepare(t, samldouble.Login{Groups: []string{accessGroup}})
			expected := p.projection(t, 0, authz.Operator)
			state := store.FlowExchanging
			switch mode {
			case "role":
				expected.Role = authz.Admin
			case "tenant":
				expected = p.projection(t, 1, authz.Operator)
			case "generation":
				expected.Target.Generation++
			case "default":
				expected.Target.Default = false
			case "timestamp":
				expected.Target.StateSince = expected.Target.StateSince.Add(time.Millisecond)
			case "instance":
				expected.CellInstanceID = p.plan.Cells[1].CellInstanceID
			case "two assignments":
				p.lossMapping(t, splitSecond, accessGroup, authz.Operator)
			case "platform admin":
				p.lossMapping(t, store.PlatformTarget, accessGroup, authz.Admin)
				expected.Role = authz.Admin
			case "missing gate":
				delete(p.journals, splitSecond)
			case "history":
				other := p.oldGuestFor(t, splitOtherGroup)
				accessOK(t, store.SetUserDisabled(ctx, p.service.DB.SQL(), other.ID, true))
				c := p.splitSAMLFixture.checked(t, samldouble.Login{ObjectID: other.IDPSubject, Groups: []string{accessGroup}})
				if reason, _ := ProblemCode(c.run(t)); reason != entraid.AccountDisabled {
					t.Fatal("missing blocked-account control")
				}
				var work []SAMLRevocationWork
				p.plan.PlatformHead, work = samlReceiptWork(t, p.service, p.platformID)
				if len(work) != 2 {
					t.Fatal("missing historical obligations")
				}
				p.readyCalls = 0
			case "prior handoff":
				other := SAMLGuestHandoff{Projection: expected, UserID: store.NewID("usr"), CellHead: p.plan.Cells[0].Head}
				accessOK(t, p.service.Audit.Append(ctx, other.event(p.flow.ConfigVersion)))
				head, err := p.service.Audit.Head(ctx)
				accessOK(t, err)
				p.plan.PlatformHead = head
			case "concurrent sign-in":
				_, err := p.fed.StartSignIn(ctx)
				accessOK(t, err)
			case "unverified":
				p.in.SAMLResponse = "fixture"
				state = store.FlowPending
			}
			h, err := p.fed.PrepareSAMLGuestHandoff(ctx, p.in, p.plan, expected)
			if err != store.ErrConflict || h != (SAMLGuestHandoff{}) || len(p.bindings) != 0 ||
				samlCount(t, p.service.DB.SQL(), `SELECT count(*) FROM users WHERE idp_subject=?`, accessGuest) != 0 {
				t.Fatal("unexpected preparation or handoff")
			}
			checkedSAML{fed: p.fed, flow: p.flow}.state(t, state, "")
			p.decisionRows(t, p.plan.PlatformHead, 0)
			p.noGuestEntry(t)
		})
	}
}
