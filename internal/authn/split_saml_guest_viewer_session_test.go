package authn

import (
	"context"
	"database/sql"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (v *viewerFixture) sessionPlan(t *testing.T, receipt audit.Head) SAMLGuestViewerSessionPlan {
	t.Helper()
	cell := v.plan.Cells[1]
	return SAMLGuestViewerSessionPlan{Receipt: receipt, CheckJournal: v.plan.CheckJournal,
		Open: func(ctx context.Context) error {
			if v.gateOpen || ctx.Err() != nil {
				return store.ErrConflict
			}
			v.gateOpen = true
			return nil
		},
		Close: func() error { v.gateOpen = false; return nil },
		OpenViewerReader: func(ctx context.Context) (*store.DB, error) {
			if !v.gateOpen {
				return nil, store.ErrConflict
			}
			return cell.OpenReader(ctx)
		},
		Check: func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
			want := v.bindings[0]
			if target.TenantID == splitSecond {
				want = v.bindings[1]
				want.UserRole = "viewer"
			}
			if v.gateOpen || pt == ct || !samlReceiptReader(ctx, pt) || !samlReceiptReader(ctx, ct) || b != want ||
				audit.CheckSnapshot(ctx, pt, receipt.Seq, receipt.Hash) != nil || samlCount(t, ct, `SELECT count(*) FROM approvals`) != 0 {
				return store.ErrConflict
			}
			return nil
		},
	}
}

func (v *viewerFixture) finishedViewer(t *testing.T, ctx context.Context) (SAMLGuestViewerDecision, SAMLGuestViewerSessionPlan) {
	t.Helper()
	d := v.decide(t, ctx)
	finish := v.viewerCell(t, ctx, d, "")
	receipt, err := d.Finish(ctx, finish)
	accessOK(t, err)
	row := v.decisionRows(t, d.Head, 1)[0]
	if row.Hash != receipt.Hash || row.Action != "directory.saml_guest_viewer_receipt" || row.Detail["cellHash"] != finish.CellHead.Hash {
		t.Fatal("missing independent receipt")
	}
	v.clk.Advance(time.Second)
	return d, v.sessionPlan(t, receipt)
}

func refuseViewerSession(t *testing.T, ctx context.Context, d SAMLGuestViewerDecision, p SAMLGuestViewerSessionPlan) {
	t.Helper()
	if result, err := d.StartSession(ctx, p); err != store.ErrConflict || result.Session != nil {
		t.Fatal("expected neutral conflict with no session")
	}
}

func TestSplitSAMLGuestViewerSessionOrder(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"premature", "uncertain finish", "overlap"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			v := newViewerFixture(t, nil)
			d := v.decide(t, ctx)
			p := v.viewerCell(t, ctx, d, "")
			if mode == "premature" {
				refuseViewerSession(t, ctx, d, v.sessionPlan(t, d.Head))
			}
			if mode == "uncertain finish" {
				check := p.Check
				p.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
					if samlCount(t, pt, `SELECT count(*) FROM audit_log WHERE action=?`, SAMLGuestViewerReceiptAction) != 0 {
						return context.Canceled
					}
					return check(ctx, pt, ct, target, b)
				}
				refuseViewerFinish(t, ctx, d, p)
				head, err := v.service.Audit.Head(ctx)
				accessOK(t, err)
				if head.Seq != d.Head.Seq+1 {
					t.Fatal("expected durable observation")
				}
				refuseViewerSession(t, ctx, d, v.sessionPlan(t, head))
				v.noViewerLogin(t)
				return
			}
			head, err := d.Finish(ctx, p)
			accessOK(t, err)
			plan := v.sessionPlan(t, head)
			if mode == "premature" {
				refuseViewerSession(t, ctx, d, plan)
				v.noViewerLogin(t)
				return
			}
			copy := plan
			plan.Open = func(ctx context.Context) error {
				done := make(chan bool, 1)
				go func(other SAMLGuestViewerDecision) {
					result, err := other.StartSession(ctx, copy)
					done <- err == store.ErrConflict && result.Session == nil
				}(d)
				if !<-done {
					t.Fatal("overlapping session accepted")
				}
				return copy.Open(ctx)
			}
			result, err := d.StartSession(ctx, plan)
			accessOK(t, err)
			if result.Session == nil || v.gateOpen || samlCount(t, v.service.DB.SQL(), `SELECT count(*) FROM sessions`) != 1 {
				t.Fatal("not one completed login")
			}
		})
	}
}

func TestSplitSAMLGuestViewerSessionEvidence(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{
		"receipt", "intent", "scope", "expired", "backwards", "missing open", "missing close", "missing reader", "missing journal", "missing pair",
		"generation", "mapping", "facts", "settings", "terminal", "later platform", "later cell", "sibling", "journal lost", "competing flow",
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			v := newViewerFixture(t, nil)
			d, p := v.finishedViewer(t, ctx)
			good, original, scope := p, d, ctx
			q := v.service.DB.SQL()
			later := audit.Event{Actor: "system", Action: "fixture.later"}
			var err error
			switch mode {
			case "receipt":
				p.Receipt.Hash = v.planViewer.Receipt.Hash
			case "intent":
				d.Head = p.Receipt
			case "scope":
				scope = t.Context()
			case "expired":
				v.clk.Advance(SignInFlowLifetime)
			case "backwards":
				v.clk.StepBack(2 * time.Second)
			case "missing open":
				p.Open = nil
			case "missing close":
				p.Close = nil
			case "missing reader":
				p.OpenViewerReader = nil
			case "missing journal":
				p.CheckJournal = nil
			case "missing pair":
				p.Check = nil
			case "generation":
				_, err = q.ExecContext(ctx, `UPDATE tenants SET generation=generation+1 WHERE is_default=0`)
			case "mapping":
				_, err = q.ExecContext(ctx, `UPDATE tenant_role_mappings SET role='admin' WHERE target=?`, splitSecond)
			case "facts":
				_, err = q.ExecContext(ctx, `UPDATE platform_verified_groups SET verified_ms=verified_ms-1 WHERE user_id=?`, v.bindings[1].UserID)
			case "settings":
				_, err = q.ExecContext(ctx, `UPDATE sign_in_settings SET updated_ms=updated_ms+1`)
			case "terminal":
				err = store.FinishSignInFlow(ctx, q, v.planViewer.PendingFlow.ID, store.FlowFailed, entraid.Internal, time.Time{})
			case "later platform":
				err = v.service.Audit.Append(ctx, later)
			case "later cell":
				err = v.plan.Cells[1].Audit.Append(ctx, later)
			case "sibling":
				err = v.plan.Cells[0].Audit.Append(ctx, later)
			case "journal lost":
				delete(v.journals, splitFirst)
			case "competing flow":
				_, err = v.fresh.StartSignIn(ctx)
			}
			accessOK(t, err)
			refuseViewerSession(t, scope, d, p)
			refuseViewerSession(t, ctx, original, good)
			if v.gateOpen {
				t.Fatal("admission left open")
			}
			v.noGuestEntry(t)
		})
	}
}

func TestSplitSAMLGuestViewerSessionWindow(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"partial open", "cancel", "closed", "wrong journal", "wrong generation", "wrong reader", "borrowed cell", "borrowed platform", "lost ready", "expired", "disabled", "cell rollback"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			v := newViewerFixture(t, nil)
			d, p := v.finishedViewer(t, ctx)
			good := p
			cell := v.plan.Cells[1]
			opens, closes := 0, 0
			p.Open = func(ctx context.Context) error {
				opens++
				accessOK(t, good.Open(ctx))
				j := v.journals[splitSecond]
				switch mode {
				case "partial open":
					return context.Canceled
				case "cancel":
					cancel()
				case "closed":
					v.gateOpen = false
				case "wrong journal":
					j.Writer = v.plan.Cells[0].Audit
				case "wrong generation":
					j.Generation++
				case "expired":
					v.clk.Advance(SignInFlowLifetime)
				case "disabled":
					accessOK(t, store.SetUserDisabled(ctx, cell.DB.SQL(), v.bindings[1].UserID, true))
				}
				v.journals[splitSecond] = j
				return nil
			}
			p.OpenViewerReader = func(ctx context.Context) (*store.DB, error) {
				switch mode {
				case "wrong reader":
					return v.plan.Cells[0].OpenReader(ctx)
				case "borrowed cell":
					return cell.DB, nil
				case "borrowed platform":
					return v.service.DB, nil
				case "lost ready":
					v.gateOpen = false
					return cell.OpenReader(ctx)
				}
				return good.OpenViewerReader(ctx)
			}
			p.Close = func() error { closes++; return good.Close() }
			if mode == "cell rollback" {
				cell.Audit.Observe(func(context.Context, *sql.Tx, audit.Event, time.Time) error { return context.Canceled })
			}
			refuseViewerSession(t, ctx, d, p)
			refuseViewerSession(t, ctx, d, good)
			if opens != 1 || closes != 1 || v.gateOpen {
				t.Fatal("window not closed exactly once")
			}
			v.noGuestSession(t)
			checkedSAML{fed: v.fresh, flow: v.planViewer.PendingFlow}.state(t, store.FlowExchanging, "")
			v.decisionRows(t, p.Receipt, 0)
		})
	}
}

func TestSplitSAMLGuestViewerSessionCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"entry refused", "login refused", "extra write", "close error", "lost journal", "gate lost", "cell drift", "sibling drift", "clock drift",
		"cell schema", "past confirmation", "late clock drift", "reader lost", "pair lost", "outer canceled", "expired after commit", "platform advanced", "cell advanced", "session changed", "flow changed", "rights changed"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			v := newViewerFixture(t, nil)
			q, cell := v.service.DB.SQL(), v.plan.Cells[1]
			later := audit.Event{Actor: "system", Action: "fixture.later"}
			open := v.planViewer.Staged.Plan.OpenPlatformReader
			var running bool
			reads := 0
			v.planViewer.Staged.Plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				if running {
					reads++
				}
				if reads == 2 {
					var err error
					switch mode {
					case "reader lost":
						return nil, context.Canceled
					case "expired after commit":
						v.clk.Advance(SignInFlowLifetime)
					case "platform advanced":
						err = v.service.Audit.Append(ctx, later)
					case "cell advanced":
						err = cell.Audit.Append(ctx, later)
					case "session changed":
						_, err = q.ExecContext(ctx, `UPDATE sessions SET last_seen_ms=last_seen_ms+1`)
					case "flow changed":
						_, err = q.ExecContext(ctx, `UPDATE sign_in_flows SET auth_time_ms=auth_time_ms+1 WHERE id=?`, v.planViewer.PendingFlow.ID)
					case "rights changed":
						_, err = q.ExecContext(ctx, `UPDATE tenant_role_mappings SET role='admin' WHERE target=?`, splitSecond)
					}
					accessOK(t, err)
				}
				return open(ctx)
			}
			d, p := v.finishedViewer(t, ctx)
			good := p
			p.Close = func() error {
				accessOK(t, good.Close())
				switch mode {
				case "close error":
					return context.Canceled
				case "lost journal":
					delete(v.journals, splitSecond)
				case "cell schema":
					_, err := cell.DB.SQL().ExecContext(ctx, `CREATE TABLE fixture_schema_change (n INTEGER)`)
					accessOK(t, err)
				case "past confirmation":
					const prior = `INSERT INTO approvals(id,kind,state,objects,created_by,created_ms,expires_ms)
						SELECT 'fixture','standing','revoked',json_object('confirmedBy',id),'fixture',created_ms,created_ms+1 FROM users WHERE id=?`
					_, err := cell.DB.SQL().ExecContext(ctx, prior, v.bindings[1].UserID)
					accessOK(t, err)
				case "cell drift":
					_, err := cell.DB.SQL().ExecContext(ctx, `UPDATE users SET created_ms=created_ms+1 WHERE id=?`, v.bindings[1].UserID)
					accessOK(t, err)
				case "sibling drift":
					accessOK(t, v.plan.Cells[0].Audit.Append(ctx, later))
				}
				return nil
			}
			p.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
				if err := good.Check(ctx, pt, ct, target, b); err != nil {
					return err
				}
				if mode == "pair lost" {
					return context.Canceled
				}
				if mode == "outer canceled" {
					cancel()
				}
				if mode == "late clock drift" && target.TenantID == splitSecond {
					v.clk.StepBack(time.Millisecond)
				}
				return nil
			}
			v.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
				if e.Action == "session.tenant_entered" {
					switch mode {
					case "entry refused":
						return context.Canceled
					case "late clock drift":
						v.clk.Advance(time.Second) // distinct entry and sign-in times
					}
				}
				if e.Action == "session.sign_in" {
					switch mode {
					case "login refused":
						return context.Canceled
					case "extra write":
						_, err := tx.ExecContext(ctx, `UPDATE users SET display_name='changed' WHERE id=?`, v.root.ID)
						return err
					case "gate lost":
						v.gateOpen = false
					case "clock drift":
						v.clk.StepBack(time.Millisecond)
					}
				}
				return nil
			})
			running = true
			refuseViewerSession(t, ctx, d, p)
			running = false
			refuseViewerSession(t, ctx, d, good)
			want, flow, n := 0, store.FlowExchanging, 1
			switch mode {
			case "late clock drift", "reader lost", "pair lost", "outer canceled", "expired after commit", "platform advanced", "cell advanced", "session changed", "flow changed", "rights changed":
				want, flow, n = 1, store.FlowUsed, 2
			}
			got, err := store.GetSignInFlow(t.Context(), q, v.planViewer.PendingFlow.ID)
			accessOK(t, err)
			if got.State != flow || v.gateOpen || reads != n || samlCount(t, q, `SELECT count(*) FROM sessions`) != want ||
				samlCount(t, q, `SELECT count(*) FROM audit_log WHERE action='session.tenant_entered'`) != want ||
				samlCount(t, q, `SELECT count(*) FROM users WHERE display_name='changed'`) != 0 ||
				samlCount(t, cell.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='session.tenant_entered' AND outcome='intended'`) != 1 {
				t.Fatal("wrong durable boundary, admission or replay")
			}
			checkedSAML{fed: v.fed, flow: v.flow}.state(t, store.FlowFailed, entraid.Internal)
		})
	}
}

func TestSplitSAMLGuestViewerSession(t *testing.T) {
	t.Parallel()
	ctx := audit.WithActingTeam(t.Context(), store.NewID("team"))
	v := newViewerFixture(t, nil)
	d, p := v.finishedViewer(t, ctx)
	refuseViewerSession(t, ctx, SAMLGuestViewerDecision{Head: d.Head}, p)
	copy := d
	visits := map[string]int{}
	check := p.Check
	p.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
		visits[target.TenantID]++
		return check(ctx, pt, ct, target, b)
	}
	cfg, err := store.GetSignInSettings(ctx, v.service.DB.SQL())
	accessOK(t, err)
	result, err := d.StartSession(ctx, p)
	accessOK(t, err)
	refuseViewerSession(t, ctx, copy, p)
	for _, item := range []any{result, p, d} {
		if data, err := json.Marshal(item); err != nil || string(data) != "{}" {
			t.Fatal("operational result serialized")
		}
	}
	s := result.Session
	if s == nil || s.Token == "" || s.CSRF == "" || s.CSRF != CSRFToken(s.Token) || !s.Expires.Equal(v.clk.Now().Add(directorySession(cfg.SessionMinutes))) ||
		v.gateOpen || v.readyCalls < 2 || visits[splitFirst] != 1 || visits[splitSecond] != 1 {
		t.Fatal("missing session, admission or paired proof")
	}
	u, ts, err := v.service.AuthenticateSession(ctx, s.Token)
	accessOK(t, err)
	if !reflect.DeepEqual(ts, TenantSession{ActiveTenantID: splitSecond, TenantIDs: []string{splitSecond}}) || !reflect.DeepEqual(ts, s.TenantSession) ||
		u.ID != v.bindings[1].UserID || u.Role != "viewer" || len(u.TeamGrants) != 0 || !reflect.DeepEqual(u, s.User) {
		t.Fatal("not the expected sole Viewer")
	}
	checkedSAML{fed: v.fed, flow: v.flow}.state(t, store.FlowFailed, entraid.Internal)
	want := v.planViewer.PendingFlow
	want.State, want.AuthTime = store.FlowUsed, want.Created
	got, err := store.GetSignInFlow(ctx, v.service.DB.SQL(), want.ID)
	accessOK(t, err)
	if got != want || samlCount(t, v.service.DB.SQL(), `SELECT count(*) FROM sessions WHERE id_hash=? AND csrf_hash=? AND active_tenant_id=?`, digest(s.Token), digest(s.CSRF), splitSecond) != 1 {
		t.Fatal("wrong terminal exchange or stored session")
	}
	rows := v.decisionRows(t, p.Receipt, 2)
	pair, _ := rows[0].Detail["correlationId"].(string)
	if rows[0].Action != "session.tenant_entered" || rows[0].ObjectID != splitSecond || !samlInternalID(pair, "pair_") || len(rows[0].Detail) != 1 ||
		rows[1].Action != "session.sign_in" || !reflect.DeepEqual(rows[1].Detail, map[string]any{"method": SourceDirectory}) {
		t.Fatal("unexpected audit detail")
	}
	for n, c := range v.plan.Cells {
		if samlCount(t, c.DB.SQL(), `SELECT count(*) FROM sessions`) != 0 || samlCount(t, c.DB.SQL(), `SELECT count(*) FROM audit_log WHERE action='session.tenant_entered' AND actor=? AND outcome='intended' AND json_extract(detail,'$.correlationId')=? AND json_extract(detail,'$.direction')='enter'`, u.ID, pair) != n {
			t.Fatal("unexpected cell entry")
		}
	}
}
