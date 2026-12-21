package authn

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

type viewerFixture struct {
	*guestPrepareFixture
	planViewer SAMLGuestViewerPlan
	fresh      Federation
	callback   Callback
}

func newViewerFixture(t *testing.T, change func(*samldouble.Login, time.Time)) *viewerFixture {
	t.Helper()
	p, staged := stagedGuest(t, 1, nil)
	receipt, err := p.service.RecordSAMLGuestStaged(t.Context(), staged)
	accessOK(t, err)
	return newViewerExchange(t, p, staged, receipt, change)
}

func newViewerExchange(t *testing.T, p *guestPrepareFixture, staged SAMLGuestStagedPlan, receipt audit.Head, change func(*samldouble.Login, time.Time)) *viewerFixture {
	t.Helper()
	p.clk.Advance(time.Second)
	login := samldouble.Login{Groups: []string{splitOtherGroup}, Name: "Second fixture", SignBoth: true}
	if change != nil {
		change(&login, p.clk.Now())
	}
	fed, flow, callback := p.pendingSAML(t, login)
	return &viewerFixture{p, SAMLGuestViewerPlan{Staged: staged, Receipt: receipt, PendingFlow: flow}, fed, callback}
}

func (v *viewerFixture) decide(t *testing.T, ctx context.Context) SAMLGuestViewerDecision {
	t.Helper()
	d, err := v.fresh.DecideSAMLGuestViewer(ctx, v.callback, v.planViewer)
	accessOK(t, err)
	return d
}

func (v *viewerFixture) refuse(t *testing.T, ctx context.Context) {
	t.Helper()
	d, err := v.fresh.DecideSAMLGuestViewer(ctx, v.callback, v.planViewer)
	if err != store.ErrConflict || d != (SAMLGuestViewerDecision{}) {
		t.Fatal("expected neutral conflict without Viewer evidence")
	}
}

func (v *viewerFixture) unchanged(t *testing.T, intents int) {
	t.Helper()
	p := v.planViewer
	v.decisionRows(t, p.Receipt, intents)
	checkedSAML{fed: v.fed, flow: v.flow}.state(t, store.FlowFailed, entraid.Internal)
	v.noGuestEntry(t)
	for i, c := range v.plan.Cells {
		head, err := c.Audit.Head(t.Context())
		accessOK(t, err)
		want := c.Head
		if i == 1 {
			want = p.Staged.CellHead
			ct := samlReceiptSnapshot(t, &Service{DB: c.DB})
			accessOK(t, store.CheckStagedSplitSAMLGuestCell(t.Context(), ct, v.bindings[i], SourceDirectory, p.Staged.Created))
		}
		if head != want {
			t.Fatal("unexpected cell effect")
		}
	}
}

func TestSplitSAMLGuestViewer(t *testing.T) {
	t.Parallel()
	v := newViewerFixture(t, nil)
	ctx := t.Context()
	p := &v.planViewer
	e := p.Staged.Expected
	paired, check := 0, p.Staged.Check
	p.Staged.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
		paired++
		return check(ctx, pt, ct, target, b)
	}
	d := v.decide(t, ctx)
	row := v.decisionRows(t, p.Receipt, 1)[0]
	detail := row.Detail
	if paired != 4 || d.Head.Seq != p.Receipt.Seq+1 || d.Head.Hash != row.Hash || d.Head.Rows != p.Receipt.Rows+1 ||
		row.Actor != "system" || row.Action != "directory.saml_guest_viewer_intent" || row.Outcome != "intended" ||
		row.ObjectType != "user" || row.ObjectID != e.Handoff.UserID || len(detail) != 7 || detail["tenantId"] != splitSecond ||
		detail["generation"] != float64(1) || detail["cellInstanceId"] != e.Handoff.Projection.CellInstanceID ||
		detail["receiptSeq"] != float64(p.Receipt.Seq) || detail["receiptHash"] != p.Receipt.Hash || detail["role"] != "viewer" ||
		detail["configVersion"] != float64(p.PendingFlow.ConfigVersion) {
		t.Fatal("wrong Viewer intent or audit detail outside allowlist")
	}
	for _, x := range []any{d, p} {
		data, err := json.Marshal(x)
		if err != nil || string(data) != "{}" {
			t.Fatal("operational pins serialized")
		}
	}
	pt := samlReceiptSnapshot(t, v.service)
	if failedSAMLExchange(ctx, pt, e.PendingFlow, e.IDPTenant) || cleanGuestHandoff(ctx, pt, e.Handoff.UserID, e.PendingFlow.ID, e.Before.Seq) {
		t.Fatal("original single-flow guard accepted second exchange")
	}
	if (SAMLGuestViewerDecision{Head: d.Head}).CheckTx(ctx, pt) != store.ErrConflict {
		t.Fatal("reconstructed decision")
	}
	copy := d
	accessOK(t, d.CheckTx(ctx, pt))
	if copy.CheckTx(ctx, pt) != store.ErrConflict || paired != 6 {
		t.Fatal("reusable decision or missed paired check")
	}
	v.refuse(t, ctx)
	checkedSAML{fed: v.fresh, flow: p.PendingFlow}.state(t, store.FlowExchanging, "")
	v.unchanged(t, 1)
}

func TestSplitSAMLGuestViewerConcurrent(t *testing.T) {
	t.Parallel()
	v := newViewerFixture(t, nil)
	ctx := t.Context()
	d := v.decide(t, ctx)
	start := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		tx := samlReceiptSnapshot(t, v.service)
		go func(copy SAMLGuestViewerDecision) {
			<-start
			results <- copy.CheckTx(ctx, tx)
		}(d)
	}
	close(start)
	first, second := <-results, <-results
	if !((first == nil && second == store.ErrConflict) || (second == nil && first == store.ErrConflict)) {
		t.Fatal("expected exactly one consumer")
	}
	v.unchanged(t, 1)
}

func TestSplitSAMLGuestViewerPending(t *testing.T) {
	t.Parallel()
	v := newViewerFixture(t, nil)
	ctx := t.Context()
	v.refuse(t, context.Background())
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	v.refuse(t, canceled)
	for name, change := range map[string]func(*viewerFixture){
		"old callback": func(x *viewerFixture) { x.callback = x.in },
		"old response": func(x *viewerFixture) { x.callback.SAMLResponse = x.in.SAMLResponse },
		"old cookie":   func(x *viewerFixture) { x.callback.Cookie = x.in.Cookie },
		"old state":    func(x *viewerFixture) { x.callback.State = x.in.State },
		"mixed":        func(x *viewerFixture) { x.callback.Code = "fixture" },
		"signature": func(x *viewerFixture) {
			raw, err := base64.StdEncoding.DecodeString(x.callback.SAMLResponse)
			accessOK(t, err)
			x.callback.SAMLResponse = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "Second fixture", "Different fixture", 1)))
			if x.callback.SAMLResponse == v.callback.SAMLResponse {
				t.Fatal("fixture unchanged")
			}
		},
		"prior pin":   func(x *viewerFixture) { x.planViewer.PendingFlow = x.flow },
		"pin id":      func(x *viewerFixture) { x.planViewer.PendingFlow.ID = store.NewID("sfl") },
		"pin state":   func(x *viewerFixture) { x.planViewer.PendingFlow.StateHash = x.flow.StateHash },
		"pin binding": func(x *viewerFixture) { x.planViewer.PendingFlow.BindingHash = x.flow.BindingHash },
		"pin claimed": func(x *viewerFixture) { x.planViewer.PendingFlow.State = store.FlowExchanging },
		"pin expiry": func(x *viewerFixture) {
			x.planViewer.PendingFlow.Expires = x.planViewer.PendingFlow.Expires.Add(time.Second)
		},
		"pin version":         func(x *viewerFixture) { x.planViewer.PendingFlow.ConfigVersion++ },
		"no receipt":          func(x *viewerFixture) { x.planViewer.Receipt = audit.Head{} },
		"wrong rows":          func(x *viewerFixture) { x.planViewer.Receipt.Rows++ },
		"handoff not receipt": func(x *viewerFixture) { x.planViewer.Receipt = x.planViewer.Staged.Expected.Handoff.PlatformHead },
		"pending work": func(x *viewerFixture) {
			x.planViewer.Staged.Plan.Pending = []SAMLCellGeneration{x.plan.Cells[0].SAMLCellGeneration}
		},
		"missing pair":    func(x *viewerFixture) { x.planViewer.Staged.Check = nil },
		"missing journal": func(x *viewerFixture) { x.planViewer.Staged.Plan.CheckJournal = nil },
		"journal lost":    func(x *viewerFixture) { x.planViewer.Staged.Plan.Cells[0].Audit = x.plan.Cells[1].Audit },
		"wrong role":      func(x *viewerFixture) { x.planViewer.Staged.Expected.Handoff.Projection.Role = "operator" },
	} {
		t.Run(name, func(t *testing.T) {
			x := *v
			x.planViewer.Staged = v.planViewer.Staged.clonePins()
			change(&x)
			x.refuse(t, ctx)
			checkedSAML{fed: v.fresh, flow: v.planViewer.PendingFlow}.state(t, store.FlowPending, "")
		})
	}
	v.unchanged(t, 0)
}

func TestSplitSAMLGuestViewerSigned(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*samldouble.Login, time.Time){
		"subject":               func(l *samldouble.Login, _ time.Time) { l.ObjectID = accessDirectory },
		"name":                  func(l *samldouble.Login, _ time.Time) { l.Name = "Changed" },
		"overage":               func(l *samldouble.Login, _ time.Time) { l.GroupsOverage = true },
		"missing":               func(l *samldouble.Login, _ time.Time) { l.Groups = nil },
		"other tenant":          func(l *samldouble.Login, _ time.Time) { l.Groups = []string{accessGroup} },
		"extra unmapped":        func(l *samldouble.Login, _ time.Time) { l.Roles = []string{"Fixture.Unmapped"} },
		"prior authentication":  func(l *samldouble.Login, now time.Time) { l.AuthnInstant = now.Add(-time.Millisecond) },
		"future authentication": func(l *samldouble.Login, now time.Time) { l.AuthnInstant = now.Add(2 * time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			v := newViewerFixture(t, change)
			v.refuse(t, t.Context())
			v.unchanged(t, 0)
		})
	}
}

func TestSplitSAMLGuestViewerState(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"original flow", "raw new flow", "third flow", "original head", "receipt hash", "cell head", "generation", "suspended", "mapping", "platform grant", "facts", "disabled row", "sibling", "later platform", "preclaimed", "expired"} {
		t.Run(mode, func(t *testing.T) {
			v := newViewerFixture(t, nil)
			ctx, q := t.Context(), v.service.DB.SQL()
			p := &v.planViewer
			e := &p.Staged.Expected
			later := audit.Event{Actor: "system", Action: "fixture.later"}
			var err error
			switch mode {
			case "original flow":
				_, err = q.ExecContext(ctx, `UPDATE sign_in_flows SET problem='other' WHERE id=?`, v.flow.ID)
			case "raw new flow":
				_, err = q.ExecContext(ctx, `UPDATE sign_in_flows SET result=CAST(result AS BLOB) WHERE id=?`, p.PendingFlow.ID)
			case "third flow":
				_, err = v.fresh.StartSignIn(ctx)
			case "original head":
				e.Handoff.PlatformHead.Hash = e.Before.Hash
			case "receipt hash":
				p.Receipt.Hash = e.Before.Hash
			case "cell head":
				p.Staged.CellHead.Hash = e.Before.Hash
			case "generation":
				_, err = q.ExecContext(ctx, `UPDATE tenants SET generation=generation+1 WHERE is_default=0`)
			case "suspended":
				_, err = q.ExecContext(ctx, `UPDATE tenants SET state='suspended' WHERE is_default=0`)
			case "mapping":
				_, err = q.ExecContext(ctx, `UPDATE tenant_role_mappings SET role='admin' WHERE target=?`, splitSecond)
			case "platform grant":
				_, err = q.ExecContext(ctx, `INSERT INTO tenant_role_mappings SELECT 'platform',NULL,source,kind,value,display_name,'admin',created_ms FROM tenant_role_mappings WHERE target=?`, splitSecond)
			case "facts":
				_, err = q.ExecContext(ctx, `UPDATE platform_verified_groups SET verified_ms=verified_ms-1 WHERE user_id=?`, e.Handoff.UserID)
			case "disabled row":
				_, err = v.plan.Cells[1].DB.SQL().ExecContext(ctx, `UPDATE users SET request_only=0`)
			case "sibling":
				err = v.plan.Cells[0].Audit.Append(ctx, later)
			case "later platform":
				err = v.service.Audit.Append(ctx, later)
			case "preclaimed":
				ok, claimErr := store.ClaimSignInFlow(ctx, q, p.PendingFlow.ID, v.clk.Now())
				if !ok || claimErr != nil {
					t.Fatal("fixture not claimed")
				}
			case "expired":
				v.clk.Advance(SignInFlowLifetime)
			}
			accessOK(t, err)
			v.refuse(t, ctx)
			if samlCount(t, q, `SELECT count(*) FROM audit_log WHERE action=?`, SAMLGuestViewerIntentAction) != 0 {
				t.Fatal("unexpected Viewer intent")
			}
			v.noGuestEntry(t)
		})
	}
}

func TestSplitSAMLGuestViewerCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"borrowed reader", "pair refusal", "journal", "during preflight", "observer error", "extra write", "gate at append", "reader after commit", "gate after commit", "pair after commit", "expired after commit"} {
		t.Run(mode, func(t *testing.T) {
			v := newViewerFixture(t, nil)
			ctx, q := t.Context(), v.service.DB.SQL()
			staged := &v.planViewer.Staged
			var reads, writes, pairs int
			open, check := staged.Plan.OpenPlatformReader, staged.Check
			staged.Plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				reads++
				if mode == "borrowed reader" {
					return v.service.DB, nil
				}
				if reads == 2 {
					if mode == "reader after commit" {
						return nil, context.Canceled
					}
					if mode == "gate after commit" {
						v.gateOpen = true
					}
				}
				return open(ctx)
			}
			staged.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
				if err := check(ctx, pt, ct, target, b); err != nil {
					return err
				}
				pairs++
				if pairs == 2 {
					switch mode {
					case "pair refusal":
						return context.Canceled
					case "journal":
						delete(v.journals, splitFirst)
					case "during preflight":
						_, err := v.fresh.StartSignIn(ctx)
						accessOK(t, err)
					}
				}
				if pairs == 4 {
					if mode == "pair after commit" {
						return context.Canceled
					}
					if mode == "expired after commit" {
						v.clk.Advance(SignInFlowLifetime)
					}
				}
				return nil
			}
			v.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
				if e.Action != SAMLGuestViewerIntentAction || reads != 1 || pairs != 2 {
					t.Fatal("unexpected audit or order")
				}
				writes++
				switch mode {
				case "observer error":
					return context.Canceled
				case "extra write":
					_, err := tx.ExecContext(ctx, `UPDATE users SET display_name='changed' WHERE id=?`, v.root.ID)
					return err
				case "gate at append":
					v.gateOpen = true
				}
				return nil
			})
			v.refuse(t, ctx)
			wantReads, wantWrites, durable := 1, 0, 0
			switch mode {
			case "observer error", "extra write", "gate at append":
				wantWrites = 1
			case "reader after commit", "gate after commit", "pair after commit", "expired after commit":
				wantReads, wantWrites, durable = 2, 1, 1
			}
			if reads != wantReads || writes != wantWrites || samlCount(t, q, `SELECT count(*) FROM users WHERE display_name='changed'`) != 0 {
				t.Fatalf("wrong transaction boundary: reads=%d writes=%d", reads, writes)
			}
			checkedSAML{fed: v.fresh, flow: v.planViewer.PendingFlow}.state(t, store.FlowExchanging, "")
			v.unchanged(t, durable)
		})
	}
}

func TestSplitSAMLGuestViewerConsume(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"head", "nil tx", "writer", "platform copy", "other scope", "lost scope", "expired", "gate", "stale facts", "stale audit", "settings drift", "lost cell", "lost pair"} {
		t.Run(mode, func(t *testing.T) {
			v := newViewerFixture(t, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			check := v.planViewer.Staged.Check
			lost := false
			v.planViewer.Staged.Check = func(c context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
				if lost {
					return store.ErrConflict
				}
				return check(c, pt, ct, target, b)
			}
			d := v.decide(t, ctx)
			copy := d
			pt := samlReceiptSnapshot(t, v.service)
			accessOK(t, audit.CheckSnapshot(ctx, pt, d.Head.Seq, d.Head.Hash))
			probe, tx := ctx, pt
			switch mode {
			case "head":
				copy.Head = v.planViewer.Receipt
			case "nil tx":
				tx = nil
			case "writer":
				var err error
				tx, err = v.service.DB.SQL().BeginTx(ctx, nil)
				accessOK(t, err)
				defer tx.Rollback()
			case "platform copy":
				tx = samlDBSnapshot(t, reconcileJournalCopy(t, v.splitSAMLFixture).DB)
			case "other scope":
				probe = t.Context()
			case "lost scope":
				cancel()
				probe = t.Context()
			case "expired":
				v.clk.Advance(SignInFlowLifetime)
			case "gate":
				v.gateOpen = true
			case "settings drift":
				_, err := v.service.DB.SQL().ExecContext(ctx, `UPDATE sign_in_settings SET updated_ms=updated_ms+1`)
				accessOK(t, err)
			case "stale facts":
				_, err := v.service.DB.SQL().ExecContext(ctx, `UPDATE platform_verified_groups SET verified_ms=verified_ms-1 WHERE user_id=?`, v.planViewer.Staged.Expected.Handoff.UserID)
				accessOK(t, err)
			case "stale audit":
				accessOK(t, v.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
			case "lost cell":
				accessOK(t, v.plan.Cells[1].Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
			case "lost pair":
				lost = true
			}
			if copy.CheckTx(probe, tx) != store.ErrConflict {
				t.Fatal("accepted unbound evidence")
			}
			v.gateOpen, lost = false, false
			if d.CheckTx(ctx, pt) != store.ErrConflict {
				t.Fatal("failure did not consume all copies")
			}
			if mode == "writer" {
				accessOK(t, tx.Rollback())
			}
			v.noGuestEntry(t)
		})
	}
}

func TestSplitSAMLGuestViewerReceipt(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"wrong actor", "extra detail", "wrong instance", "wrong generation", "wrong hash", "before marker", "same time", "control"} {
		t.Run(mode, func(t *testing.T) {
			p, staged := stagedGuest(t, 1, nil)
			h := staged.Expected.Handoff
			event := audit.Event{Actor: "system", Action: "directory.saml_guest_staged_receipt", ObjectType: "user", ObjectID: h.UserID, Outcome: "observed",
				Detail: map[string]any{"platformSeq": h.PlatformHead.Seq, "platformHash": h.PlatformHead.Hash, "tenantId": splitSecond, "generation": 1,
					"createdMs": store.Ms(staged.Created), "cellInstanceId": h.Projection.CellInstanceID, "cellSeq": staged.CellHead.Seq, "cellHash": staged.CellHead.Hash}}
			switch mode {
			case "wrong actor":
				event.Actor = "anonymous"
			case "extra detail":
				event.Detail["extra"] = true
			case "wrong instance":
				event.Detail["cellInstanceId"] = p.plan.Cells[0].CellInstanceID
			case "wrong generation":
				event.Detail["generation"] = 2
			case "wrong hash":
				event.Detail["platformHash"] = staged.Expected.Before.Hash
			case "before marker":
				p.clk.StepBack(time.Second + time.Millisecond)
			}
			accessOK(t, p.service.Audit.Append(t.Context(), event))
			receipt, err := p.service.Audit.Head(t.Context())
			accessOK(t, err)
			p.clk.Set(staged.Expected.Now)
			if mode == "same time" {
				p.clk.StepBack(time.Second)
			}
			v := newViewerExchange(t, p, staged, receipt, nil)
			if mode == "control" {
				v.decide(t, t.Context())
				v.unchanged(t, 1)
				return
			}
			v.refuse(t, t.Context())
			v.unchanged(t, 0)
		})
	}
}
