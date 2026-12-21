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

// Independent App-side pins. Use the actual immediate writer, capture its tip
// before commit and verify it again on a different connection after commit.
func (v *viewerFixture) viewerCell(t *testing.T, ctx context.Context, d SAMLGuestViewerDecision, fault string) SAMLGuestViewerFinishPlan {
	t.Helper()
	staged, receipt := v.planViewer.Staged, v.planViewer.Receipt
	h, c := staged.Expected.Handoff, v.plan.Cells[1]
	b := v.bindings[1]
	b.UserRole = "viewer"
	proof := store.SplitSAMLGuestViewerProof{Created: staged.Created, Generation: c.Generation,
		PlatformSeq: h.PlatformHead.Seq, PlatformHash: h.PlatformHead.Hash, BeforeHash: h.CellHead.Hash,
		StagedSeq: staged.CellHead.Seq, StagedHash: staged.CellHead.Hash, ReceiptSeq: receipt.Seq, ReceiptHash: receipt.Hash, CheckSnapshot: audit.CheckSnapshot}
	e := audit.Event{Actor: "system", Action: "directory.saml_guest_viewer", ObjectType: "user", ObjectID: h.UserID, Outcome: "activated",
		Detail: map[string]any{"platformSeq": h.PlatformHead.Seq, "platformHash": h.PlatformHead.Hash, "tenantId": c.TenantID,
			"generation": c.Generation, "createdMs": store.Ms(staged.Created), "receiptSeq": receipt.Seq, "receiptHash": receipt.Hash}}
	v.clk.Advance(time.Second)
	var end audit.Head
	pt := samlReceiptSnapshot(t, v.service)
	err := c.DB.Tx(ctx, func(ct *sql.Tx) error {
		if err := d.CheckTx(ctx, pt); err != nil {
			return err
		}
		switch fault {
		case "before intent":
			v.clk.StepBack(2 * time.Second)
		case "before check":
			v.clk.StepBack(time.Millisecond)
		}
		var before int64
		if err := ct.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before); err != nil {
			return err
		}
		proof.Now = v.clk.Now()
		if err := store.ApplySplitSAMLGuestViewer(ctx, ct, b, SourceDirectory, proof); err != nil {
			return err
		}
		if err := c.Audit.AppendTx(audit.WithoutActingTeam(ctx), ct, e); err != nil {
			return err
		}
		if err := ct.QueryRowContext(ctx, `SELECT seq,hash,(SELECT count(*) FROM audit_log) FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&end.Seq, &end.Hash, &end.Rows); err != nil {
			return err
		}
		proof.Now = v.clk.Now()
		if err := store.CheckSplitSAMLGuestViewerWriter(ctx, ct, b, SourceDirectory, proof, end.Seq, end.Hash, before); err != nil {
			return err
		}
		if fault == "rollback" {
			return context.Canceled
		}
		return nil
	})
	if fault == "rollback" {
		if err != context.Canceled || end.Seq != staged.CellHead.Seq+1 {
			t.Fatal("expected rollback after writer check")
		}
		v.unchanged(t, 1)
	} else {
		accessOK(t, err)
		proof.Now = v.clk.Now()
		accessOK(t, store.CheckSplitSAMLGuestViewer(ctx, samlReceiptSnapshot(t, &Service{DB: c.DB}), b, SourceDirectory, proof, end.Seq, end.Hash))
	}
	v.clk.Advance(3 * time.Second)
	p := SAMLGuestViewerFinishPlan{CellHead: end, CheckJournal: v.plan.CheckJournal}
	p.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, got store.SplitCellDirectoryBinding) error {
		if target != h.Projection.Target {
			return staged.Check(ctx, pt, ct, target, got)
		}
		var clean bool
		if pt == ct || got != b || !samlReceiptReader(ctx, pt) || !samlReceiptReader(ctx, ct) ||
			audit.CheckSnapshot(ctx, pt, d.Head.Seq, d.Head.Hash) != nil ||
			ct.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM approvals)`).Scan(&clean) != nil || !clean {
			return store.ErrConflict
		}
		proof.Now = v.clk.Now()
		return store.CheckSplitSAMLGuestViewer(ctx, ct, got, SourceDirectory, proof, end.Seq, end.Hash)
	}
	return p
}

func refuseViewerFinish(t *testing.T, ctx context.Context, d SAMLGuestViewerDecision, p SAMLGuestViewerFinishPlan) {
	t.Helper()
	if head, err := d.Finish(ctx, p); err != store.ErrConflict || head != (audit.Head{}) {
		t.Fatal("expected neutral conflict without a confirmation")
	}
}

func (v *viewerFixture) noViewerLogin(t *testing.T) {
	t.Helper()
	checkedSAML{fed: v.fed, flow: v.flow}.state(t, store.FlowFailed, entraid.Internal)
	checkedSAML{fed: v.fresh, flow: v.planViewer.PendingFlow}.state(t, store.FlowExchanging, "")
	v.noGuestEntry(t)
}

func TestSplitSAMLGuestViewerFinish(t *testing.T) {
	t.Parallel()
	v := newViewerFixture(t, nil)
	ctx := audit.WithActingTeam(t.Context(), store.NewID("team"))
	d := v.decide(t, ctx)
	p := v.viewerCell(t, ctx, d, "")
	refuseViewerFinish(t, ctx, SAMLGuestViewerDecision{Head: d.Head}, p)
	if data, err := json.Marshal(p); err != nil || string(data) != "{}" {
		t.Fatal("operational evidence serialized")
	}
	visits, check := map[string]int{}, p.Check
	p.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
		visits[target.TenantID]++
		if samlCount(t, pt, `SELECT count(*) FROM audit_log WHERE action='directory.saml_guest_viewer_receipt'`) != visits[target.TenantID]-1 {
			t.Fatal("wrong pair boundary")
		}
		return check(ctx, pt, ct, target, b)
	}
	copy := d
	head, err := d.Finish(ctx, p)
	accessOK(t, err)
	refuseViewerFinish(t, ctx, copy, p)
	v.refuse(t, ctx)
	row := v.decisionRows(t, d.Head, 1)[0]
	h, receipt := v.planViewer.Staged.Expected.Handoff, v.planViewer.Receipt
	want := map[string]any{"tenantId": splitSecond, "generation": float64(1), "cellInstanceId": h.Projection.CellInstanceID,
		"receiptSeq": float64(receipt.Seq), "receiptHash": receipt.Hash, "role": "viewer", "configVersion": float64(v.planViewer.PendingFlow.ConfigVersion),
		"intentSeq": float64(d.Head.Seq), "intentHash": d.Head.Hash, "cellSeq": float64(p.CellHead.Seq), "cellHash": p.CellHead.Hash}
	if visits[splitFirst] != 2 || visits[splitSecond] != 2 || head.Seq != d.Head.Seq+1 || head.Rows != d.Head.Rows+1 || head.Hash != row.Hash ||
		row.Action != "directory.saml_guest_viewer_receipt" || row.Actor != "system" || row.ObjectType != "user" || row.ObjectID != h.UserID || row.Outcome != "observed" || !reflect.DeepEqual(row.Detail, want) {
		t.Fatal("incorrect receipt, unexpected detail or missing independent pair")
	}
	for i, c := range v.plan.Cells {
		got, err := c.Audit.Head(ctx)
		accessOK(t, err)
		if i == 0 && got != c.Head || i == 1 && got != p.CellHead {
			t.Fatal("finish changed cell")
		}
	}
	v.noViewerLogin(t)
	pt := samlReceiptSnapshot(t, v.service)
	if id, err := v.service.Audit.LoginTenant(ctx, pt, splitSecond, nil); id != "" || err != store.ErrConflict || v.readyCalls == 0 {
		t.Fatal("maintenance receipt substituted for ordinary admission")
	}
}

func TestSplitSAMLGuestViewerFinishCommit(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{
		"borrowed platform", "borrowed cell", "pair refused", "journal lost", "stale preflight", "writer cell lost",
		"observer error", "extra write", "gate at append", "observer cell drift", "reader after commit", "pair after commit",
		"gate after commit", "expired after commit", "cell after commit",
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			v := newViewerFixture(t, nil)
			staged := &v.planViewer.Staged
			openPlatform, openCell := staged.Plan.OpenPlatformReader, staged.Plan.Cells[1].OpenReader
			var reads, writes, pairs int
			var finishing bool
			staged.Plan.OpenPlatformReader = func(ctx context.Context) (*store.DB, error) {
				if finishing {
					reads++
					if mode == "borrowed platform" {
						return v.service.DB, nil
					}
					if reads == 2 {
						switch mode {
						case "reader after commit":
							return nil, context.Canceled
						case "gate after commit":
							v.gateOpen = true
						case "cell after commit":
							accessOK(t, v.plan.Cells[0].Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
						}
					}
				}
				return openPlatform(ctx)
			}
			staged.Plan.Cells[1].OpenReader = func(ctx context.Context) (*store.DB, error) {
				if finishing && mode == "borrowed cell" {
					return v.plan.Cells[1].DB, nil
				}
				if mode == "writer cell lost" && pairs == 2 {
					return nil, context.Canceled
				}
				return openCell(ctx)
			}
			d := v.decide(t, ctx)
			p := v.viewerCell(t, ctx, d, "")
			good := p
			p.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
				if err := good.Check(ctx, pt, ct, target, b); err != nil {
					return err
				}
				pairs++
				if pairs == 2 {
					switch mode {
					case "pair refused":
						return context.Canceled
					case "journal lost":
						delete(v.journals, splitFirst)
					case "stale preflight":
						_, err := v.fresh.StartSignIn(ctx)
						accessOK(t, err)
					}
				}
				if pairs == 4 {
					switch mode {
					case "pair after commit":
						return context.Canceled
					case "expired after commit":
						v.clk.Advance(SignInFlowLifetime)
					}
				}
				return nil
			}
			v.service.Audit.Observe(func(ctx context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
				if e.Action != SAMLGuestViewerReceiptAction || pairs != 2 || reads != 1 {
					t.Fatal("unexpected write order")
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
				case "observer cell drift":
					return v.plan.Cells[0].Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"})
				}
				return nil
			})
			finishing = true
			refuseViewerFinish(t, ctx, d, p)
			finishing = false
			refuseViewerFinish(t, ctx, d, good)
			wantReads, wantWrites, durable := 1, 0, 0
			switch mode {
			case "observer error", "extra write", "gate at append", "observer cell drift":
				wantWrites = 1
			case "reader after commit", "gate after commit", "cell after commit", "pair after commit", "expired after commit":
				wantReads, wantWrites, durable = 2, 1, 1
			}
			if reads != wantReads || writes != wantWrites || samlCount(t, v.service.DB.SQL(), `SELECT count(*) FROM users WHERE display_name='changed'`) != 0 {
				t.Fatalf("unexpected transaction boundary: reads=%d writes=%d", reads, writes)
			}
			v.decisionRows(t, d.Head, durable)
			got, err := v.plan.Cells[1].Audit.Head(ctx)
			accessOK(t, err)
			if got != p.CellHead {
				t.Fatal("confirmed effect changed on failure")
			}
			v.noViewerLogin(t)
		})
	}
}

func TestSplitSAMLGuestViewerFinishOrder(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"premature", "failed check", "during check", "during finish"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			v := newViewerFixture(t, nil)
			var d SAMLGuestViewerDecision
			staged := &v.planViewer.Staged
			p := SAMLGuestViewerFinishPlan{CellHead: staged.CellHead, Check: staged.Check, CheckJournal: staged.Plan.CheckJournal}
			p.CellHead.Seq++
			p.CellHead.Rows++
			p.CellHead.Hash = v.planViewer.Receipt.Hash
			probed := false
			p.CheckJournal = func(context.Context, SAMLRevocationTarget, *store.DB, *audit.Writer) error {
				probed = true
				return store.ErrConflict
			}
			check := staged.Check
			var raced bool
			race := func() {
				if raced {
					return
				}
				raced = true
				result := make(chan bool, 1)
				go func(copy SAMLGuestViewerDecision) {
					head, err := copy.Finish(ctx, p)
					result <- err == store.ErrConflict && head == (audit.Head{})
				}(d)
				if !<-result {
					t.Fatal("concurrent finish accepted")
				}
			}
			staged.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
				if mode == "during check" && d.Head.Seq > 0 {
					race()
				}
				return check(ctx, pt, ct, target, b)
			}
			d = v.decide(t, ctx)
			pt := samlReceiptSnapshot(t, v.service)
			count := 0
			switch mode {
			case "premature":
				refuseViewerFinish(t, ctx, d, p)
			case "failed check":
				if d.CheckTx(ctx, nil) != store.ErrConflict {
					t.Fatal("accepted missing platform transaction")
				}
			case "during check":
				if d.CheckTx(ctx, pt) != store.ErrConflict || !raced {
					t.Fatal("premature finish did not burn in-flight decision")
				}
			case "during finish":
				p = v.viewerCell(t, ctx, d, "")
				paired := p.Check
				p.Check = func(ctx context.Context, pt, ct *sql.Tx, target SAMLRevocationTarget, b store.SplitCellDirectoryBinding) error {
					race()
					return paired(ctx, pt, ct, target, b)
				}
				head, err := d.Finish(ctx, p)
				accessOK(t, err)
				if !raced || head.Seq != d.Head.Seq+1 {
					t.Fatal("missing single successful finish")
				}
				count = 1
			}
			refuseViewerFinish(t, ctx, d, p)
			if probed || d.CheckTx(ctx, pt) != store.ErrConflict {
				t.Fatal("invalid phase entered post-effect checks or allowed reuse")
			}
			v.decisionRows(t, d.Head, count)
			v.noViewerLogin(t)
		})
	}
}

func TestSplitSAMLGuestViewerFinishEvidence(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{
		"rollback", "before intent", "before check", "wrong scope", "canceled", "expired", "missing pair", "missing journal",
		"old pair", "old head", "wrong hash", "wrong rows", "wrong intent", "journal lost", "admission", "generation", "mapping",
		"settings", "facts", "terminal flow", "third flow", "later platform", "later cell", "sibling", "disabled",
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			v := newViewerFixture(t, nil)
			d := v.decide(t, ctx)
			good := v.viewerCell(t, ctx, d, mode)
			copy, p, scope := d, good, ctx
			staged := v.planViewer.Staged
			q := v.service.DB.SQL()
			later := audit.Event{Actor: "system", Action: "fixture.later"}
			var err error
			switch mode {
			case "wrong scope":
				scope = t.Context()
			case "canceled":
				cancel()
			case "expired":
				v.clk.Advance(SignInFlowLifetime)
			case "missing pair":
				p.Check = nil
			case "missing journal":
				p.CheckJournal = nil
			case "old pair":
				p.Check = staged.Check
			case "old head":
				p.CellHead = staged.CellHead
			case "wrong hash":
				p.CellHead.Hash = staged.Expected.Before.Hash
			case "wrong rows":
				p.CellHead.Rows++
			case "wrong intent":
				copy.Head = v.planViewer.Receipt
			case "journal lost":
				delete(v.journals, splitFirst)
			case "admission":
				v.gateOpen = true
			case "generation":
				_, err = q.ExecContext(ctx, `UPDATE tenants SET generation=generation+1 WHERE is_default=0`)
			case "mapping":
				_, err = q.ExecContext(ctx, `UPDATE tenant_role_mappings SET role='admin' WHERE target=?`, splitSecond)
			case "settings":
				_, err = q.ExecContext(ctx, `UPDATE sign_in_settings SET updated_ms=updated_ms+1`)
			case "facts":
				_, err = q.ExecContext(ctx, `UPDATE platform_verified_groups SET verified_ms=verified_ms-1 WHERE user_id=?`, staged.Expected.Handoff.UserID)
			case "terminal flow":
				err = store.FinishSignInFlow(ctx, q, v.planViewer.PendingFlow.ID, store.FlowFailed, entraid.Internal, time.Time{})
			case "third flow":
				_, err = v.fresh.StartSignIn(ctx)
			case "later platform":
				err = v.service.Audit.Append(ctx, later)
			case "later cell":
				err = v.plan.Cells[1].Audit.Append(ctx, later)
			case "sibling":
				err = v.plan.Cells[0].Audit.Append(ctx, later)
			case "disabled":
				_, err = v.plan.Cells[1].DB.SQL().ExecContext(ctx, `UPDATE users SET disabled=1 WHERE id=?`, staged.Expected.Handoff.UserID)
			}
			accessOK(t, err)
			// Do not let the independent App check mask a missing Authn check.
			if mode != "missing pair" && mode != "old pair" {
				p.Check = func(context.Context, *sql.Tx, *sql.Tx, SAMLRevocationTarget, store.SplitCellDirectoryBinding) error {
					return nil
				}
			}
			refuseViewerFinish(t, scope, copy, p)
			refuseViewerFinish(t, ctx, d, good)
			if samlCount(t, q, `SELECT count(*) FROM audit_log WHERE action=?`, SAMLGuestViewerReceiptAction) != 0 {
				t.Fatal("unexpected confirmation")
			}
			if mode == "terminal flow" {
				checkedSAML{fed: v.fresh, flow: v.planViewer.PendingFlow}.state(t, store.FlowFailed, entraid.Internal)
				v.noGuestEntry(t)
			} else {
				v.noViewerLogin(t)
			}
		})
	}
}
