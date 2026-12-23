package app

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

func TestDirectoryIntentBlocksRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	id := store.NewID("tenant")
	s, opt := splitSiteWithDefault(t, 1, id)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	e := audit.Event{Actor: "system", Action: "directory.saml_revocation", ObjectType: "user", ObjectID: store.NewID("usr"), Outcome: "intended", Detail: map[string]any{"tenantId": id, "generation": 1, "correlationId": store.NewID("pair"), "previousRole": "admin", "reason": "assignment_lost"}}
	splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error { return a.Platform.Audit.AppendTx(ctx, tx, e) }))
	platformID := a.InstanceID(ctx)
	head, err := a.Platform.Audit.Head(ctx)
	splitCheck(t, err)
	path := a.Platform.DB.Path()
	splitCheck(t, a.Close())
	inspect := func(tx *sql.Tx) error {
		items, err := authn.ReadSAMLRevocationIntentsTx(ctx, tx, platformID, head)
		if err != nil {
			return err
		}
		if len(items) != 1 || items[0].UserID != e.ObjectID || items[0].TenantID != id || items[0].Generation != 1 || items[0].Seq != head.Seq || items[0].Hash != head.Hash || items[0].PreviousRole != "admin" || items[0].Reason != "assignment_lost" {
			return errors.New("unexpected directory obligation")
		}
		return nil
	}
	for range 2 {
		started, err := New(ctx, s.cfg, opt)
		if started != nil {
			_ = started.Close()
			t.Fatal("pending directory work admitted")
		}
		if err == nil || err.Error() != "split platform unavailable" {
			t.Fatal("unexpected restart result")
		}
		reader, err := store.OpenReadOnly(ctx, path)
		splitCheck(t, err)
		splitCheck(t, errors.Join(reader.Tx(ctx, inspect), reader.Close()))
	}
}

func TestDirectoryDefaultGeneration(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	id := store.NewID("tenant")
	s, opt := splitSiteWithDefault(t, 1, id)
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() { splitCheck(t, a.Close()) }()
	child := a.splitCells[0]
	cellID, _, err := store.GetInstance(ctx, child.DB.SQL())
	splitCheck(t, err)
	b := store.SplitCellDirectoryBinding{PlatformInstanceID: a.InstanceID(ctx), CellInstanceID: cellID, TenantID: id, UserID: store.NewID("usr"), Source: authn.SourceDirectory, IDPTenant: idfixture.UUID(11), IDPSubject: idfixture.UUID(12)}
	splitCheck(t, store.CreateUser(ctx, a.Platform.DB.SQL(), store.User{ID: b.UserID, Username: "fixture", Role: "viewer", IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, Created: s.clk.Now()}))
	if !child.admission.closeIdle() {
		t.Fatal("default not idle")
	}
	defer child.admission.reopen()
	splitCheck(t, child.DB.Tx(ctx, func(c *sql.Tx) error {
		return a.Platform.DB.Tx(ctx, func(p *sql.Tx) error {
			targets, err := authn.SAMLRevocationTargetsTx(ctx, p, b.PlatformInstanceID, nil)
			if err != nil || len(targets) != 1 || !targets[0].Default {
				return errors.New("missing default")
			}
			_, err = a.revokeDirectoryCacheTx(ctx, p, c, targets[0], b, store.SplitCellDirectoryAbsent, directoryOrder{})
			return err
		})
	}))
}

func TestDirectoryCacheGeneration(t *testing.T) {
	if directoryReaderProcess(t) {
		t.Fatal("reader returned without supervisor acknowledgement")
	}
	t.Parallel()
	ctx := t.Context()
	s, opt := splitSite(t, 1)
	row := provisionRow(t, s)
	root, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	splitCheck(t, root.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CreateTenant(ctx, tx, row); err != nil {
			return err
		}
		return root.prepareTenant(ctx, tx, row)
	}))
	splitCheck(t, root.Close())
	a, err := New(ctx, s.cfg, opt)
	splitCheck(t, err)
	defer func() {
		if a != nil {
			splitCheck(t, a.Close())
		}
	}()
	row, err = store.GetTenant(ctx, a.Platform.DB.SQL(), row.ID)
	splitCheck(t, err)
	if len(a.splitCells) != 2 || string(a.splitCells[1].ID) != row.ID {
		t.Fatal("missing provisioned tenant")
	}
	child := a.splitCells[1]
	cellID, _, err := store.GetInstance(ctx, child.DB.SQL())
	splitCheck(t, err)
	b := store.SplitCellDirectoryBinding{PlatformInstanceID: a.InstanceID(ctx), CellInstanceID: cellID, TenantID: row.ID, UserID: store.NewID("usr"), Source: authn.SourceDirectory, IDPTenant: idfixture.UUID(11), IDPSubject: idfixture.UUID(12)}
	var selected, otherGeneration, missing authn.SAMLRevocationTarget
	pending := []authn.SAMLCellGeneration{
		{PlatformInstanceID: b.PlatformInstanceID, TenantID: row.ID, Generation: row.Generation + 1},
		{PlatformInstanceID: b.PlatformInstanceID, TenantID: store.NewID("tenant"), Generation: 1},
	}
	splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
		targets, err := authn.SAMLRevocationTargetsTx(ctx, tx, b.PlatformInstanceID, pending)
		if err != nil || len(targets) != 4 {
			return errors.New("incomplete reconciliation targets")
		}
		for _, item := range targets {
			switch item.SAMLCellGeneration {
			case pending[0]:
				otherGeneration = item
			case pending[1]:
				missing = item
			default:
				if item.TenantID == row.ID {
					selected = item
				}
			}
		}
		return nil
	}))
	if otherGeneration.State != authn.SAMLTargetOtherGeneration || missing.State != authn.SAMLTargetMissing || selected.State != authn.SAMLTargetActive {
		t.Fatal("unresolved obligation treated as active")
	}
	stop := errors.New("rollback cell step")
	var order directoryOrder
	state := store.SplitCellDirectoryAbsent
	attempt := func(target *App, expected authn.SAMLRevocationTarget, binding store.SplitCellDirectoryBinding, want int64) {
		t.Helper()
		err := target.DB.Tx(ctx, func(c *sql.Tx) error {
			return a.Platform.DB.Tx(ctx, func(p *sql.Tx) error {
				changes := func() int64 {
					var total int64
					splitCheck(t, c.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&total))
					return total
				}
				before := changes()
				n, err := a.revokeDirectoryCacheTx(ctx, p, c, expected, binding, state, order)
				if want < 0 {
					if err == nil || n != 0 || changes() != before {
						t.Fatal("mismatched binding accepted")
					}
				} else if err != nil || n != want {
					t.Fatalf("cell step: count=%d, err=%v", n, err)
				}
				return stop
			})
		})
		if !errors.Is(err, stop) {
			t.Fatal("missing rollback")
		}
	}
	if !child.admission.closeIdle() {
		t.Fatal("could not fence synthetic generation")
	}
	defer child.admission.reopen()
	attempt(child, selected, b, -1) // no matching platform account
	splitCheck(t, store.CreateUser(ctx, a.Platform.DB.SQL(), store.User{ID: b.UserID, Username: "fixture", Role: "operator", IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, Created: s.clk.Now()}))
	attempt(child, selected, b, 0)
	state = store.SplitCellDirectoryPresent
	attempt(child, selected, b, -1) // missing projection is not an empty cache
	state = store.SplitCellDirectoryUnknown
	attempt(child, selected, b, -1)
	state = store.SplitCellDirectoryAbsent
	q := child.DB.SQL()
	splitCheck(t, store.CreateUser(ctx, q, store.User{ID: b.UserID, Username: "fixture", Role: "viewer", IDPTenant: b.IDPTenant, IDPSubject: b.IDPSubject, Created: s.clk.Now()}))
	attempt(child, selected, b, -1) // present, even with an empty cache
	mismatch := b
	mismatch.UserID = store.NewID("usr")
	attempt(child, selected, mismatch, -1) // subject still matches
	state = store.SplitCellDirectoryPresent
	mismatch = b
	mismatch.UserRole = "viewer"
	attempt(child, selected, mismatch, -1) // even a correct caller-supplied role is refused
	attempt(child, selected, b, 0)
	_, err = q.ExecContext(ctx, `INSERT INTO verified_team_groups VALUES(?,?,?)`, b.UserID, b.Source, idfixture.UUID(13))
	splitCheck(t, err)
	child.admission.reopen()
	attempt(child, selected, b, -1) // valid cached projection, but admissions open
	if !child.admission.closeIdle() {
		t.Fatal("could not fence synthetic generation again")
	}
	attempt(child, otherGeneration, b, -1)
	attempt(child, missing, b, -1)
	wrongPlatform := selected
	wrongPlatform.PlatformInstanceID = store.NewID("inst")
	attempt(child, wrongPlatform, b, -1)
	stale := selected
	stale.Generation++
	attempt(child, stale, b, -1)
	attempt(a.splitCells[0], selected, b, -1)
	other := b
	other.CellInstanceID = store.NewID("inst")
	attempt(child, selected, other, -1)
	attempt(child, selected, b, 1)
	attempt(child, selected, b, 1) // actual rollback preserved the cached group

	_, err = q.ExecContext(ctx, `INSERT INTO mcp_tokens(id,token_hash,name,user_id,created_by,created_ms,revoked_reason,global_role,team_grants)
		VALUES('fixture',randomblob(32),'fixture',?1,?1,4,'','viewer','[]')`, b.UserID)
	splitCheck(t, err)
	_, err = q.ExecContext(ctx, `UPDATE users SET role='admin' WHERE id=?`, b.UserID)
	splitCheck(t, err)
	apv := store.NewID("apv")
	_, err = q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms)
		VALUES(?, 'single_use','active','force_renew',?,?3,?3+60000)`, apv, b.UserID, store.Ms(s.clk.Now()))
	splitCheck(t, err)
	check := func(db store.Querier, disabled bool) {
		t.Helper()
		var ok bool
		splitCheck(t, db.QueryRowContext(ctx, `SELECT u.disabled=?1 AND (m.revoked_ms IS NOT NULL)=?1
			AND (a.state=CASE WHEN ?1 THEN 'revoked' ELSE 'active' END)
			AND (SELECT count(*) FROM main.verified_team_groups WHERE user_id=u.id)=1-?1
			AND (SELECT count(*) FROM main.audit_log WHERE action='directory.access_revoked' AND object_id=u.id)=?1
			AND (SELECT count(*) FROM main.audit_log WHERE action='approval.revoked' AND object_id=a.id)=?1
			FROM main.users u JOIN main.mcp_tokens m ON m.user_id=u.id JOIN main.approvals a ON a.created_by=u.id
			WHERE u.id=?2 AND a.id=?3 AND m.id='fixture'`, disabled, b.UserID, apv).Scan(&ok))
		if !ok {
			t.Fatal("inconsistent account, grants or journal")
		}
	}
	// A reconciliation request is not authority to disable a migrated user.
	// Even a cached admin with live grants must not be changed by this path.
	order = directoryOrder{intent: authn.SAMLRevocationIntent{
		SAMLCellGeneration: selected.SAMLCellGeneration, UserID: b.UserID,
		CorrelationID: store.NewID("pair"), Reason: authn.SAMLRevokeReconcile,
	}}
	attempt(child, selected, b, -1)
	check(q, false)
	order = directoryOrder{}
	for _, disabled := range []bool{false, true} {
		if disabled {
			correlation := store.NewID("pair")
			splitCheck(t, a.Platform.DB.Tx(ctx, func(tx *sql.Tx) error {
				if err := store.SetUserDisabled(ctx, tx, b.UserID, true); err != nil {
					return err
				}
				return a.Platform.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: authn.SAMLRevocationAction, ObjectType: "user", ObjectID: b.UserID, Outcome: "intended", Detail: map[string]any{"tenantId": row.ID, "generation": row.Generation, "correlationId": correlation, "previousRole": "", "reason": "account_blocked"}})
			}))
			attempt(child, selected, b, -1)
			h, err := a.Platform.Audit.Head(ctx)
			splitCheck(t, err)
			pin := directoryOrder{head: h, intent: authn.SAMLRevocationIntent{SAMLCellGeneration: selected.SAMLCellGeneration, UserID: b.UserID, CorrelationID: correlation, Reason: authn.SAMLRevokeBlocked, Seq: h.Seq, Hash: h.Hash}}
			order = pin
			order.intent.Reason = authn.SAMLRevokeReconcile
			attempt(child, selected, b, -1)
			order = pin
			order.head.Seq--
			attempt(child, selected, b, -1)
			order = pin
			order.intent.CorrelationID = store.NewID("pair")
			attempt(child, selected, b, -1)
			order = pin
			order.intent.UserID = store.NewID("usr")
			attempt(child, selected, b, -1)
			order = pin
		}
		err = child.DB.Tx(ctx, func(c *sql.Tx) error {
			return a.Platform.DB.Tx(ctx, func(p *sql.Tx) error {
				n, err := a.revokeDirectoryCacheTx(ctx, p, c, selected, b, store.SplitCellDirectoryPresent, order)
				if err != nil || n != 1 {
					t.Fatal("group withdrawal failed")
				}
				var ok bool
				splitCheck(t, c.QueryRowContext(ctx, `SELECT CASE WHEN ? THEN revoked_ms=? AND revoked_reason='account'
					ELSE revoked_ms IS NULL AND revoked_reason='' END FROM mcp_tokens WHERE id='fixture'`, disabled, store.Ms(s.clk.Now())).Scan(&ok))
				if !ok {
					t.Fatal("MCP withdrawal did not match platform status")
				}
				return stop
			})
		})
		if !errors.Is(err, stop) {
			t.Fatal("missing combined rollback")
		}
		check(q, false)
	}
	late := errors.New("final audit refused")
	refuse := true
	child.Approvals.Audit.Observe(func(_ context.Context, tx *sql.Tx, e audit.Event, _ time.Time) error {
		if refuse && e.Action == "directory.access_revoked" {
			check(tx, true)
			return late
		}
		return nil
	})
	err = child.DB.Tx(ctx, func(c *sql.Tx) error {
		return a.Platform.DB.Tx(ctx, func(p *sql.Tx) error {
			n, err := a.revokeDirectoryCacheTx(ctx, p, c, selected, b, state, order)
			if n != 0 {
				t.Fatal("partial result on audit failure")
			}
			return err
		})
	})
	if !errors.Is(err, late) {
		t.Fatal("missed final audit failure")
	}
	check(q, false)
	refuse = false
	// Platform disablement was committed separately. Verify the cell commit
	// through a fresh transaction, then exercise a no-change reconciliation.
	var cellHead audit.Head
	for _, want := range []int64{1, 0} {
		splitCheck(t, child.DB.Tx(ctx, func(c *sql.Tx) error {
			return a.Platform.DB.Tx(ctx, func(p *sql.Tx) error {
				n, err := a.revokeDirectoryCacheTx(ctx, p, c, selected, b, state, order)
				if err != nil {
					return err
				}
				if n != want {
					return errors.New("unexpected group count")
				}
				head, err := splitSnapshotHead(ctx, c)
				if err != nil {
					return err
				}
				if want == 1 {
					cellHead = head
				} else if cellHead != head {
					return errors.New("reconciliation changed cell audit")
				}
				return nil
			})
		}))
		splitCheck(t, child.DB.Tx(ctx, func(c *sql.Tx) error { check(c, true); return nil }))
		reader, err := store.OpenReadOnly(ctx, child.DB.Path())
		splitCheck(t, err)
		prior := b
		prior.UserRole = "admin"
		splitCheck(t, errors.Join(reader.Tx(ctx, func(tx *sql.Tx) error {
			if !errors.Is(store.CheckSplitCellDirectoryAbsent(ctx, tx, b, authn.SourceDirectory), store.ErrConflict) {
				return errors.New("disabled projection reported absent")
			}
			wrong := order.intent
			wrong.CorrelationID = store.NewID("pair")
			if !errors.Is(child.checkDirectoryWithdrawalTx(ctx, tx, selected, prior, wrong, cellHead), store.ErrConflict) {
				return errors.New("different platform receipt accepted")
			}
			if child.checkDirectoryWithdrawalTx(ctx, tx, stale, prior, order.intent, cellHead) == nil {
				return errors.New("wrong generation accepted")
			}
			return child.checkDirectoryWithdrawalTx(ctx, tx, selected, prior, order.intent, cellHead)
		}), reader.Close()))
	}
	work := authn.SAMLRevocationWork{Intent: order.intent, Target: selected}
	record := func(head, expectedCell audit.Head, rollback bool) error {
		return a.Platform.DB.Tx(ctx, func(p *sql.Tx) error {
			r, err := store.OpenReadOnly(ctx, child.DB.Path())
			if err != nil {
				return err
			}
			bound := b
			bound.UserRole = "admin"
			err = errors.Join(r.Tx(ctx, func(c *sql.Tx) error {
				return a.recordDirectoryReceiptTx(ctx, p, c, work, bound, head, expectedCell)
			}), r.Close())
			if err == nil && rollback {
				return stop
			}
			return err
		})
	}
	wrongHead := cellHead
	wrongHead.Rows++
	if !errors.Is(record(order.head, wrongHead, true), store.ErrConflict) {
		t.Fatal("wrong cell evidence accepted")
	}
	if err := record(order.head, cellHead, true); !errors.Is(err, stop) {
		t.Fatalf("receipt trial: %v", err)
	}
	unchanged, err := a.Platform.Audit.Head(ctx)
	splitCheck(t, err)
	if unchanged != order.head {
		t.Fatal("receipt survived rollback")
	}
	splitCheck(t, record(order.head, cellHead, false))
	observed, err := a.Platform.Audit.Head(ctx)
	splitCheck(t, err)
	if observed.Seq != order.head.Seq+1 {
		t.Fatal("unexpected receipt suffix")
	}
	if !errors.Is(record(observed, cellHead, true), store.ErrConflict) {
		t.Fatal("duplicate receipt accepted")
	}
	platformPath, cellPath := a.Platform.DB.Path(), child.DB.Path()
	readReceipt := func() authn.SAMLRevocationReceipt {
		t.Helper()
		platformReader, err := store.OpenReadOnly(ctx, platformPath)
		splitCheck(t, err)
		var receipt authn.SAMLRevocationReceipt
		splitCheck(t, errors.Join(platformReader.Tx(ctx, func(p *sql.Tx) error {
			pending, err := authn.ReadSAMLRevocationReceiptsTx(ctx, p, b.PlatformInstanceID, observed)
			if err != nil || len(pending) != 1 {
				return errors.New("missing receipt history")
			}
			receipt = pending[0]
			if receipt != (authn.SAMLRevocationReceipt{Work: work, Observed: true, Seq: observed.Seq, Hash: observed.Hash, CellInstanceID: b.CellInstanceID, CellHead: cellHead}) {
				return errors.New("mismatched historical evidence")
			}
			return nil
		}), platformReader.Close()))
		return receipt
	}
	pin := directoryReaderInput{Platform: platformPath, Cell: cellPath, Head: observed, Receipt: readReceipt(), Prior: b, NowMS: s.clk.Now().UnixMilli()}
	pin.Prior.UserRole = "admin"
	pin.Current = cellHead
	pin.checkProcess(t, "consistent")
	splitCheck(t, child.DB.Tx(ctx, func(tx *sql.Tx) error {
		return child.Approvals.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "fixture.checked", ObjectType: "tenant", ObjectID: b.TenantID})
	}))
	pin.checkProcess(t, "cell conflict")
	pin.Current, err = child.Approvals.Audit.Head(ctx)
	splitCheck(t, err)
	if pin.Current.Seq != cellHead.Seq+1 {
		t.Fatal("missing independent cell suffix")
	}
	pin.checkProcess(t, "consistent")
	// A later live single must prevent confirmation even though the projection,
	// group cache and MCP grants still satisfy the store-only check.
	_, err = q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms)
		VALUES(?, 'single_use','active','force_renew',?,?3,?3+60000)`, store.NewID("apv"), b.UserID, store.Ms(s.clk.Now()))
	splitCheck(t, err)
	reader, err := store.OpenReadOnly(ctx, child.DB.Path())
	splitCheck(t, err)
	prior := b
	prior.UserRole = "admin"
	splitCheck(t, errors.Join(reader.Tx(ctx, func(tx *sql.Tx) error {
		if err := store.CheckSplitCellDirectoryWithdrawal(ctx, tx, prior, authn.SourceDirectory); err != nil {
			return err
		}
		if !errors.Is(child.checkDirectoryWithdrawalTx(ctx, tx, selected, prior, order.intent, pin.Current), store.ErrConflict) {
			return errors.New("live approval overlooked")
		}
		return nil
	}), reader.Close()))
	closeErr := a.Close()
	a = nil
	splitCheck(t, closeErr)
	started, err := New(ctx, s.cfg, opt)
	if started != nil {
		_ = started.Close()
		t.Fatal("observation lifted directory hold")
	}
	if err == nil || err.Error() != "split platform unavailable" {
		t.Fatal("unexpected restart result after observation")
	}
	pin.checkProcess(t, "approval conflict")
	stalePin := pin
	stalePin.Head = order.head
	stalePin.checkProcess(t, "history conflict")
	history := readReceipt()
	fresh, err := store.OpenReadOnly(ctx, cellPath)
	splitCheck(t, err)
	splitCheck(t, errors.Join(fresh.Tx(ctx, func(tx *sql.Tx) error {
		i := history.Work.Intent
		if err := audit.CheckDirectoryWithdrawalHistoryTx(ctx, tx, pin.Current, history.CellHead, audit.DirectoryWithdrawalOrder{UserID: i.UserID, CorrelationID: i.CorrelationID, Generation: i.Generation, PlatformSeq: i.Seq, PlatformHash: i.Hash}); err != nil {
			return err
		}
		if err := store.CheckSplitCellDirectoryWithdrawal(ctx, tx, prior, authn.SourceDirectory); err != nil {
			return err
		}
		verifier := approval.Service{Clock: s.clk}
		if !errors.Is(verifier.CheckDirectoryApprovalsTx(ctx, tx, i.UserID), store.ErrConflict) {
			return errors.New("historical receipt hid live approval after restart")
		}
		return nil
	}), fresh.Close()))
}
