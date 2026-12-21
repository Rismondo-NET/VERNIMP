package app

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
)

func TestDirectoryBatchTwoCells(t *testing.T) {
	t.Parallel()
	testDirectoryBatch(t, "")
}

func testDirectoryBatch(t *testing.T, boundary string) {
	ctx := t.Context()
	s, opt := splitSiteWithDefault(t, 1, store.NewID("tenant"))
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
	defer func() { splitCheck(t, a.Close()) }()
	p := a.Platform
	id := a.InstanceID(ctx)
	u := store.User{ID: store.NewID("usr"), Username: "batch", Role: "viewer", IDPTenant: idfixture.UUID(21), IDPSubject: idfixture.UUID(22), Created: s.clk.Now()}
	splitCheck(t, store.CreateUser(ctx, p.DB.SQL(), u))
	children := map[string]*App{}
	for _, c := range a.splitCells {
		if !c.admission.closeIdle() {
			t.Fatal("cell busy")
		}
		children[string(c.ID)] = c
		splitCheck(t, store.CreateUser(ctx, c.DB.SQL(), u))
	}
	var work []authn.SAMLRevocationWork
	var bindings []store.SplitCellDirectoryBinding
	correlation := store.NewID("pair")
	splitCheck(t, p.DB.Tx(ctx, func(tx *sql.Tx) error {
		targets, err := authn.SAMLRevocationTargetsTx(ctx, tx, id, nil)
		if err != nil || len(targets) != 2 {
			return store.ErrConflict
		}
		if err := store.SetUserDisabled(ctx, tx, u.ID, true); err != nil {
			return err
		}
		for _, target := range targets {
			instance, _, err := store.GetInstance(ctx, children[target.TenantID].DB.SQL())
			if err != nil {
				return err
			}
			bindings = append(bindings, store.SplitCellDirectoryBinding{PlatformInstanceID: id, TenantID: target.TenantID, CellInstanceID: instance, UserID: u.ID, Source: authn.SourceDirectory, IDPTenant: u.IDPTenant, IDPSubject: u.IDPSubject, UserRole: u.Role})
			if err := p.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: authn.SAMLRevocationAction, ObjectType: "user", ObjectID: u.ID, Outcome: "intended", Detail: map[string]any{"tenantId": target.TenantID, "generation": target.Generation, "correlationId": correlation, "previousRole": "", "reason": "account_blocked"}}); err != nil {
				return err
			}
			h, err := splitSnapshotHead(ctx, tx)
			if err != nil {
				return err
			}
			work = append(work, authn.SAMLRevocationWork{Target: target, Intent: authn.SAMLRevocationIntent{SAMLCellGeneration: target.SAMLCellGeneration, UserID: u.ID, CorrelationID: correlation, Reason: authn.SAMLRevokeBlocked, Seq: h.Seq, Hash: h.Hash}})
		}
		return nil
	}))
	head, err := p.Audit.Head(ctx)
	splitCheck(t, err)
	var heads [2]audit.Head
	read := func(path string, fn func(*sql.Tx) error) error {
		db, err := store.OpenReadOnly(ctx, path)
		if err != nil {
			return err
		}
		return errors.Join(db.Tx(ctx, fn), db.Close())
	}
	check := func(mode string) error {
		return read(p.DB.Path(), func(pt *sql.Tx) error {
			cells := map[authn.SAMLCellGeneration]directorySnapshot{}
			var visit func(int) error
			visit = func(n int) error {
				if n == 2 {
					return checkDirectoryBatch(ctx, a.splitBase, id, s.clk, directorySnapshot{pt, head}, cells, work, bindings)
				}
				if mode == "missing" && n == 1 {
					return visit(2)
				}
				key := work[n].Intent.SAMLCellGeneration
				c := children[key.TenantID]
				if mode == "substitute" && n == 1 {
					c = children[work[0].Intent.TenantID]
				}
				return read(c.DB.Path(), func(tx *sql.Tx) error { cells[key] = directorySnapshot{tx, heads[n]}; return visit(n + 1) })
			}
			return visit(0)
		})
	}
	for n, w := range work {
		c := children[w.Intent.TenantID]
		b := bindings[n]
		b.UserRole = ""
		splitCheck(t, p.DB.Tx(ctx, func(pt *sql.Tx) error {
			return c.DB.Tx(ctx, func(ct *sql.Tx) error {
				_, err := a.revokeDirectoryCacheTx(ctx, pt, ct, w.Target, b, store.SplitCellDirectoryPresent, directoryOrder{head: head, intent: w.Intent})
				return err
			})
		}))
		heads[n], err = c.Approvals.Audit.Head(ctx)
		splitCheck(t, err)
	}
	if boundary == "cells" {
		exitDirectoryBatch(t, batchRestart{Base: a.splitBase, PlatformID: id, Head: head, Heads: heads, Work: work, Bindings: bindings, Now: s.clk.Now().UnixMilli()})
	}
	for n, w := range work {
		c := children[w.Intent.TenantID]
		splitCheck(t, p.DB.Tx(ctx, func(pt *sql.Tx) error {
			return read(c.DB.Path(), func(ct *sql.Tx) error { return a.recordDirectoryReceiptTx(ctx, pt, ct, w, bindings[n], head, heads[n]) })
		}))
		head, err = p.Audit.Head(ctx)
		splitCheck(t, err)
		if (boundary == "partial" && n == 0) || (boundary == "both" && n == 1) {
			exitDirectoryBatch(t, batchRestart{Base: a.splitBase, PlatformID: id, Head: head, Heads: heads, Work: work, Bindings: bindings, Now: s.clk.Now().UnixMilli()})
		}
		if n == 0 && !errors.Is(check("all"), store.ErrConflict) {
			t.Fatal("partial batch accepted")
		}
	}
	splitCheck(t, check("all"))
	for _, mode := range []string{"missing", "substitute"} {
		if !errors.Is(check(mode), store.ErrConflict) {
			t.Fatalf("accepted %s cell", mode)
		}
	}
	_, err = children[work[1].Intent.TenantID].DB.SQL().ExecContext(ctx, `UPDATE users SET disabled=0 WHERE id=?`, u.ID)
	splitCheck(t, err)
	if !errors.Is(check("all"), store.ErrConflict) {
		t.Fatal("second cell drift ignored")
	}
}
