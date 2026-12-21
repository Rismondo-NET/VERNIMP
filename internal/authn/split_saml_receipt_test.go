package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

type samlReceiptFixture struct {
	s              *Service
	platform, cell audit.Head
	work           SAMLRevocationWork
	prior          store.SplitCellDirectoryBinding
	check          SAMLWithdrawalCheck
}

func (f samlReceiptFixture) record(ctx context.Context, tx *sql.Tx) error {
	return f.s.RecordSAMLRevocationReceiptTx(ctx, tx, f.platform, f.work, f.prior, f.cell, f.check)
}

func samlReceiptWork(t *testing.T, s *Service, platform string) (audit.Head, []SAMLRevocationWork) {
	t.Helper()
	ctx := t.Context()
	db, err := store.OpenReadOnly(ctx, s.DB.Path())
	accessOK(t, err)
	defer db.Close()
	head, err := audit.New(db, s.Clock).Head(ctx)
	accessOK(t, err)
	var items []SAMLRevocationWork
	accessOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		items, err = SAMLRevocationWorkTx(ctx, tx, platform, head)
		return err
	}))
	return head, items
}

// Real synthetic cell writer and fresh, read-only store and chain checks.
// This fixture has no approvals; the app supplies its own approval service.
func (f *samlReceiptFixture) withdraw(t *testing.T, db *store.DB, w *audit.Writer) {
	t.Helper()
	ctx, b, i := t.Context(), f.prior, f.work.Intent
	accessOK(t, db.Tx(ctx, func(tx *sql.Tx) error {
		accessOK(t, store.CreateInstance(ctx, tx, b.CellInstanceID, f.s.Clock.Now()))
		accessOK(t, store.CreateUser(ctx, tx, store.User{ID: b.UserID, Username: "fixture", IDPTenant: b.IDPTenant,
			IDPSubject: b.IDPSubject, Role: b.UserRole, Created: f.s.Clock.Now()}))
		changed, err := store.DisableSplitCellDirectory(ctx, tx, b, SourceDirectory)
		if err != nil || !changed {
			t.Fatal("synthetic projection was not disabled")
		}
		return w.AppendTx(ctx, tx, audit.Event{Actor: "system:directory", Action: "directory.access_revoked", ObjectType: "user", ObjectID: i.UserID,
			Detail: map[string]any{"generation": i.Generation, "correlationId": i.CorrelationID, "platformSeq": i.Seq, "platformHash": i.Hash,
				"disabled": true, "groups_removed": 0, "tokens_revoked": 0, "singles_revoked": 0, "standing_retained": 0}})
	}))
	head, err := w.Head(ctx)
	accessOK(t, err)
	f.cell = head
	f.check = func(ctx context.Context, target SAMLRevocationTarget, prior store.SplitCellDirectoryBinding, intent SAMLRevocationIntent, expected audit.Head) error {
		if target.TenantID != b.TenantID || target.Generation != 1 {
			return store.ErrConflict
		}
		reader, err := store.OpenReadOnly(ctx, db.Path())
		if err != nil {
			return err
		}
		defer reader.Close()
		return reader.Tx(ctx, func(tx *sql.Tx) error {
			if err := store.CheckSplitCellDirectoryWithdrawal(ctx, tx, prior, SourceDirectory); err != nil {
				return err
			}
			if samlCount(t, tx, `SELECT count(*) FROM approvals`) != 0 {
				return store.ErrConflict
			}
			return audit.CheckDirectoryWithdrawalTx(ctx, tx, expected, audit.DirectoryWithdrawalOrder{
				UserID: intent.UserID, CorrelationID: intent.CorrelationID, Generation: intent.Generation, PlatformSeq: intent.Seq, PlatformHash: intent.Hash})
		})
	}
}

func TestSplitSAMLReceiptWriter(t *testing.T) {
	ctx := audit.WithActingTeam(t.Context(), "fixture")
	p := prepareSplitSAML(t)
	second := p.activate(t)
	u := p.oldGuest(t)
	accessOK(t, store.SetUserDisabled(ctx, p.service.DB.SQL(), u.ID, true))
	c := p.checked(t, samldouble.Login{Groups: []string{accessGroup}})
	if code, _ := ProblemCode(c.run(t)); code != entraid.AccountDisabled {
		t.Fatal("missing blocked-account decision")
	}
	head, items := samlReceiptWork(t, p.service, p.platformID)
	if len(items) != 2 || items[0].Intent.CorrelationID != items[1].Intent.CorrelationID || items[1].Intent.Seq >= head.Seq {
		t.Fatal("expected two correlated intents followed by denial")
	}
	f := samlReceiptFixture{s: p.service, platform: head, work: items[1], prior: store.SplitCellDirectoryBinding{
		PlatformInstanceID: p.platformID, TenantID: splitSecond, CellInstanceID: store.NewID("inst"), UserID: u.ID,
		IDPTenant: u.IDPTenant, IDPSubject: u.IDPSubject, Source: SourceDirectory, UserRole: u.Role}}
	f.withdraw(t, second.DB, second.Audit)
	// Correctly shaped but unconfirmed evidence must not suffice.
	for _, change := range []func(*samlReceiptFixture){
		func(x *samlReceiptFixture) { x.prior.CellInstanceID = store.NewID("inst") },
		func(x *samlReceiptFixture) { x.cell.Hash = items[0].Intent.Hash },
		func(x *samlReceiptFixture) { x.cell.Seq++; x.cell.Rows++ },
		func(x *samlReceiptFixture) { x.prior.UserRole = "viewer" },
	} {
		x := f
		change(&x)
		x.refuse(t)
	}
	stop := errors.New("caller rollback")
	err := f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		accessOK(t, f.record(ctx, tx))
		if samlCount(t, tx, `SELECT count(*) FROM audit_log WHERE action=?`, SAMLRevocationReceiptAction) != 1 {
			t.Fatal("receipt not staged in caller transaction")
		}
		return stop
	})
	if err != stop {
		t.Fatal("missing caller rollback")
	}
	p.decisionRows(t, head, 0)
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }))
	row := p.decisionRows(t, head, 1)[0]
	i, d := f.work.Intent, row.Detail
	if row.Actor != "system" || row.Action != "directory.saml_revocation_receipt" || row.ObjectType != "user" || row.ObjectID != u.ID ||
		row.Outcome != "observed" || len(d) != 11 || d["reason"] != "account_blocked" || d["platformInstanceId"] != p.platformID ||
		d["platformSeq"] != float64(i.Seq) || d["platformHash"] != i.Hash || d["correlationId"] != i.CorrelationID ||
		d["tenantId"] != splitSecond || d["generation"] != float64(1) || d["cellInstanceId"] != f.prior.CellInstanceID ||
		d["cellHash"] != f.cell.Hash || d["cellSeq"] != float64(f.cell.Seq) || d["cellRows"] != float64(f.cell.Rows) {
		t.Fatal("receipt misbound or contains unrelated fields")
	}
	f.refuse(t) // old platform head
	next, again := samlReceiptWork(t, f.s, p.platformID)
	if next.Hash != row.Hash || !slices.Equal(again, items) || samlCount(t, f.s.DB.SQL(), `SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("receipt consumed work or granted a session")
	}
	f.platform = next
	f.refuse(t) // duplicate with a fresh platform head
	cellAfter, err := second.Audit.Head(ctx)
	accessOK(t, err)
	if cellAfter != f.cell {
		t.Fatal("cell history changed")
	}
	// A sibling under the same correlation is a separate obligation.
	first, _ := newService(t)
	accessOK(t, store.SetDatabaseRole(ctx, first.DB.SQL(), store.DatabaseRole{Role: "combined"},
		store.DatabaseRole{Role: "tenant", TenantID: splitFirst, PlatformInstanceID: p.platformID}))
	f.work = items[0]
	f.prior.TenantID, f.prior.CellInstanceID = splitFirst, store.NewID("inst")
	f.withdraw(t, first.DB, first.Audit)
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }))
	end, again := samlReceiptWork(t, f.s, p.platformID)
	if end.Seq != head.Seq+2 || !slices.Equal(again, items) {
		t.Fatal("sibling receipt changed work")
	}
	f.platform = end
	f.refuse(t)
}

func (f samlReceiptFixture) refuse(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	before, err := f.s.Audit.Head(ctx)
	accessOK(t, err)
	if f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }) != store.ErrConflict {
		t.Fatal("expected neutral conflict")
	}
	after, err := f.s.Audit.Head(ctx)
	accessOK(t, err)
	if before != after {
		t.Fatal("failed receipt changed committed chain")
	}
}
