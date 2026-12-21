package authn

import (
	"context"
	"database/sql"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

func samlReceiptSnapshot(t *testing.T, s *Service) *sql.Tx {
	t.Helper()
	return samlDBSnapshot(t, s.DB)
}

func samlDBSnapshot(t *testing.T, source *store.DB) *sql.Tx {
	t.Helper()
	db, err := store.OpenReadOnly(t.Context(), source.Path())
	accessOK(t, err)
	t.Cleanup(func() { _ = db.Close() })
	tx, err := db.SQL().BeginTx(t.Context(), nil)
	accessOK(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func requireReceiptConflict(t *testing.T, ctx context.Context, tx *sql.Tx, id string, h audit.Head) {
	t.Helper()
	if got, err := ReadSAMLRevocationReceiptsTx(ctx, tx, id, h); got != nil || err != store.ErrConflict {
		t.Fatal("expected neutral conflict without partial evidence")
	}
}

func TestSplitSAMLReceiptReadWriter(t *testing.T) {
	ctx := t.Context()
	p := prepareSplitSAML(t)
	second := p.activate(t)
	u := p.oldGuest(t)
	accessOK(t, store.SetUserDisabled(ctx, p.service.DB.SQL(), u.ID, true))
	c := p.checked(t, samldouble.Login{Groups: []string{accessGroup}})
	if code, _ := ProblemCode(c.run(t)); code != entraid.AccountDisabled {
		t.Fatal("missing synthetic blocked decision")
	}
	h, work := samlReceiptWork(t, p.service, p.platformID)
	if len(work) != 2 || work[0].Intent.CorrelationID != work[1].Intent.CorrelationID {
		t.Fatal("expected two sibling obligations")
	}
	stale := samlReceiptSnapshot(t, p.service)
	before, err := ReadSAMLRevocationReceiptsTx(ctx, stale, p.platformID, h)
	accessOK(t, err)
	want := []SAMLRevocationReceipt{{Work: work[0]}, {Work: work[1]}}
	if !slices.Equal(before, want) {
		t.Fatal("invented evidence before commit")
	}
	f := samlReceiptFixture{s: p.service, platform: h, work: work[1], prior: store.SplitCellDirectoryBinding{
		PlatformInstanceID: p.platformID, TenantID: splitSecond, CellInstanceID: store.NewID("inst"), UserID: u.ID,
		IDPTenant: u.IDPTenant, IDPSubject: u.IDPSubject, Source: SourceDirectory, UserRole: u.Role}}
	f.withdraw(t, second.DB, second.Audit)
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }))
	observed, err := f.s.Audit.Head(ctx)
	accessOK(t, err)
	requireReceiptConflict(t, ctx, stale, p.platformID, observed)
	accessOK(t, stale.Rollback())
	want[1] = SAMLRevocationReceipt{Work: work[1], Observed: true, Seq: observed.Seq, Hash: observed.Hash,
		CellInstanceID: f.prior.CellInstanceID, CellHead: f.cell}
	// A later row is neither the receipt nor completion. A different current
	// generation must never take ownership of the historical cell evidence.
	accessOK(t, f.s.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.completed"}))
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		return store.PublishTenantGeneration(ctx, tx, splitSecond, 1, 3, work[1].Target.SchemaVersion)
	}))
	want[1].Work.Target = SAMLRevocationTarget{SAMLCellGeneration: work[1].Intent.SAMLCellGeneration, State: SAMLTargetOtherGeneration}
	end, err := f.s.Audit.Head(ctx)
	accessOK(t, err)
	tx := samlReceiptSnapshot(t, f.s)
	requireReceiptConflict(t, ctx, tx, p.platformID, observed)
	for range 2 {
		got, err := ReadSAMLRevocationReceiptsTx(ctx, tx, p.platformID, end)
		accessOK(t, err)
		if !slices.Equal(got, want) || samlCount(t, tx, `SELECT total_changes()`) != 0 {
			t.Fatal("misbound historical receipt or changed snapshot")
		}
	}
	open, err := SAMLRevocationWorkTx(ctx, tx, p.platformID, end)
	accessOK(t, err)
	if !slices.Equal(open, []SAMLRevocationWork{want[0].Work, want[1].Work}) || samlCount(t, tx, `SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("read consumed an obligation or authorized login")
	}
}

func TestSplitSAMLReceiptReadOrder(t *testing.T) {
	ctx := t.Context()
	f, earlier := newSAMLReceipt(t)
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }))
	laterRow, err := f.s.Audit.Head(ctx)
	accessOK(t, err)
	// Receipts can arrive out of intent order. Use typed integers beyond
	// float64 precision on 64-bit platforms, including the low bit.
	rows := (int(1) << (strconv.IntSize - 2)) + 1
	other := audit.Head{Seq: int64(rows), Rows: rows, Hash: strings.Repeat("bc", 32)}
	accessOK(t, f.s.Audit.Append(ctx, samlReceiptEvent(earlier, f.prior.CellInstanceID, other)))
	earlierRow, err := f.s.Audit.Head(ctx)
	accessOK(t, err)
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
		return f.s.samlRevocationIntentsTx(ctx, tx, store.NewID("usr"), []samlAssignmentDelta{{Target: f.work.Target, Change: samlIncomplete}})
	}))
	h, work := samlReceiptWork(t, f.s, f.prior.PlatformInstanceID)
	if len(work) != 3 || work[0].Intent != earlier || work[1] != f.work || work[2].Intent.Reason != SAMLRevokeIncomplete {
		t.Fatal("missing separate intent batches")
	}
	got, err := ReadSAMLRevocationReceiptsTx(ctx, samlReceiptSnapshot(t, f.s), f.prior.PlatformInstanceID, h)
	accessOK(t, err)
	want := []SAMLRevocationReceipt{
		{Work: work[0], Observed: true, Seq: earlierRow.Seq, Hash: earlierRow.Hash, CellInstanceID: f.prior.CellInstanceID, CellHead: other},
		{Work: work[1], Observed: true, Seq: laterRow.Seq, Hash: laterRow.Hash, CellInstanceID: f.prior.CellInstanceID, CellHead: f.cell},
		{Work: work[2]},
	}
	if !slices.Equal(got, want) {
		t.Fatal("merged batches, rounded integers or returned receipt order")
	}
}

func TestSplitSAMLReceiptReadEmpty(t *testing.T) {
	ctx := t.Context()
	p := prepareSplitSAML(t)
	p.activate(t)
	accessOK(t, p.service.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.begin"}))
	h, err := p.service.Audit.Head(ctx)
	accessOK(t, err)
	got, err := ReadSAMLRevocationReceiptsTx(ctx, samlReceiptSnapshot(t, p.service), p.platformID, h)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatal("empty verified work set must be distinct from a conflict")
	}
}
