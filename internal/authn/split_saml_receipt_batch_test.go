package authn

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/idfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/samldouble"
)

type samlBatchFixture struct {
	id       string
	head     audit.Head
	work     []SAMLRevocationWork
	bindings []store.SplitCellDirectoryBinding
}

func (b samlBatchFixture) refuse(t *testing.T, ctx context.Context, tx *sql.Tx) {
	t.Helper()
	if out, err := CheckSAMLRevocationBatchTx(ctx, tx, b.id, b.head, b.work, b.bindings); err != store.ErrConflict || out != nil {
		t.Fatal("expected neutral conflict without a partial batch")
	}
}

func (b samlBatchFixture) read(t *testing.T, tx *sql.Tx) []SAMLRevocationReceipt {
	t.Helper()
	got, err := CheckSAMLRevocationBatchTx(t.Context(), tx, b.id, b.head, b.work, b.bindings)
	accessOK(t, err)
	if len(got) != len(b.work) || samlCount(t, tx, `SELECT total_changes()`) != 0 {
		t.Fatal("wrong batch size or changed snapshot")
	}
	return got
}

func TestSplitSAMLReceiptBatchCells(t *testing.T) {
	ctx := t.Context()
	p := prepareSplitSAML(t)
	second := p.activate(t)
	first, _ := newService(t)
	accessOK(t, store.SetDatabaseRole(ctx, first.DB.SQL(), store.DatabaseRole{Role: "combined"},
		store.DatabaseRole{Role: "tenant", TenantID: splitFirst, PlatformInstanceID: p.platformID}))
	u := p.oldGuest(t)
	accessOK(t, store.SetUserDisabled(ctx, p.service.DB.SQL(), u.ID, true))
	c := p.checked(t, samldouble.Login{Groups: []string{accessGroup}})
	if code, _ := ProblemCode(c.run(t)); code != entraid.AccountDisabled {
		t.Fatal("expected blocked decision")
	}
	h, work := samlReceiptWork(t, p.service, p.platformID)
	if len(work) != 2 || work[0].Intent.TenantID != splitFirst || work[1].Intent.TenantID != splitSecond ||
		work[0].Intent.CorrelationID != work[1].Intent.CorrelationID {
		t.Fatal("missing correlated sibling intents")
	}
	b := samlBatchFixture{id: p.platformID, head: h, work: work}
	for n, role := range []string{"viewer", "operator"} {
		b.bindings = append(b.bindings, store.SplitCellDirectoryBinding{PlatformInstanceID: p.platformID, TenantID: work[n].Intent.TenantID,
			CellInstanceID: store.NewID("inst"), UserID: u.ID, Source: SourceDirectory, IDPTenant: u.IDPTenant, IDPSubject: u.IDPSubject, UserRole: role})
	}
	originalWork, originalBindings := slices.Clone(b.work), slices.Clone(b.bindings)
	want := make([]SAMLRevocationReceipt, 2)
	// Commit in reverse order; the input and result order are the original
	// intent order, not the order in which the cells were reachable.
	var partial *sql.Tx
	for _, n := range []int{1, 0} {
		f := samlReceiptFixture{s: p.service, platform: b.head, work: work[n], prior: b.bindings[n]}
		if n == 1 {
			f.withdraw(t, second.DB, second.Audit)
		} else {
			f.withdraw(t, first.DB, first.Audit)
		}
		accessOK(t, p.service.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }))
		var err error
		b.head, err = p.service.Audit.Head(ctx)
		accessOK(t, err)
		want[n] = SAMLRevocationReceipt{Work: work[n], Observed: true, Seq: b.head.Seq, Hash: b.head.Hash,
			CellInstanceID: f.prior.CellInstanceID, CellHead: f.cell}
		if n == 1 {
			partial = samlReceiptSnapshot(t, p.service)
			b.refuse(t, ctx, partial)
			one := b
			one.work, one.bindings = work[1:], b.bindings[1:]
			one.refuse(t, ctx, partial)
		}
	}
	b.refuse(t, ctx, partial)
	accessOK(t, partial.Rollback())
	tx := samlReceiptSnapshot(t, p.service)
	for range 2 {
		if got := b.read(t, tx); !slices.Equal(got, want) {
			t.Fatal("receipt evidence not in exact intent order")
		}
	}
	for _, swap := range []string{"bindings", "work", "both"} {
		x := b
		x.work, x.bindings = slices.Clone(work), slices.Clone(b.bindings)
		if swap != "bindings" {
			slices.Reverse(x.work)
		}
		if swap != "work" {
			slices.Reverse(x.bindings)
		}
		x.refuse(t, ctx, tx)
	}
	stillOpen, err := SAMLRevocationWorkTx(ctx, tx, b.id, b.head)
	accessOK(t, err)
	if !slices.Equal(stillOpen, originalWork) || !slices.Equal(b.work, originalWork) || !slices.Equal(b.bindings, originalBindings) ||
		samlCount(t, tx, `SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("batch modified work, bindings or access")
	}
}

// Synthetic historical receipts for separate correlations of one account.
// The independent input is captured before either receipt exists.
func newSAMLBatch(t *testing.T) (*Service, samlBatchFixture) {
	t.Helper()
	ctx := t.Context()
	f, earlier := newSAMLReceipt(t)
	b := samlBatchFixture{id: f.prior.PlatformInstanceID,
		work:     []SAMLRevocationWork{{Intent: earlier, Target: f.work.Target}, f.work},
		bindings: []store.SplitCellDirectoryBinding{f.prior, f.prior}}
	old := audit.Head{Seq: 2, Rows: 2, Hash: strings.Repeat("bc", 32)}
	accessOK(t, f.s.Audit.Append(ctx, samlReceiptEvent(earlier, f.prior.CellInstanceID, old)))
	var err error
	f.platform, err = f.s.Audit.Head(ctx)
	accessOK(t, err)
	accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }))
	b.head, err = f.s.Audit.Head(ctx)
	accessOK(t, err)
	return f.s, b
}

func TestSplitSAMLReceiptBatchAccounts(t *testing.T) {
	ctx := t.Context()
	s, b := newSAMLBatch(t)
	other := b.bindings[0]
	other.UserID, other.IDPSubject = store.NewID("usr"), idfixture.UUID(15)
	accessOK(t, s.DB.Tx(ctx, func(tx *sql.Tx) error {
		accessOK(t, store.CreateUser(ctx, tx, store.User{ID: other.UserID, Username: "other", IDPTenant: other.IDPTenant, IDPSubject: other.IDPSubject,
			Role: "operator", Disabled: true, Created: s.Clock.Now()}))
		return s.samlRevocationIntentsTx(ctx, tx, other.UserID, []samlAssignmentDelta{{Target: b.work[0].Target, Change: samlAccountBlocked}})
	}))
	_, work := samlReceiptWork(t, s, b.id)
	if len(work) != 3 || work[2].Intent.UserID != other.UserID {
		t.Fatal("missing third intent")
	}
	b.work, b.bindings = work, append(b.bindings, other)
	cell := audit.Head{Seq: 7, Rows: 7, Hash: strings.Repeat("cd", 32)}
	accessOK(t, s.Audit.Append(ctx, samlReceiptEvent(work[2].Intent, other.CellInstanceID, cell)))
	var err error
	b.head, err = s.Audit.Head(ctx)
	accessOK(t, err)
	tx := samlReceiptSnapshot(t, s)
	got := b.read(t, tx)
	for n, r := range got {
		if !r.Observed || r.Work != work[n] || r.CellInstanceID != other.CellInstanceID {
			t.Fatal("merged users or correlations sharing one generation")
		}
	}
	accessOK(t, tx.Rollback())
	// No audit advance: the account check must still see fresh state.
	accessOK(t, store.SetUserDisabled(ctx, s.DB.SQL(), other.UserID, false))
	b.refuse(t, ctx, samlReceiptSnapshot(t, s))
}
