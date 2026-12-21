package authn

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestSplitSAMLReceiptReadBinding(t *testing.T) {
	ctx := t.Context()
	f, earlier := newSAMLReceipt(t)
	id, h := f.prior.PlatformInstanceID, f.platform
	tx := samlReceiptSnapshot(t, f.s)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	requireReceiptConflict(t, nil, tx, id, h)
	requireReceiptConflict(t, cancelled, tx, id, h)
	requireReceiptConflict(t, ctx, nil, id, h)
	requireReceiptConflict(t, ctx, tx, store.NewID("inst"), h)
	for _, bad := range []audit.Head{
		{}, {Seq: h.Seq, Hash: h.Hash, Rows: h.Rows + 1}, {Seq: h.Seq, Hash: audit.GenesisHash, Rows: h.Rows},
		{Seq: h.Seq + 1, Hash: h.Hash, Rows: h.Rows + 1}, {Seq: earlier.Seq, Hash: earlier.Hash, Rows: int(earlier.Seq)},
	} {
		requireReceiptConflict(t, ctx, tx, id, bad)
	}
	accessOK(t, tx.Rollback())
	requireReceiptConflict(t, ctx, tx, id, h)
}

func TestSplitSAMLReceiptReadMode(t *testing.T) {
	ctx := t.Context()
	f, _ := newSAMLReceipt(t)
	for name, stmt := range map[string]string{
		"writable": `PRAGMA query_only=OFF`,
		"dirty":    `PRAGMA read_uncommitted=ON`,
		"checks":   `PRAGMA ignore_check_constraints=ON`,
		"deferred": `PRAGMA defer_foreign_keys=ON`,
		"shadow":   `PRAGMA query_only=OFF; CREATE TEMP TABLE audit_log AS SELECT * FROM main.audit_log; PRAGMA query_only=ON`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := samlReceiptSnapshot(t, f.s)
			_, err := tx.ExecContext(ctx, stmt)
			accessOK(t, err)
			requireReceiptConflict(t, ctx, tx, f.prior.PlatformInstanceID, f.platform)
		})
	}
	// A writer cannot stage a real receipt and then certify its own work
	// by switching query_only on before committing.
	writer, err := f.s.DB.SQL().BeginTx(ctx, nil)
	accessOK(t, err)
	defer writer.Rollback()
	accessOK(t, f.record(ctx, writer))
	staged := (samlReadFixture{tx: writer}).head(t)
	_, err = writer.ExecContext(ctx, `PRAGMA query_only=ON`)
	accessOK(t, err)
	requireReceiptConflict(t, ctx, writer, f.prior.PlatformInstanceID, staged)
	_, err = writer.ExecContext(ctx, `PRAGMA query_only=OFF`)
	accessOK(t, err)
	accessOK(t, writer.Rollback())
	got, err := ReadSAMLRevocationReceiptsTx(ctx, samlReceiptSnapshot(t, f.s), f.prior.PlatformInstanceID, f.platform)
	if err != nil || len(got) != 2 || got[0].Observed || got[1].Observed {
		t.Fatal("rolled back observation visible")
	}
}

func TestSplitSAMLReceiptReadHistory(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"actor", "object", "user", "outcome", "unknown", "duplicate", "instance drift", "platform instance",
		"intent hash", "platform head", "cell rows", "genesis", "cell instance", "platform", "correlation", "generation", "tenant", "reason",
		"wrong intent", "missing", "alias", "extra", "oversize", "nonblocked", "future"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f, earlier := newSAMLReceipt(t)
			accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error { return f.record(ctx, tx) }))
			prev, err := f.s.Audit.Head(ctx)
			accessOK(t, err)
			other := audit.Head{Seq: 5, Rows: 5, Hash: strings.Repeat("bc", 32)}
			e := samlReceiptEvent(earlier, f.prior.CellInstanceID, other)
			switch name {
			case "actor":
				e.Actor = "fixture"
			case "object":
				e.ObjectType = "tenant"
			case "user":
				e.ObjectID = store.NewID("usr")
			case "outcome":
				e.Outcome = "ok"
			case "unknown":
				e.Detail["platformSeq"] = prev.Seq
			case "duplicate":
				e = samlReceiptEvent(f.work.Intent, f.prior.CellInstanceID, other)
			case "instance drift":
				e.Detail["cellInstanceId"] = store.NewID("inst")
			case "platform instance":
				e.Detail["cellInstanceId"] = f.prior.PlatformInstanceID
			case "intent hash":
				e.Detail["cellHash"] = earlier.Hash
			case "platform head":
				e.Detail["cellHash"] = prev.Hash
			case "cell rows":
				e.Detail["cellRows"] = 4
			case "genesis":
				e.Detail["cellHash"] = audit.GenesisHash
			case "cell instance":
				e.Detail["cellInstanceId"] = "inst_invalid"
			case "platform":
				e.Detail["platformInstanceId"] = store.NewID("inst")
			case "correlation":
				e.Detail["correlationId"] = f.work.Intent.CorrelationID
			case "generation":
				e.Detail["generation"] = 2
			case "tenant":
				e.Detail["tenantId"] = splitSecond
			case "reason":
				e.Detail["reason"] = "incomplete"
			case "wrong intent":
				e.Detail["platformHash"] = f.work.Intent.Hash
			case "missing":
				delete(e.Detail, "platformHash")
			case "alias":
				e.Detail["CellSeq"] = other.Seq
			case "extra":
				e.Detail["extra"] = true
			case "oversize":
				e.Detail["extra"] = strings.Repeat("x", samlReceiptLimit)
			case "nonblocked":
				accessOK(t, f.s.DB.Tx(ctx, func(tx *sql.Tx) error {
					return f.s.samlRevocationIntentsTx(ctx, tx, f.prior.UserID, []samlAssignmentDelta{{Target: f.work.Target, Change: samlIncomplete}})
				}))
				_, items := samlReceiptWork(t, f.s, f.prior.PlatformInstanceID)
				e = samlReceiptEvent(items[2].Intent, f.prior.CellInstanceID, other)
			case "future":
				e.Detail["platformSeq"] = prev.Seq + 2
			}
			accessOK(t, f.s.Audit.Append(ctx, e))
			// End on an unrelated valid row. Never accept just the good prefix
			// or check a cell hash only against the final platform head.
			accessOK(t, f.s.Audit.Append(ctx, audit.Event{Actor: "system", Action: "fixture.end"}))
			h, _ := samlReceiptWork(t, f.s, f.prior.PlatformInstanceID)
			requireReceiptConflict(t, ctx, samlReceiptSnapshot(t, f.s), f.prior.PlatformInstanceID, h)
		})
	}
}
