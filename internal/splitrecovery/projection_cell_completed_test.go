package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type completedCellFixture struct {
	db *store.DB
	v  *vault.Vault
	w  FlipWitness
	a  audit.Head
}

// Only the cell has a real synthetic chain here. A and the external witness
// commitments are invented, and order/phase tags are opaque test bytes.
func atCellFlip(t *testing.T) completedCellFixture {
	t.Helper()
	ctx, w := t.Context(), testFlip(t)
	w.AdmittedMS = store.Ms(time.Unix(1700000000, 0))
	w.ChangedMS, w.FlipMS = w.AdmittedMS, w.AdmittedMS+1000
	w.Ref.Plan.PreviewMS, w.Ref.Plan.DeadlineMS = w.AdmittedMS, w.FlipMS+1
	db, v, p := combinedProjectionHistory(t, &w.Ref.Plan)
	digest, err := w.Ref.Plan.Digest()
	projectionOK(t, err)
	tx, p, event := cellProjectionWriter(t, db, v, p)
	w.Ref.Digest, w.Ref.Prepared = digest, p
	var body []byte
	projectionOK(t, tx.QueryRowContext(ctx, `SELECT order_body FROM main.split_attempts`).Scan(&body))
	w.Ref.OrderSHA256 = sha256.Sum256(body)
	clear(body)
	event.Detail["plan_sha256"] = digest
	log := audit.New(db, clock.NewFake(time.UnixMilli(w.FlipMS)))
	projectionOK(t, log.AppendTx(ctx, tx, event))
	w.CellInventoryMAC = cellTag(t, tx, v, p)
	projectionOK(t, tx.Commit())
	w.FlipHead, err = log.Head(ctx)
	projectionOK(t, err)
	if !w.valid() || !p.validBoundaries() {
		t.Fatal("invalid synthetic F witness")
	}
	return completedCellFixture{db, v, w, audit.Head{Seq: 3, Rows: 3, Hash: strings.Repeat("8", 64)}}
}

func (f completedCellFixture) finish(t *testing.T, at int64) *sql.Tx {
	t.Helper()
	ctx, tx := t.Context(), cellInventoryTx(t, f.db.SQL())
	i := f.w.Ref.Prepared.Intent
	terminal := store.SplitTerminal{
		AttemptID: i.AttemptID, InstallationID: i.InstallationID, ApprovalID: i.ApprovalID,
		Role:       store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID},
		InstanceID: i.CellInstanceID, To: "completed", AdmittedMS: f.w.AdmittedMS, PreviousMS: f.w.ChangedMS, NextMS: at,
	}
	var old, next []byte
	projectionOK(t, tx.QueryRowContext(ctx, `SELECT phase_tag,randomblob(32) FROM main.split_attempts`).Scan(&old, &next))
	defer clear(old)
	defer clear(next)
	projectionOK(t, store.FinishSplitPhase(ctx, tx, terminal, old, next))
	projectionOK(t, store.CheckSplitTerminal(ctx, tx, terminal, next))
	return tx
}

func (f completedCellFixture) event() audit.Event {
	return audit.Event{Actor: "system:migration", Action: "migration.completed", ObjectType: "split_attempt", ObjectID: f.w.Ref.Prepared.Intent.AttemptID,
		Detail: map[string]any{"version": 1, "plan_sha256": f.w.Ref.Digest, "platform_seq": f.a.Seq, "platform_hash": f.a.Hash,
			"flip_seq": f.w.FlipHead.Seq, "flip_hash": f.w.FlipHead.Hash}}
}

func (f completedCellFixture) appendAt(t *testing.T, tx *sql.Tx, at int64, e audit.Event) {
	t.Helper()
	log := audit.New(f.db, clock.NewFake(time.UnixMilli(at)))
	projectionOK(t, log.AppendTx(t.Context(), tx, e))
	projectionOK(t, audit.CheckSnapshot(t.Context(), tx, f.w.FlipHead.Seq, f.w.FlipHead.Hash))
}

func (f completedCellFixture) tag(t *testing.T, tx *sql.Tx) [32]byte {
	t.Helper()
	changes := func() int64 {
		var n int64
		projectionOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n))
		return n
	}
	before := changes()
	got, err := CompletedCellInventoryMAC(t.Context(), tx, f.v, f.w, f.a)
	if err != nil || got == ([32]byte{}) || changes() != before {
		t.Fatal("expected read-only inventory at C")
	}
	return got
}

func (f completedCellFixture) refuse(t *testing.T, ctx context.Context, tx *sql.Tx) {
	t.Helper()
	want := errProjectionMAC
	if ctx != nil && ctx.Err() != nil {
		want = ctx.Err()
	}
	if got, err := CompletedCellInventoryMAC(ctx, tx, f.v, f.w, f.a); got != ([32]byte{}) || err != want {
		t.Fatal("unexpected completed inventory or error")
	}
}

func (f completedCellFixture) commitC(t *testing.T) [32]byte {
	t.Helper()
	at := f.w.FlipMS + 1000 // Past the historical preview deadline.
	tx := f.finish(t, at)
	f.appendAt(t, tx, at, f.event())
	want := f.tag(t, tx)
	projectionOK(t, tx.Commit())
	return want
}

func TestCompletedCellInventoryMACReaderWriter(t *testing.T) {
	f := atCellFlip(t)
	ctx, p := t.Context(), f.w.Ref.Prepared
	pinnedF := projectionReader(t, f.db)
	if cellTag(t, pinnedF, f.v, p) != f.w.CellInventoryMAC {
		t.Fatal("changed F before completion")
	}
	f.refuse(t, ctx, pinnedF)
	tx := f.finish(t, f.w.FlipMS)
	f.refuse(t, ctx, tx) // Terminal register without C.
	f.appendAt(t, tx, f.w.FlipMS, f.event())
	f.tag(t, tx) // Equality with F is allowed.
	refuseCellTag(t, ctx, tx, f.v, p)
	projectionOK(t, tx.Rollback())
	if cellTag(t, projectionReader(t, f.db), f.v, p) != f.w.CellInventoryMAC {
		t.Fatal("rollback changed F")
	}
	want := f.commitC(t)
	pinnedC := projectionReader(t, f.db)
	if got := f.tag(t, pinnedC); !hmac.Equal(got[:], want[:]) || got == f.w.CellInventoryMAC {
		t.Fatal("C writer and fresh reader disagree or reused F")
	}
	f.refuse(t, ctx, pinnedF)
	refuseCellTag(t, ctx, pinnedC, f.v, p)
	refuseCombinedTag(t, ctx, pinnedC, f.v, p)
	log := audit.New(f.db, clock.NewFake(time.UnixMilli(f.w.FlipMS+2000)))
	before, err := log.Head(ctx)
	projectionOK(t, err)
	cellInventoryExec(t, f.db.SQL(), `UPDATE main.access_policy SET revision=revision+1`)
	after, err := log.Head(ctx)
	projectionOK(t, err)
	if before != after || f.tag(t, pinnedC) != want || f.tag(t, projectionReader(t, f.db)) == want {
		t.Fatal("missed drift without audit change or lost pinned C")
	}
	projectionOK(t, log.Append(ctx, audit.Event{Actor: "system", Action: "fixture.suffix"}))
	fresh := projectionReader(t, f.db)
	projectionOK(t, audit.CheckSnapshot(ctx, fresh, before.Seq, before.Hash))
	f.refuse(t, ctx, fresh)
}

func TestCompletedCellInventoryMACDomain(t *testing.T) {
	f := atCellFlip(t)
	want := f.commitC(t)
	tx := projectionReader(t, f.db)
	// Reconstruct the wire header and domain independently of the C encoder.
	header, err := json.Marshal(struct {
		Version uint32
		Witness FlipWitness
		Active  audit.Head
	}{f.v.CurrentVersion(), f.w, f.a})
	defer clear(header)
	projectionOK(t, err)
	key, err := f.v.MAC("offline combined to split completed cell inventory stream key v1", header)
	defer clear(key)
	projectionOK(t, err)
	h := hmac.New(sha256.New, key)
	clear(key)
	tables := combinedTables()
	projectionNumber(h, int64(len(tables)))
	for _, table := range tables {
		if !combinedTable(t.Context(), tx, h, table) {
			t.Fatal("incomplete C stream")
		}
	}
	if !hmac.Equal(h.Sum(nil), want[:]) {
		t.Fatal("wrong C header, purpose or logical inventory")
	}
	other := f
	other.w.CellInventoryMAC[0] ^= 1
	if other.tag(t, tx) == want {
		t.Fatal("F inventory not bound")
	}
	other = f
	other.v = intentVault(t, f.v.CurrentVersion())
	if other.tag(t, tx) == want {
		t.Fatal("foreign installation key produced same inventory")
	}
}
