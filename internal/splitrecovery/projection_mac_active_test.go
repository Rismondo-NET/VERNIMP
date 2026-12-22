package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"hash"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func activationEvent(p Prepared, f audit.Head) audit.Event {
	return audit.Event{Actor: "system:migration", Action: "platform.activated", ObjectType: "split_attempt", ObjectID: p.Intent.AttemptID,
		Detail: map[string]any{"version": 1, "plan_sha256": strings.Repeat("e", 64), "flip_seq": f.Seq, "flip_hash": f.Hash}}
}

// Only synthetic inventory rows, not usable credentials or a staged installation.
func activePlatformTx(t *testing.T, db *store.DB) *sql.Tx {
	t.Helper()
	tx := cellInventoryTx(t, db.SQL())
	projectionOK(t, store.SetDatabaseRole(t.Context(), tx, store.DatabaseRole{Role: "platform", Preparing: true}, store.DatabaseRole{Role: "platform"}))
	return tx
}

func appendActivation(t *testing.T, db *store.DB, tx *sql.Tx, event audit.Event) {
	t.Helper()
	log := audit.New(db, clock.NewFake(time.Unix(1700000001, 0)))
	projectionOK(t, log.AppendTx(t.Context(), tx, event))
}

func activeTag(t *testing.T, tx *sql.Tx, v *vault.Vault, p Prepared, f audit.Head) [32]byte {
	t.Helper()
	changes := func() int64 {
		var n int64
		projectionOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n))
		return n
	}
	before := changes()
	tag, err := ActivePlatformInventoryMAC(t.Context(), tx, v, p, f)
	if err != nil || tag == ([32]byte{}) || changes() != before {
		t.Fatal("expected a read-only observation at A")
	}
	return tag
}

func refuseActiveTag(t *testing.T, ctx context.Context, tx *sql.Tx, v *vault.Vault, p Prepared, f audit.Head) {
	t.Helper()
	want := errProjectionMAC
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if got, err := ActivePlatformInventoryMAC(ctx, tx, v, p, f); got != ([32]byte{}) || err != want {
		t.Fatal("expected neutral refusal without a partial active MAC")
	}
}

func TestActivePlatformInventoryMACReaderWriter(t *testing.T) {
	db, v, p := projectionFixture(t)
	ctx, f := t.Context(), testFlip(t).FlipHead
	old := projectionReader(t, db)
	q := inventoryTag(t, old, v, p)
	refuseActiveTag(t, ctx, old, v, p, f)
	writer, err := store.OpenExisting(ctx, db.Path())
	projectionOK(t, err)
	t.Cleanup(func() { _ = writer.Close() })
	tx := cellInventoryTx(t, writer.SQL())
	refuseActiveTag(t, ctx, tx, v, p, f)
	appendActivation(t, writer, tx, activationEvent(p, f))
	refuseActiveTag(t, ctx, tx, v, p, f) // still preparing, even with a valid A
	refusePlatformWriter(t, ctx, tx, v, p)
	projectionOK(t, tx.Rollback())

	tx = activePlatformTx(t, writer)
	refuseActiveTag(t, ctx, tx, v, p, f) // active flag without A
	appendActivation(t, writer, tx, activationEvent(p, f))
	want := activeTag(t, tx, v, p, f)
	refusePlatformWriter(t, ctx, tx, v, p)
	projectionOK(t, tx.Rollback())
	if inventoryTag(t, projectionReader(t, db), v, p) != q {
		t.Fatal("trial rollback changed Q")
	}

	tx = activePlatformTx(t, writer)
	appendActivation(t, writer, tx, activationEvent(p, f))
	before := activeTag(t, tx, v, p, f)
	projectionOK(t, tx.Commit())
	projectionOK(t, writer.Close())
	fresh := projectionReader(t, db)
	got := activeTag(t, fresh, v, p, f)
	if !hmac.Equal(before[:], got[:]) || got != want || got == q || inventoryTag(t, old, v, p) != q {
		t.Fatal("different A observations or lost the pinned Q snapshot")
	}
	refuseProjection(t, ctx, fresh, v, p)
	refuseActiveTag(t, ctx, old, v, p, f)
	cellInventoryExec(t, db.SQL(), `UPDATE main.access_policy SET revision=revision+1`)
	if activeTag(t, fresh, v, p, f) != got || activeTag(t, projectionReader(t, db), v, p, f) == got {
		t.Fatal("policy drift missed or old A snapshot changed")
	}
}

func TestActivePlatformInventoryMACDomain(t *testing.T) {
	db, v, p := projectionFixture(t)
	ctx, f := t.Context(), testFlip(t).FlipHead
	stream := func(purpose string, header any) hash.Hash {
		body, err := json.Marshal(header)
		defer clear(body)
		projectionOK(t, err)
		key, err := v.MAC(purpose, body)
		defer clear(key)
		projectionOK(t, err)
		return hmac.New(sha256.New, key)
	}
	reader := projectionReader(t, db)
	q := inventoryTag(t, reader, v, p)
	prior := stream("offline combined to split preparing platform inventory stream key v1", struct {
		Version  uint32
		Prepared Prepared
	}{v.CurrentVersion(), p})
	if !preparingInventory(ctx, reader, p, v.CurrentVersion(), false, prior) || !hmac.Equal(prior.Sum(nil), q[:]) {
		t.Fatal("changed Q domain or header")
	}
	writer := activePlatformTx(t, db)
	appendActivation(t, db, writer, activationEvent(p, f))
	got := activeTag(t, writer, v, p, f)
	h := stream("offline combined to split active platform inventory stream key v1", struct {
		Version  uint32
		Prepared Prepared
		FlipHead audit.Head
	}{v.CurrentVersion(), p, f})
	tables := combinedTables()
	projectionNumber(h, int64(len(tables)))
	for _, table := range tables {
		if !combinedTable(ctx, writer, h, table) {
			t.Fatal("unable to reconstruct full A inventory")
		}
	}
	if !hmac.Equal(h.Sum(nil), got[:]) {
		t.Fatal("wrong A domain, header or stream")
	}
	other := p
	other.Intent.ServerVersion += "-other"
	if activeTag(t, writer, v, other, f) == got || activeTag(t, writer, intentVault(t, v.CurrentVersion()), p, f) == got {
		t.Fatal("missing preparation or installation key binding")
	}
	projectionOK(t, writer.Rollback())
}
