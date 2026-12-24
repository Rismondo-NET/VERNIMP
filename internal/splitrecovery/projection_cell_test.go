package splitrecovery

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Opaque synthetic plan identifier shared by the H and F events only.
const cellTestPlanDigest = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

// Transform the synthetic Combined fixture in an uncommitted writer. This is
// not a migration orchestrator: the approval and register are shape-only data.
func cellProjectionWriter(t *testing.T, db *store.DB, v *vault.Vault, p Prepared) (*sql.Tx, Prepared, audit.Event) {
	t.Helper()
	ctx, tx, i := t.Context(), cellInventoryTx(t, db.SQL()), p.Intent
	prepared, box, _ := redundantTestBoxes(t, v)
	p.CellEnvelopeSHA256 = prepared.CellEnvelopeSHA256
	key, err := v.Open(hex.EncodeToString([]byte(i.TenantID))+":1", "tenant-kek/v1", box)
	defer key.Zero()
	projectionOK(t, err)
	ring, err := vault.New(1, key.Reveal())
	projectionOK(t, err)
	defer ring.Zero()
	probe, err := store.FirstSecret(ctx, tx, keystore.PurposeKEKCheck)
	projectionOK(t, err)
	next, err := v.RewrapTo(ring, probe.ObjectID, probe.Purpose, probe.Sealed)
	projectionOK(t, err)
	_, err = tx.ExecContext(ctx, `UPDATE main.secrets SET wrapped_dek=?,ciphertext=?,key_version=1 WHERE id=?`, next.WrappedDEK, next.Ciphertext, probe.ID)
	projectionOK(t, err)
	cellInventoryExec(t, tx, `DELETE FROM sessions; DELETE FROM idempotent_answers;
		UPDATE users SET password_hash=''; DELETE FROM agent_console_address; DELETE FROM server_settings; DELETE FROM platform_updates`)
	_, err = tx.ExecContext(ctx, `UPDATE main.instance SET instance_id=? WHERE instance_id=?`, i.CellInstanceID, i.InstallationID)
	projectionOK(t, err)
	projectionOK(t, store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"},
		store.DatabaseRole{Role: "tenant", TenantID: i.TenantID, PlatformInstanceID: i.InstallationID}))
	projectionOK(t, store.CheckCellSecrets(ctx, tx, ring))
	return tx, p, audit.Event{Actor: "system:migration", Action: "migration.flipped", ObjectType: "split_attempt", ObjectID: i.AttemptID,
		Detail: map[string]any{"version": 1, "plan_sha256": cellTestPlanDigest, "backup_seq": p.CombinedHead.Seq, "backup_hash": p.CombinedHead.Hash}}
}

func cellProjectionFixture(t *testing.T) (*store.DB, *vault.Vault, Prepared, [32]byte) {
	t.Helper()
	db, v, p := combinedProjectionFixture(t)
	tx, p, event := cellProjectionWriter(t, db, v, p)
	log := audit.New(db, clock.NewFake(time.Unix(1700000001, 0)))
	projectionOK(t, log.AppendTx(t.Context(), tx, event))
	want := cellTag(t, tx, v, p)
	projectionOK(t, tx.Commit())
	return db, v, p, want
}

func cellTag(t *testing.T, tx *sql.Tx, v *vault.Vault, p Prepared) [32]byte {
	t.Helper()
	changes := func() int64 {
		var n int64
		projectionOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n))
		return n
	}
	before := changes()
	got, err := CellInventoryMAC(t.Context(), tx, v, p)
	if err != nil || got == ([32]byte{}) || changes() != before {
		t.Fatal("expected a read-only cell projection at F")
	}
	return got
}

func refuseCellTag(t *testing.T, ctx context.Context, tx *sql.Tx, v *vault.Vault, p Prepared) {
	t.Helper()
	want := errProjectionMAC
	if ctx != nil && ctx.Err() != nil {
		want = ctx.Err()
	}
	if got, err := CellInventoryMAC(ctx, tx, v, p); got != ([32]byte{}) || err != want {
		t.Fatal("expected neutral refusal without any cell projection")
	}
}

func TestCellInventoryMACReaderWriter(t *testing.T) {
	db, v, p, writer := cellProjectionFixture(t)
	ctx, reader := t.Context(), projectionReader(t, db)
	if got := cellTag(t, reader, v, p); !hmac.Equal(writer[:], got[:]) {
		t.Fatal("committed F reader did not match the writer")
	}
	refuseCombinedTag(t, ctx, reader, v, p)
	log := audit.New(db, clock.NewFake(time.Unix(1700000002, 0)))
	f, err := log.Head(ctx)
	projectionOK(t, err)
	if f.Seq != p.CombinedHead.Seq+1 {
		t.Fatal("unexpected fixture boundary")
	}
	const drift = `UPDATE main.access_policy SET requests_disabled=1-requests_disabled`
	tx := cellInventoryTx(t, db.SQL())
	cellInventoryExec(t, tx, drift)
	if cellTag(t, tx, v, p) == writer || cellTag(t, reader, v, p) != writer {
		t.Fatal("writer drift missed or reader lost its pinned view")
	}
	projectionOK(t, tx.Rollback())
	if cellTag(t, projectionReader(t, db), v, p) != writer {
		t.Fatal("unexpected drift after rollback")
	}
	cellInventoryExec(t, db.SQL(), drift)
	still, err := log.Head(ctx)
	projectionOK(t, err)
	fresh := cellTag(t, projectionReader(t, db), v, p)
	if still != f || fresh == writer || cellTag(t, reader, v, p) != writer {
		t.Fatal("missed committed access policy drift at unchanged F")
	}
	// Isolate the decision input being tested: all other synthetic bindings
	// stay fixed, including the head and both narrower projection MACs.
	w, e := testFlip(t), flipObservation(t, FinishActivation)
	w.CellInventoryMAC, e.Cell.CellInventoryMAC = writer, writer
	if DecideFlip(w, e) != FinishActivation {
		t.Fatal("matching full inventory rejected")
	}
	e.Cell.CellInventoryMAC = fresh
	if DecideFlip(w, e) != Blocked {
		t.Fatal("drifted access policy admitted for completion")
	}
}

func TestCellInventoryMACAuditBoundary(t *testing.T) {
	db, v, p := combinedProjectionFixture(t)
	ctx := t.Context()
	refuseCellTag(t, ctx, projectionReader(t, db), v, p)
	log := audit.New(db, clock.NewFake(time.Unix(1700000001, 0)))
	for name, change := range map[string]func(*audit.Event){
		"aborted":         func(e *audit.Event) { e.Action = "migration.aborted" },
		"actor":           func(e *audit.Event) { e.Actor = "other" },
		"attempt":         func(e *audit.Event) { e.ObjectID = store.NewID("split") },
		"outcome":         func(e *audit.Event) { e.Outcome = "failed" },
		"different plan":  func(e *audit.Event) { e.Detail["plan_sha256"] = strings.Repeat("e", 64) },
		"backup hash":     func(e *audit.Event) { e.Detail["backup_hash"] = strings.Repeat("a", 64) },
		"backup sequence": func(e *audit.Event) { e.Detail["backup_seq"] = p.CombinedHead.Seq - 1 },
		"extra detail":    func(e *audit.Event) { e.Detail["extra"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			tx, prepared, event := cellProjectionWriter(t, db, v, p)
			change(&event)
			projectionOK(t, log.AppendTx(ctx, tx, event))
			projectionOK(t, audit.CheckSnapshot(ctx, tx, p.CombinedHead.Seq, p.CombinedHead.Hash))
			refuseCellTag(t, ctx, tx, v, prepared)
			projectionOK(t, tx.Rollback())
		})
	}
	tx, prepared, event := cellProjectionWriter(t, db, v, p)
	refuseCellTag(t, ctx, tx, v, prepared) // tenant before F
	projectionOK(t, log.AppendTx(ctx, tx, event))
	cellTag(t, tx, v, prepared)
	projectionOK(t, log.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "fixture.suffix"}))
	projectionOK(t, audit.CheckSnapshot(ctx, tx, p.CombinedHead.Seq, p.CombinedHead.Hash))
	refuseCellTag(t, ctx, tx, v, prepared)
}
