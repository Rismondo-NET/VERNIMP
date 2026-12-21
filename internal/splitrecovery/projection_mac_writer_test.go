package splitrecovery

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func platformWriterTag(t *testing.T, tx *sql.Tx, v *vault.Vault, p Prepared) [32]byte {
	t.Helper()
	changes := func() int64 {
		var n int64
		projectionOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&n))
		return n
	}
	before := changes()
	got, err := PlatformWriterInventoryMAC(t.Context(), tx, v, p)
	if err != nil || got == ([32]byte{}) || changes() != before {
		t.Fatal("expected a read-only observation of the platform writer")
	}
	return got
}

func refusePlatformWriter(t *testing.T, ctx context.Context, tx *sql.Tx, v *vault.Vault, p Prepared) {
	t.Helper()
	want := errProjectionMAC
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if got, err := PlatformWriterInventoryMAC(ctx, tx, v, p); err != want || got != ([32]byte{}) {
		t.Fatal("expected writer refusal without a partial inventory MAC")
	}
}

func TestPlatformWriterInventoryMACSnapshot(t *testing.T) {
	db, v, p := projectionFixture(t)
	ctx := t.Context()
	reader := projectionReader(t, db)
	prior := inventoryTag(t, reader, v, p)
	writerDB, err := store.OpenExisting(ctx, db.Path())
	projectionOK(t, err)
	t.Cleanup(func() { _ = writerDB.Close() })
	writer := cellInventoryTx(t, writerDB.SQL())
	if got := platformWriterTag(t, writer, v, p); !hmac.Equal(prior[:], got[:]) {
		t.Fatal("the unchanged Q reader and writer disagree")
	}
	// Changes in the caller's uncommitted transaction must be visible here,
	// without being observable in the previously verified reader.
	cellInventoryExec(t, writer, `UPDATE main.users SET password_hash=lower(hex(randomblob(48))) WHERE username='second'`)
	changed := platformWriterTag(t, writer, v, p)
	if hmac.Equal(changed[:], prior[:]) || inventoryTag(t, reader, v, p) != prior {
		t.Fatal("missed writer-only verifier drift or lost the pinned reader")
	}
	projectionOK(t, writer.Rollback())
	if inventoryTag(t, projectionReader(t, db), v, p) != prior {
		t.Fatal("rollback did not restore the original Q")
	}
	// Committed drift after pinning the reader, still at the exact audit head Q.
	cellInventoryExec(t, db.SQL(), `UPDATE main.access_policy SET revision=revision+1`)
	fresh := inventoryTag(t, projectionReader(t, db), v, p)
	writer = cellInventoryTx(t, writerDB.SQL())
	got := platformWriterTag(t, writer, v, p)
	if !hmac.Equal(got[:], fresh[:]) || hmac.Equal(got[:], prior[:]) || inventoryTag(t, reader, v, p) != prior {
		t.Fatal("writer missed policy drift without an audit change")
	}
	projectionOK(t, writer.Rollback())
}

func TestPlatformWriterInventoryMACMode(t *testing.T) {
	db, v, p := projectionFixture(t)
	ctx := t.Context()
	reader := projectionReader(t, db)
	refusePlatformWriter(t, ctx, reader, v, p)
	want := inventoryTag(t, reader, v, p)
	writer := cellInventoryTx(t, db.SQL())
	refuseProjection(t, ctx, writer, v, p)
	if platformWriterTag(t, writer, v, p) != want {
		t.Fatal("unexpected initial writer inventory")
	}
	// Isolate query_only from foreign_keys on the same synthetic connection.
	cellInventoryExec(t, writer, `PRAGMA query_only=1`)
	refusePlatformWriter(t, ctx, writer, v, p)
	if inventoryTag(t, writer, v, p) != want {
		t.Fatal("writer check changed query_only")
	}
	cellInventoryExec(t, writer, `PRAGMA query_only=0`)
	refuseProjection(t, ctx, writer, v, p)
	if platformWriterTag(t, writer, v, p) != want {
		t.Fatal("reader check changed writer mode")
	}
	projectionOK(t, writer.Rollback())
	refusePlatformWriter(t, ctx, writer, v, p)

	// foreign_keys must already be enabled before beginning a finish writer.
	db.SQL().SetMaxOpenConns(1)
	cellInventoryExec(t, db.SQL(), `PRAGMA foreign_keys=0`)
	noFK := cellInventoryTx(t, db.SQL())
	var fk, queryOnly int
	projectionOK(t, noFK.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk))
	projectionOK(t, noFK.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&queryOnly))
	if fk != 0 || queryOnly != 0 {
		t.Fatal("invalid synthetic writer mode")
	}
	refusePlatformWriter(t, ctx, noFK, v, p)
	projectionOK(t, noFK.Rollback())
}

func TestPlatformWriterInventoryMACRejectsNonQ(t *testing.T) {
	db, v, p := projectionFixture(t)
	ctx := t.Context()
	for name, statement := range map[string]string{
		"active before audit": `UPDATE main.database_role SET preparing=0`,
		"wrong role":          `UPDATE main.database_role SET role='combined',preparing=0`,
		"temporary shadow":    `CREATE TEMP TABLE database_role(singleton INTEGER)`,
		"extra route":         `INSERT INTO main.tenant_routes SELECT 'agent_host',randomblob(32),id,1 FROM main.tenants`,
		"other envelope":      `UPDATE main.tenant_keys SET ciphertext=randomblob(60)`,
		"wrong storage class": `UPDATE main.users SET password_hash=CAST(password_hash AS BLOB)`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, statement)
			refusePlatformWriter(t, t.Context(), tx, v, p)
			projectionOK(t, tx.Rollback())
		})
	}
	writer := cellInventoryTx(t, db.SQL())
	refusePlatformWriter(t, ctx, nil, v, p)
	refusePlatformWriter(t, ctx, writer, nil, p)
	bad := p
	bad.PlatformHead.Rows++
	refusePlatformWriter(t, ctx, writer, v, bad)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refusePlatformWriter(t, cancelled, writer, v, p)
	_ = platformWriterTag(t, writer, v, p)
	log := audit.New(db, clock.NewFake(time.Unix(1700000001, 0)))
	projectionOK(t, log.AppendTx(ctx, writer, audit.Event{Actor: "system", Action: "fixture.later"}))
	refusePlatformWriter(t, ctx, writer, v, p)
	projectionOK(t, writer.Rollback())
}
