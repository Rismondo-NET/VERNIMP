package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func projectionOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal("synthetic projection operation failed")
	}
}

func projectionFixture(t *testing.T) (*store.DB, *vault.Vault, Prepared) {
	t.Helper()
	ctx, db, v := t.Context(), cellInventoryDB(t), intentVault(t, 3)
	p, box, _ := redundantTestBoxes(t, v)
	i := p.Intent
	clk := clock.NewFake(time.Unix(1700000000, 0))
	keys := keystore.Keystore{Vault: v, Clock: clk}
	projectionOK(t, keys.CheckKEK(ctx, db))
	tx := cellInventoryTx(t, db.SQL())
	projectionOK(t, store.SetDatabaseRole(ctx, tx, store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
	projectionOK(t, store.CreateInstance(ctx, tx, i.InstallationID, clk.Now()))
	version, err := store.LatestSchemaVersion()
	projectionOK(t, err)
	projectionOK(t, store.CreateTenant(ctx, tx, store.Tenant{ID: i.TenantID, Name: i.TenantName, Default: true, SchemaVersion: version, Created: clk.Now()}))
	projectionOK(t, store.CreateTenantKey(ctx, tx, i.TenantID, 1, box, clk.Now()))
	for _, name := range []string{"second", "first"} {
		id, role := store.NewID("usr"), "viewer"
		if name == "first" {
			id, role = i.AdminID, "admin"
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO users(id,username,role,password_hash,created_ms)
			VALUES(?,?,?,lower(hex(randomblob(48))),1)`, id, name, role)
		projectionOK(t, err)
		projectionOK(t, store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: id, Role: role, Target: i.TenantID, Created: clk.Now()}))
	}
	projectionOK(t, store.CreateTenantMember(ctx, tx, store.TenantMember{UserID: i.AdminID, Role: "admin", Target: store.PlatformTarget, Created: clk.Now()}))
	put := func(object, purpose string) string {
		var data [32]byte
		defer clear(data[:])
		_, err := rand.Read(data[:])
		projectionOK(t, err)
		value := vault.NewSecret(data[:])
		defer value.Zero()
		id, err := keys.Put(ctx, tx, object, purpose, value)
		projectionOK(t, err)
		return id
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO internal_ca VALUES(1,'synthetic','ca',?,1,2,1)`, put("internal-ca", "internal-ca-key"))
	projectionOK(t, err)
	_, err = tx.ExecContext(ctx, `INSERT INTO console_certificate VALUES(1,'[]','synthetic',?,'1','console',1,2,1)`, put("console-certificate", "console-key"))
	projectionOK(t, err)
	log := audit.New(db, clk)
	projectionOK(t, log.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "platform.preparing", ObjectType: "instance", ObjectID: i.InstallationID}))
	projectionOK(t, log.AppendTx(ctx, tx, audit.Event{Actor: i.AdminID, Action: "access.prepared", ObjectType: "tenant", ObjectID: i.TenantID}))
	projectionOK(t, tx.Commit())
	p.PlatformHead, err = log.Head(ctx)
	projectionOK(t, err)
	return db, v, p
}

func projectionReader(t *testing.T, db *store.DB) *sql.Tx {
	t.Helper()
	reader, err := store.OpenReadOnly(t.Context(), db.Path())
	projectionOK(t, err)
	t.Cleanup(func() { _ = reader.Close() })
	return cellInventoryTx(t, reader.SQL())
}

func inventoryTag(t *testing.T, tx *sql.Tx, v *vault.Vault, p Prepared) [32]byte {
	t.Helper()
	tag, err := PlatformInventoryMAC(t.Context(), tx, v, p)
	if err != nil || tag == ([32]byte{}) {
		t.Fatal("expected a preparing inventory MAC")
	}
	return tag
}

func refuseProjection(t *testing.T, ctx context.Context, tx *sql.Tx, v *vault.Vault, p Prepared) {
	t.Helper()
	want := errProjectionMAC
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if got, err := PlatformInventoryMAC(ctx, tx, v, p); got != ([32]byte{}) || err != want {
		t.Fatal("expected neutral refusal without a partial MAC")
	}
}

func TestPlatformInventoryMACSchema(t *testing.T) {
	db, _, _ := projectionFixture(t)
	tx := projectionReader(t, db)
	seen := map[string]bool{"sqlite_sequence": true}
	var key [sha256.Size]byte
	defer clear(key[:])
	_, err := rand.Read(key[:])
	projectionOK(t, err)
	h := hmac.New(sha256.New, key[:])
	for _, table := range preparingTables() {
		if seen[table.name] || !table.write(t.Context(), tx, h) {
			t.Fatalf("invalid descriptor for %s", table.name)
		}
		seen[table.name] = true
	}
	for _, table := range strings.Fields(preparingEmpty) {
		if seen[table] {
			t.Fatalf("duplicate table %s", table)
		}
		seen[table] = true
	}
	rows, err := tx.QueryContext(t.Context(), `SELECT name FROM main.sqlite_schema WHERE type='table'`)
	projectionOK(t, err)
	defer rows.Close()
	for rows.Next() {
		var name string
		projectionOK(t, rows.Scan(&name))
		if !seen[name] {
			t.Fatalf("unclassified schema table %s", name)
		}
		delete(seen, name)
	}
	projectionOK(t, rows.Err())
	if len(seen) != 0 {
		t.Fatal("missing schema table")
	}
}

func TestPlatformInventoryMACSnapshot(t *testing.T) {
	db, v, p := projectionFixture(t)
	ctx := t.Context()
	tx := projectionReader(t, db)
	before := inventoryTag(t, tx, v, p)
	if before != inventoryTag(t, projectionReader(t, db), v, p) || before == inventoryTag(t, tx, intentVault(t, 3), p) {
		t.Fatal("MAC not stable or not installation keyed")
	}
	for _, change := range []func(*Prepared){
		func(p *Prepared) { p.Intent.AttemptID = store.NewID("split") },
		func(p *Prepared) { p.Intent.ApprovalID = store.NewID("apv") },
		func(p *Prepared) { p.CombinedHead.Hash = strings.Repeat("c", 64) },
		func(p *Prepared) { p.Intent.CellInstanceID = store.NewID("inst") },
	} {
		other := p
		change(&other)
		if inventoryTag(t, tx, v, other) == before {
			t.Fatal("preparation metadata was not bound")
		}
	}
	cellInventoryExec(t, db.SQL(), `UPDATE users SET password_hash=lower(hex(randomblob(48))) WHERE username='second'`)
	if before != inventoryTag(t, tx, v, p) || before == inventoryTag(t, projectionReader(t, db), v, p) {
		t.Fatal("lost pinned snapshot or missed a verifier replacement")
	}
	var changes int64
	projectionOK(t, tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&changes))
	if changes != 0 {
		t.Fatal("inventory wrote to caller snapshot")
	}
}
