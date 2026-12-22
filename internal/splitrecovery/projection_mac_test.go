package splitrecovery

import (
	"context"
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

// The new platform file starts with these tables and no others. A migration
// that adds a table or a column fails here, by name and with what is needed.
func TestPlatformInventoryMACSchema(t *testing.T) {
	db, _, _ := projectionFixture(t)
	tx := projectionReader(t, db)
	tables, directoryEmpty := preparingInventoryTables(true)
	described, empty := map[string]projectionTable{}, map[string]bool{}
	for _, table := range tables {
		if _, twice := described[table.name]; twice {
			t.Errorf("%s is described twice", table.name)
		}
		described[table.name] = table
	}
	for _, name := range strings.Fields(preparingEmpty) {
		if empty[name] {
			t.Errorf("%s is listed twice in preparingEmpty", name)
		}
		empty[name] = true
	}
	for _, table := range preparingTables() {
		if empty[table.name] {
			t.Errorf("%s is described and listed in preparingEmpty", table.name)
		}
	}
	for _, name := range directoryEmpty {
		if _, both := described[name]; both {
			t.Errorf("%s is described and required empty", name)
		}
	}
	for _, name := range schemaTables(t, tx) {
		if name == "sqlite_sequence" {
			continue
		}
		table, ok := described[name]
		if !ok {
			if !empty[name] {
				t.Errorf("%s is new: list it in preparingEmpty, or describe it in preparingTables if a migration seeds it", name)
			}
			delete(empty, name)
			continue
		}
		delete(empty, name)
		delete(described, name)
		// The platform file may require a value where the schema allows none.
		required := strings.NewReplacer("?", "")
		if want := schemaDescriptor(t, tx, name); required.Replace(table.fields) != required.Replace(want.fields) || table.order != strings.NewReplacer(`s."`, "", `"`, "").Replace(want.order) {
			t.Errorf("the platform descriptor of %s needs the columns\n%s", name, want.fields)
		}
	}
	for name := range described {
		t.Errorf("%s is described, but no migration creates it", name)
	}
	for name := range empty {
		t.Errorf("preparingEmpty names %s, which no migration creates", name)
	}
	h := sha256.New()
	for _, table := range preparingTables() {
		if !table.write(t.Context(), tx, h) {
			t.Errorf("the descriptor of %s is not accepted", table.name)
		}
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
