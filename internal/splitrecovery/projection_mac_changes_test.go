package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestPlatformInventoryMACChanges(t *testing.T) {
	db, v, p := projectionFixture(t)
	last := inventoryTag(t, projectionReader(t, db), v, p)
	for _, tc := range []struct{ name, change string }{
		{"grant time", `UPDATE tenant_members SET created_ms=created_ms+1 WHERE target='platform'`},
		{"identity", `UPDATE users SET disabled=1 WHERE username='second'`},
		{"retired", `INSERT INTO users(id,username,role,password_hash,disabled,retired,created_ms)
			VALUES('usr_aaaaaaaaaaaaaaaaaaaaaaaa','retired','viewer','',1,1,2)`},
		{"tenant time", `UPDATE tenants SET state_ms=state_ms+1`},
		{"key metadata", `UPDATE tenant_keys SET created_ms=created_ms+1`},
		{"probe", `UPDATE secrets SET ciphertext=randomblob(length(ciphertext)) WHERE purpose='kek-check'`},
		{"ca wrapped", `UPDATE secrets SET wrapped_dek=randomblob(60) WHERE purpose='internal-ca-key'`},
		{"console payload", `UPDATE secrets SET ciphertext=randomblob(length(ciphertext)) WHERE purpose='console-key'`},
		{"ca text", `UPDATE internal_ca SET cert_pem=cert_pem||char(10)`},
		{"console hosts", `UPDATE console_certificate SET hosts='[ ]'`},
		{"settings", `UPDATE server_settings SET saved='{"listen":1}'`},
		{"address", `UPDATE agent_console_address SET selected_url='ab',server_url='c'`},
		{"field boundaries", `UPDATE agent_console_address SET selected_url='a',server_url='bc'`},
		{"observed request", `UPDATE platform_updates SET observed_request='update_fixture'`},
		{"policy", `UPDATE platform_updates SET daily=0`},
		{"seed", `UPDATE access_policy SET revision=revision+1`},
		{"null to empty", `UPDATE setup_guide SET updated_by=''`},
		{"null to zero", `UPDATE setup_guide SET updated_ms=0`},
		{"signed integer", `UPDATE setup_guide SET updated_ms=-1`},
		{"max integer", `UPDATE setup_guide SET updated_ms=9223372036854775807`},
		{"embedded zero", `UPDATE setup_guide SET step='x'||char(0)||'a'`},
		{"suffix after zero", `UPDATE setup_guide SET step='x'||char(0)||'b'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cellInventoryExec(t, db.SQL(), tc.change)
			got := inventoryTag(t, projectionReader(t, db), v, p)
			if hmac.Equal(last[:], got[:]) {
				t.Fatal("changed typed inventory retained the previous MAC")
			}
			last = got
		})
	}
}

func TestPlatformInventoryMACRejectsDrift(t *testing.T) {
	for _, tc := range []struct{ name, change string }{
		{"active", `UPDATE database_role SET preparing=0`},
		{"combined", `UPDATE database_role SET role='combined',preparing=0`},
		{"tenant", `UPDATE database_role SET role='tenant',preparing=0,tenant_id=(SELECT id FROM tenants),
			platform_instance_id=(SELECT instance_id FROM instance)`},
		{"installation", `UPDATE instance SET instance_id='other'`},
		{"name case", `UPDATE tenants SET name=upper(name)`},
		{"not default", `UPDATE tenants SET is_default=0`},
		{"generation", `UPDATE tenants SET generation=2`},
		{"schema", `UPDATE tenants SET schema_version=1`},
		{"recovery", `UPDATE tenant_keys SET recovery_ms=created_ms`},
		{"different envelope", `UPDATE tenant_keys SET ciphertext=randomblob(60)`},
		{"extra grant", `INSERT INTO tenant_members SELECT id,'platform',NULL,'admin',1 FROM users WHERE username='second'`},
		{"missing grant", `DELETE FROM tenant_members WHERE target='platform'`},
		{"type alias", `UPDATE users SET password_hash=CAST(password_hash AS BLOB)`},
		{"fractional", `UPDATE users SET created_ms=0.5`},
		{"oversized verifier", `UPDATE users SET password_hash=CAST(zeroblob(1048577) AS TEXT)`},
		{"oversized payload", `UPDATE secrets SET ciphertext=zeroblob(1048577) WHERE purpose='console-key'`},
		{"missing probe", `DELETE FROM secrets WHERE purpose='kek-check'`},
		{"crossed pair", `UPDATE internal_ca SET key_secret_id=(SELECT key_secret_id FROM console_certificate)`},
		{"missing settings", `DELETE FROM server_settings`},
		{"missing address", `DELETE FROM agent_console_address`},
		{"live update", `UPDATE platform_updates SET request_action='install'`},
		{"bootstrap", `INSERT INTO bootstrap(id,token_hash,expires_ms) VALUES(1,hex(randomblob(32)),1)`},
		{"route", `INSERT INTO tenant_routes SELECT 'agent_host',randomblob(32),id,1 FROM tenants`},
		{"claim", `INSERT INTO device_claims SELECT randomblob(32),id,1 FROM tenants`},
		{"backup", `INSERT INTO backup_sets VALUES('test','pending',1,NULL)`},
		{"extra table", `CREATE TABLE additional(x TEXT)`},
		{"extra column", `ALTER TABLE users ADD COLUMN additional TEXT`},
		{"missing empty table", `DROP TABLE device_claims`},
		{"view as empty", `DROP TABLE device_claims; CREATE VIEW device_claims AS SELECT 1 WHERE 0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, v, p := projectionFixture(t)
			cellInventoryExec(t, db.SQL(), tc.change)
			refuseProjection(t, t.Context(), projectionReader(t, db), v, p)
		})
	}
}

func TestPlatformInventoryMACInputs(t *testing.T) {
	db, v, p := projectionFixture(t)
	ctx := t.Context()
	tx := projectionReader(t, db)
	refuseProjection(t, ctx, nil, v, p)
	refuseProjection(t, ctx, tx, nil, p)
	zeroed := intentVault(t, 3)
	zeroed.Zero()
	refuseProjection(t, ctx, tx, zeroed, p)
	refuseProjection(t, ctx, tx, intentVault(t, 4), p)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuseProjection(t, cancelled, tx, v, p)
	for _, change := range []func(*Prepared){
		func(p *Prepared) { p.PlatformHead.Rows++ },
		func(p *Prepared) { p.PlatformHead.Hash = strings.Repeat("f", 64) },
		func(p *Prepared) { p.CombinedHead.Seq++ },
		func(p *Prepared) { p.Intent.AttemptID = "" },
		func(p *Prepared) { p.Intent.AdminID = store.NewID("usr") },
		func(p *Prepared) { p.Intent.TenantID = store.NewID("tenant") },
		func(p *Prepared) { p.CellEnvelopeSHA256[0] ^= 1 },
	} {
		other := p
		change(&other)
		refuseProjection(t, ctx, tx, v, other)
	}
	writer := cellInventoryTx(t, db.SQL())
	refuseProjection(t, ctx, writer, v, p)
	projectionOK(t, writer.Rollback())
	projectionOK(t, tx.Rollback())
	refuseProjection(t, ctx, tx, v, p)
	log := audit.New(db, clock.NewFake(time.Unix(1700000001, 0)))
	projectionOK(t, log.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
	refuseProjection(t, ctx, projectionReader(t, db), v, p)
}

func TestPlatformInventoryMACTempShadow(t *testing.T) {
	db, v, p := projectionFixture(t)
	tx := cellInventoryTx(t, db.SQL())
	cellInventoryExec(t, tx, `CREATE TEMP TABLE users(id TEXT); PRAGMA query_only=1`)
	var readOnly int
	projectionOK(t, tx.QueryRowContext(t.Context(), `PRAGMA query_only`).Scan(&readOnly))
	if readOnly != 1 {
		t.Fatal("expected a query-only fixture with a temporary table")
	}
	refuseProjection(t, t.Context(), tx, v, p)
	cellInventoryExec(t, tx, `PRAGMA query_only=0`)
	projectionOK(t, tx.Rollback())
	_ = inventoryTag(t, projectionReader(t, db), v, p)
}

func TestProjectionMACOrderingAndTypes(t *testing.T) {
	db := cellInventoryDB(t)
	cellInventoryExec(t, db.SQL(), `CREATE TABLE synthetic_inventory(id TEXT PRIMARY KEY, x TEXT, y BLOB);
		INSERT INTO synthetic_inventory VALUES ('a','',NULL),('Z',NULL,zeroblob(0))`)
	var key [32]byte
	defer clear(key[:])
	v := intentVault(t, 1)
	k, err := v.MAC("synthetic projection test", nil)
	projectionOK(t, err)
	copy(key[:], k)
	clear(k)
	tag := func(t *testing.T) [32]byte {
		t.Helper()
		h := hmac.New(sha256.New, key[:])
		table := projectionTable{"synthetic_inventory", "id:t x:t? y:b?", "id COLLATE BINARY", -1}
		if !table.write(t.Context(), projectionReader(t, db), h) {
			t.Fatal("rejected bounded typed stream")
		}
		var result [32]byte
		h.Sum(result[:0])
		return result
	}
	before := tag(t)
	cellInventoryExec(t, db.SQL(), `DELETE FROM synthetic_inventory;
		INSERT INTO synthetic_inventory VALUES ('Z',NULL,zeroblob(0)),('a','',NULL)`)
	if tag(t) != before {
		t.Fatal("rowid affected primary-key ordering")
	}
	cellInventoryExec(t, db.SQL(), `UPDATE synthetic_inventory SET x=NULL,y=zeroblob(0) WHERE id='a'`)
	if tag(t) == before {
		t.Fatal("confused empty TEXT, empty BLOB or NULL")
	}
	cellInventoryExec(t, db.SQL(), `UPDATE synthetic_inventory SET y=zeroblob(1048576) WHERE id='a'`)
	_ = tag(t)
}
