package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCellInventoryMACDrift(t *testing.T) {
	db, v, p, want := cellProjectionFixture(t)
	for _, tc := range []struct{ name, change string }{
		{"access revision", `UPDATE access_policy SET revision=revision+1`},
		{"grants", `UPDATE access_policy SET grants_disabled=1-grants_disabled`},
		{"adoption", `UPDATE access_policy SET adoption_disabled=1-adoption_disabled`},
		{"unassigned", `UPDATE access_policy SET unassigned_disabled=1-unassigned_disabled`},
		{"windows", `UPDATE access_policy SET windows_destinations_disabled=1-windows_destinations_disabled`},
		{"policy", `UPDATE policy SET auto_rollback=1-auto_rollback`},
		{"cell metadata", `UPDATE instance SET created_ms=created_ms+1`},
		{"approval", `UPDATE approvals SET reason='fixture'`},
		{"register tag", `UPDATE split_attempts SET phase_tag=randomblob(32)`},
		{"order", `UPDATE split_attempts SET order_body=randomblob(length(order_body))`},
		{"user", `UPDATE users SET display_name='fixture'||char(0)||'suffix'`},
		{"probe", `UPDATE secrets SET wrapped_dek=randomblob(length(wrapped_dek))`},
		{"tenant payload", `UPDATE discovery_ct_entries SET certificate=randomblob(length(certificate))`},
		{"empty to populated", `INSERT INTO host_pauses VALUES('fixture',10,'test')`},
		{"sequence only", `INSERT INTO sqlite_sequence(name,seq) VALUES('journal',17)`},
		{"field limit", `UPDATE discovery_ct_entries SET certificate=zeroblob(1048576)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, tc.change)
			if got := cellTag(t, tx, v, p); hmac.Equal(got[:], want[:]) {
				t.Fatal("cell inventory change at F went undetected")
			}
			projectionOK(t, tx.Rollback())
		})
	}
}

func TestCellInventoryMACRejects(t *testing.T) {
	db, v, p, _ := cellProjectionFixture(t)
	for _, tc := range []struct{ name, change string }{
		{"combined", `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`},
		{"platform", `UPDATE database_role SET role='platform',preparing=1,tenant_id=NULL,platform_instance_id=NULL`},
		{"unrelated installation", `UPDATE database_role SET platform_instance_id='other'`},
		{"unrelated tenant", `UPDATE database_role SET tenant_id='other'`},
		{"unrelated cell", `UPDATE instance SET instance_id='other'`},
		{"terminal", `UPDATE split_attempts SET phase='completed',revision=4`},
		{"F before staging", `UPDATE split_attempts SET changed_ms=changed_ms+1001`},
		{"different spender", `UPDATE approvals SET used_by='other'`},
		{"missing policy", `DELETE FROM access_policy`},
		{"disabled admin", `UPDATE users SET disabled=1`},
		{"remaining verifier", `UPDATE users SET password_hash=` + combinedTestVerifier},
		{"settings residue", `INSERT INTO server_settings(singleton) VALUES(1)`},
		{"platform residue", `INSERT INTO agent_console_address(singleton) VALUES(1)`},
		{"transient residue", `INSERT INTO idempotent_answers VALUES('a','b','c','d',200,'{}',1)`},
		{"wrong ring version", `UPDATE secrets SET key_version=2`},
		{"missing probe", `DELETE FROM secrets`},
		{"extra platform pair", `INSERT INTO secrets SELECT 'sec_'||lower(hex(randomblob(12))),'internal-ca','internal-ca-key',1,wrapped_dek,ciphertext,created_ms FROM secrets`},
		{"temporary table", `CREATE TEMP TABLE access_policy(singleton INTEGER)`},
		{"extra table", `CREATE TABLE unexpected(id INTEGER PRIMARY KEY)`},
		{"empty schema drift", `ALTER TABLE host_pauses ADD COLUMN missed TEXT`},
		{"wrong integer type", `UPDATE access_policy SET revision=1.5`},
		{"wrong text type", `UPDATE users SET display_name=zeroblob(1)`},
		{"oversized blob", `UPDATE discovery_ct_entries SET certificate=zeroblob(1048577)`},
		{"wrong audit counter", `UPDATE sqlite_sequence SET seq=seq+1 WHERE name='audit_log'`},
		{"duplicate counter", `INSERT INTO sqlite_sequence(name,seq) VALUES('journal',1),('journal',2)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, tc.change)
			refuseCellTag(t, t.Context(), tx, v, p)
			projectionOK(t, tx.Rollback())
		})
	}
}

// Independently select the key and replay the complete frozen table list.
// This catches accidental use of the Combined domain or a filtered stream.
func TestCellInventoryMACDomain(t *testing.T) {
	db, v, p, want := cellProjectionFixture(t)
	tx := projectionReader(t, db)
	header, err := json.Marshal(struct {
		Version  uint32
		Prepared Prepared
	}{v.CurrentVersion(), p})
	defer clear(header)
	projectionOK(t, err)
	key, err := v.MAC("offline combined to split flipped cell inventory stream key v1", header)
	defer clear(key)
	projectionOK(t, err)
	h := hmac.New(sha256.New, key)
	clear(key)
	tables := combinedTables()
	projectionNumber(h, int64(len(tables)))
	for _, table := range tables {
		if !combinedTable(t.Context(), tx, h, table) {
			t.Fatal("could not stream full cell inventory")
		}
	}
	if !hmac.Equal(h.Sum(nil), want[:]) {
		t.Fatal("wrong cell MAC domain, header or stream")
	}
}

func TestCellInventoryMACBindings(t *testing.T) {
	db, v, p, want := cellProjectionFixture(t)
	tx, ctx := projectionReader(t, db), t.Context()
	if cellMACPurpose == combinedMACPurpose || cellMACPurpose == platformMACPurpose ||
		cellTag(t, tx, intentVault(t, v.CurrentVersion()), p) == want {
		t.Fatal("inventory key domains not separated")
	}
	for _, change := range []func(*Prepared){
		func(p *Prepared) { p.Intent.ServerVersion = "0.1.35" },
		func(p *Prepared) { p.Intent.TenantName += " II" },
		func(p *Prepared) { p.PlatformHead.Hash = strings.Repeat("f", 64) },
		func(p *Prepared) { p.CellEnvelopeSHA256[0] ^= 1 },
	} {
		other := p
		change(&other)
		if cellTag(t, tx, v, other) == want {
			t.Fatal("missing external preparation binding")
		}
	}
	for _, change := range []func(*Prepared){
		func(p *Prepared) { p.Intent.AttemptID = store.NewID("split") },
		func(p *Prepared) { p.Intent.ApprovalID = store.NewID("apv") },
		func(p *Prepared) { p.Intent.AdminID = store.NewID("usr") },
		func(p *Prepared) { p.Intent.CellInstanceID = store.NewID("inst") },
		func(p *Prepared) { p.Intent.InstallationID = store.NewID("inst") },
		func(p *Prepared) { p.Intent.TenantID = store.NewID("tenant") },
		func(p *Prepared) { p.Intent.ChainHead.Hash = strings.Repeat("e", 64) },
		func(p *Prepared) { p.CombinedHead.Hash = strings.Repeat("f", 64) },
		func(p *Prepared) { p.CombinedHead.Rows-- },
		func(p *Prepared) { p.PlatformHead.Rows-- },
		func(p *Prepared) { p.CellEnvelopeSHA256 = [32]byte{} },
	} {
		other := p
		change(&other)
		refuseCellTag(t, ctx, tx, v, other)
	}
	refuseCellTag(t, ctx, tx, nil, p)
	refuseCellTag(t, ctx, nil, v, p)
	zero := intentVault(t, 3)
	zero.Zero()
	refuseCellTag(t, ctx, tx, zero, p)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuseCellTag(t, cancelled, tx, v, p)
	projectionOK(t, tx.Rollback())
	refuseCellTag(t, ctx, tx, v, p)
}
