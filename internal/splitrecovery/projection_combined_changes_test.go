package splitrecovery

import (
	"context"
	"crypto/hmac"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestCombinedProjectionMACDrift(t *testing.T) {
	db, v, p := combinedProjectionFixture(t)
	before := combinedTag(t, projectionReader(t, db), v, p)
	for _, tc := range []struct{ name, change string }{
		{"installation metadata", `UPDATE instance SET created_ms=created_ms+1`},
		{"approval", `UPDATE approvals SET reason='changed'`},
		{"phase time", `UPDATE split_attempts SET changed_ms=changed_ms+1`},
		{"phase tag", `UPDATE split_attempts SET phase_tag=randomblob(32)`},
		{"order", `UPDATE split_attempts SET order_body=randomblob(length(order_body))`},
		{"previous attempt", `INSERT INTO approvals(id,kind,state,created_by,created_ms,expires_ms)
			VALUES('apv_'||lower(hex(randomblob(12))),'single_use','used','fixture',1,2);
			INSERT INTO split_attempts SELECT 'split_'||lower(hex(randomblob(12))),instance_id,a.id,
			randomblob(48),randomblob(32),'aborted',randomblob(32),1,2,4 FROM instance,approvals a WHERE created_by='fixture'`},
		{"verifier", `UPDATE users SET password_hash=` + combinedTestVerifier},
		{"sealed bytes", `UPDATE secrets SET ciphertext=randomblob(length(ciphertext))`},
		{"temporary authority", `UPDATE sessions SET confirmed_ms=0`},
		{"transient removal", `DELETE FROM sessions`},
		{"answer", `UPDATE idempotent_answers SET response='x'||char(0)||'y' WHERE key='two'`},
		{"settings", `UPDATE server_settings SET revision=revision+1`},
		{"address", `UPDATE agent_console_address SET version=version+1`},
		{"policy", `UPDATE platform_updates SET observed_request='fixture'`},
		{"tenant blob", `UPDATE discovery_ct_entries SET certificate=randomblob(length(certificate))`},
		{"new tenant row", `INSERT INTO teams(id,name) VALUES('first','fixture')`},
		{"empty to populated", `INSERT INTO host_pauses VALUES('fixture',10,'test')`},
		{"without rowid", `INSERT INTO alerts(id,object_type,object_id,condition,state,message,opened_ms,updated_ms)
			VALUES('a','test','test','test','open','test',1,1);
			INSERT INTO alert_clearances SELECT id,'a',hex(randomblob(32)) FROM users`},
		{"counter only", `INSERT INTO sqlite_sequence(name,seq) VALUES('journal',17)`},
		{"exact field limit", `UPDATE discovery_ct_entries SET certificate=zeroblob(1048576)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, tc.change)
			got := combinedTag(t, tx, v, p)
			if hmac.Equal(before[:], got[:]) {
				t.Fatal("inventory drift at the same audit head retained the previous MAC")
			}
			projectionOK(t, tx.Rollback())
		})
	}
}

// The own window of a certificate on a system is part of the inventory.
func TestCombinedProjectionMACPlaceWindow(t *testing.T) {
	db, v, p := combinedProjectionFixture(t)
	tx := cellInventoryTx(t, db.SQL())
	cellInventoryExec(t, tx, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('w_ca','Window CA','https://ca.example.test','lab',1);
		INSERT INTO certificates(id,name,names,ca_profile_id,environment,key_policy,created_ms) VALUES('w_crt','Window mail','["mail.example.test"]','w_ca','lab','ecdsa-p256',1);
		INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('w_con','Window gateway','test','device.invalid',443,'lab',1);
		INSERT INTO consumers(id,name,connection_profile_id,adapter,environment,config,created_ms) VALUES('w_cns','Window gateway','w_con','test','lab','{}',1)`)
	tags := map[[32]byte]bool{combinedTag(t, tx, v, p): true}
	cellInventoryExec(t, tx, `INSERT INTO delivery_windows VALUES('w_cns','w_crt','{"days":"off"}')`)
	tags[combinedTag(t, tx, v, p)] = true
	cellInventoryExec(t, tx, `UPDATE delivery_windows SET schedule='{"days":"daily"}'`)
	tags[combinedTag(t, tx, v, p)] = true
	if len(tags) != 3 {
		t.Fatalf("%d different tags for three states", len(tags))
	}
}

func TestCombinedProjectionMACOrder(t *testing.T) {
	db, v, p := combinedProjectionFixture(t)
	tx := cellInventoryTx(t, db.SQL())
	before := combinedTag(t, tx, v, p)
	// Both rows agree on the first two key components. Reverse the physical
	// order only; it must not influence the MAC. Then change just one value.
	cellInventoryExec(t, tx, `UPDATE idempotent_answers SET rowid=100-rowid`)
	if got := combinedTag(t, tx, v, p); !hmac.Equal(before[:], got[:]) {
		t.Fatal("rowid order leaked into the logical projection")
	}
	cellInventoryExec(t, tx, `UPDATE idempotent_answers SET response='changed' WHERE key='one'`)
	if got := combinedTag(t, tx, v, p); hmac.Equal(before[:], got[:]) {
		t.Fatal("missed a change under a compound key")
	}
}

func TestCombinedProjectionMACRejects(t *testing.T) {
	db, v, p := combinedProjectionFixture(t)
	for _, tc := range []struct{ name, change string }{
		{"active platform", `UPDATE database_role SET role='platform'`},
		{"preparing platform", `UPDATE database_role SET role='platform',preparing=1`},
		{"tenant", `UPDATE database_role SET role='tenant',tenant_id='fixture',platform_instance_id='other'`},
		{"other installation", `UPDATE instance SET instance_id='other'`},
		{"wrong phase", `UPDATE split_attempts SET phase='backup_started',revision=2`},
		{"wrong revision", `UPDATE split_attempts SET revision=4`},
		{"aborted", `UPDATE split_attempts SET phase='aborted',revision=4`},
		{"missing named admin", `UPDATE users SET disabled=1`},
		{"wrong approval", `UPDATE approvals SET used_by='other'`},
		{"new platform metadata", `INSERT INTO backup_sets VALUES('fixture','pending',1,NULL)`},
		{"unclassified table", `CREATE TABLE unexpected(id TEXT PRIMARY KEY)`},
		{"extra empty column", `ALTER TABLE host_pauses ADD COLUMN extra TEXT`},
		{"different empty column", `ALTER TABLE host_pauses RENAME COLUMN reason TO other`},
		{"temporary object", `CREATE TEMP TABLE unrelated(x INTEGER)`},
		{"null key", `INSERT INTO host_pauses VALUES(NULL,1,'fixture')`},
		{"storage class", `UPDATE idempotent_answers SET response=CAST(response AS BLOB)`},
		{"integer as real", `INSERT INTO host_pauses VALUES('fixture',0.5,'test')`},
		{"missing key on empty table", `DROP TABLE host_pauses; CREATE TABLE host_pauses(host TEXT NOT NULL, until_ms INTEGER NOT NULL, reason TEXT NOT NULL)`},
		{"oversized text", `UPDATE idempotent_answers SET response=CAST(zeroblob(1048577) AS TEXT)`},
		{"oversized blob", `UPDATE discovery_ct_entries SET certificate=zeroblob(1048577)`},
		{"duplicate sequence", `INSERT INTO sqlite_sequence(name,seq) VALUES('journal',1),('journal',2)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, tc.change)
			refuseCombinedTag(t, t.Context(), tx, v, p)
			projectionOK(t, tx.Rollback())
		})
	}
}

func TestCombinedProjectionMACBindings(t *testing.T) {
	db, v, p := combinedProjectionFixture(t)
	tx, ctx := projectionReader(t, db), t.Context()
	before := combinedTag(t, tx, v, p)
	if before == combinedTag(t, tx, intentVault(t, 3), p) || combinedMACPurpose == platformMACPurpose {
		t.Fatal("expected installation and purpose separation")
	}
	for _, change := range []func(*Prepared){
		func(p *Prepared) { p.CellEnvelopeSHA256[0] ^= 1 },
		func(p *Prepared) { p.Intent.CellInstanceID = store.NewID("inst") },
		func(p *Prepared) { p.Intent.ServerVersion = "0.1.35" },
		func(p *Prepared) { p.PlatformHead.Hash = strings.Repeat("f", 64) },
	} {
		other := p
		change(&other)
		if before == combinedTag(t, tx, v, other) {
			t.Fatal("missing independently supplied preparation binding")
		}
	}
	for _, change := range []func(*Prepared){
		func(p *Prepared) { p.Intent.AttemptID = store.NewID("split") },
		func(p *Prepared) { p.Intent.ApprovalID = store.NewID("apv") },
		func(p *Prepared) { p.Intent.AdminID = store.NewID("usr") },
		func(p *Prepared) { p.Intent.InstallationID = store.NewID("inst") },
		func(p *Prepared) { p.Intent.ChainHead.Hash = strings.Repeat("e", 64) },
		func(p *Prepared) { p.CombinedHead.Hash = strings.Repeat("e", 64) },
		func(p *Prepared) { p.CombinedHead.Rows++ },
		func(p *Prepared) { p.PlatformHead.Seq++ },
		func(p *Prepared) { p.CellEnvelopeSHA256 = [32]byte{} },
	} {
		other := p
		change(&other)
		refuseCombinedTag(t, ctx, tx, v, other)
	}
	refuseCombinedTag(t, ctx, nil, v, p)
	refuseCombinedTag(t, ctx, tx, nil, p)
	zero := intentVault(t, 3)
	zero.Zero()
	refuseCombinedTag(t, ctx, tx, zero, p)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuseCombinedTag(t, cancelled, tx, v, p)
	projectionOK(t, tx.Rollback())
	refuseCombinedTag(t, ctx, tx, v, p)
	log := audit.New(db, clock.NewFake(time.Unix(1700000001, 0)))
	projectionOK(t, log.Append(ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
	refuseCombinedTag(t, ctx, projectionReader(t, db), v, p)
}
