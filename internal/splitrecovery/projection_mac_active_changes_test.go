package splitrecovery

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestActivePlatformInventoryMACEvent(t *testing.T) {
	db, v, p := projectionFixture(t)
	f := testFlip(t).FlipHead
	for name, change := range map[string]func(*audit.Event){
		"actor":                func(e *audit.Event) { e.Actor = "system" },
		"action":               func(e *audit.Event) { e.Action = "migration.flipped" },
		"object":               func(e *audit.Event) { e.ObjectType = "tenant" },
		"attempt":              func(e *audit.Event) { e.ObjectID = store.NewID("split") },
		"outcome":              func(e *audit.Event) { e.Outcome = audit.OutcomeDenied },
		"version":              func(e *audit.Event) { e.Detail["version"] = 2 },
		"noncanonical version": func(e *audit.Event) { e.Detail["version"] = json.RawMessage(`1.0`) },
		"missing plan":         func(e *audit.Event) { delete(e.Detail, "plan_sha256") },
		"wrong plan type":      func(e *audit.Event) { e.Detail["plan_sha256"] = 123 },
		"uppercase plan":       func(e *audit.Event) { e.Detail["plan_sha256"] = strings.Repeat("A", 64) },
		"zero plan":            func(e *audit.Event) { e.Detail["plan_sha256"] = audit.GenesisHash },
		"short plan":           func(e *audit.Event) { e.Detail["plan_sha256"] = strings.Repeat("a", 63) },
		"extra field":          func(e *audit.Event) { e.Detail["extra"] = true },
		"flip sequence":        func(e *audit.Event) { e.Detail["flip_seq"] = f.Seq + 1 },
		"flip hash":            func(e *audit.Event) { e.Detail["flip_hash"] = strings.Repeat("8", 64) },
		"missing flip hash":    func(e *audit.Event) { delete(e.Detail, "flip_hash") },
	} {
		t.Run(name, func(t *testing.T) {
			tx := activePlatformTx(t, db)
			event := activationEvent(p, f)
			change(&event)
			appendActivation(t, db, tx, event)
			projectionOK(t, audit.CheckSnapshot(t.Context(), tx, p.PlatformHead.Seq, p.PlatformHead.Hash))
			refuseActiveTag(t, t.Context(), tx, v, p, f)
			projectionOK(t, tx.Rollback())
		})
	}
	// Both histories are well-formed. Only the application has the approved D.
	tx := activePlatformTx(t, db)
	appendActivation(t, db, tx, activationEvent(p, f))
	before := activeTag(t, tx, v, p, f)
	projectionOK(t, tx.Rollback())
	tx = activePlatformTx(t, db)
	other := activationEvent(p, f)
	other.Detail["plan_sha256"] = strings.Repeat("7", 64)
	appendActivation(t, db, tx, other)
	if activeTag(t, tx, v, p, f) == before {
		t.Fatal("alternate canonical plan not bound by A inventory")
	}
	appendActivation(t, db, tx, audit.Event{Actor: "system", Action: "fixture.later"})
	projectionOK(t, tx.Commit())
	refuseActiveTag(t, t.Context(), projectionReader(t, db), v, p, f)
}

func TestActivePlatformInventoryMACInputs(t *testing.T) {
	db, v, p := projectionFixture(t)
	ctx, f := t.Context(), testFlip(t).FlipHead
	// Even a matching event must not turn an impossible F into evidence.
	for _, bad := range []audit.Head{
		{}, {Seq: f.Seq, Rows: f.Rows + 1, Hash: f.Hash},
		{Seq: f.Seq + 1, Rows: f.Rows + 1, Hash: f.Hash},
		{Seq: f.Seq, Rows: f.Rows, Hash: audit.GenesisHash},
		{Seq: f.Seq, Rows: f.Rows, Hash: strings.ToUpper(f.Hash)},
		{Seq: f.Seq, Rows: f.Rows, Hash: p.PlatformHead.Hash},
		{Seq: f.Seq, Rows: f.Rows, Hash: p.CombinedHead.Hash},
		{Seq: f.Seq, Rows: f.Rows, Hash: p.Intent.ChainHead.Hash},
	} {
		tx := activePlatformTx(t, db)
		appendActivation(t, db, tx, activationEvent(p, bad))
		refuseActiveTag(t, ctx, tx, v, p, bad)
		projectionOK(t, tx.Rollback())
	}
	tx := activePlatformTx(t, db)
	appendActivation(t, db, tx, activationEvent(p, f))
	projectionOK(t, tx.Commit())
	reader := projectionReader(t, db)
	_ = activeTag(t, reader, v, p, f)
	wrong := f
	wrong.Hash = strings.Repeat("6", 64)
	refuseActiveTag(t, ctx, reader, v, p, wrong)
	for _, change := range []func(*Prepared){
		func(p *Prepared) { p.Intent.AttemptID = store.NewID("split") },
		func(p *Prepared) { p.PlatformHead.Hash = strings.Repeat("a", 64) },
		func(p *Prepared) { p.PlatformHead.Rows++ },
		func(p *Prepared) { p.CombinedHead.Rows-- },
		func(p *Prepared) { p.Intent.AdminID = store.NewID("usr") },
		func(p *Prepared) { p.CellEnvelopeSHA256[0] ^= 1 },
	} {
		bad := p
		change(&bad)
		refuseActiveTag(t, ctx, reader, v, bad, f)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	refuseActiveTag(t, cancelled, reader, v, p, f)
	refuseActiveTag(t, ctx, nil, v, p, f)
	refuseActiveTag(t, ctx, reader, nil, p, f)
	zero := intentVault(t, v.CurrentVersion())
	zero.Zero()
	refuseActiveTag(t, ctx, reader, zero, p, f)
	refuseActiveTag(t, ctx, reader, intentVault(t, v.CurrentVersion()+1), p, f)
	projectionOK(t, reader.Rollback())
	refuseActiveTag(t, ctx, reader, v, p, f)
	db.SQL().SetMaxOpenConns(1)
	cellInventoryExec(t, db.SQL(), `PRAGMA foreign_keys=0`)
	noFK := cellInventoryTx(t, db.SQL())
	refuseActiveTag(t, ctx, noFK, v, p, f)
	projectionOK(t, noFK.Rollback())
}

func TestActivePlatformInventoryMACChanges(t *testing.T) {
	db, v, p := projectionFixture(t)
	f := testFlip(t).FlipHead
	tx := activePlatformTx(t, db)
	appendActivation(t, db, tx, activationEvent(p, f))
	before := activeTag(t, tx, v, p, f)
	projectionOK(t, tx.Commit())
	for name, change := range map[string]string{
		"verifier":  `UPDATE users SET password_hash=lower(hex(randomblob(48))) WHERE username='second'`,
		"authority": `UPDATE secrets SET wrapped_dek=randomblob(60) WHERE purpose='internal-ca-key'`,
		"counter":   `INSERT INTO sqlite_sequence(name,seq) VALUES('journal',17)`,
		"nullable":  `UPDATE setup_guide SET updated_ms=0`,
		"grant":     `UPDATE tenant_members SET created_ms=created_ms+1 WHERE target='platform'`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, change)
			if activeTag(t, tx, v, p, f) == before {
				t.Fatal("unobserved drift at unchanged A")
			}
			projectionOK(t, tx.Rollback())
		})
	}
	for name, change := range map[string]string{
		"wrong role":        `UPDATE database_role SET role='combined'`,
		"installation":      `UPDATE instance SET instance_id='other'`,
		"generation":        `UPDATE tenants SET generation=2`,
		"envelope":          `UPDATE tenant_keys SET ciphertext=randomblob(60)`,
		"missing seed":      `DELETE FROM access_policy`,
		"crossed pair":      `UPDATE internal_ca SET key_secret_id=(SELECT key_secret_id FROM console_certificate)`,
		"extra grant":       `INSERT INTO tenant_members SELECT id,'platform',NULL,'admin',1 FROM users WHERE username='second'`,
		"storage class":     `UPDATE users SET password_hash=CAST(password_hash AS BLOB)`,
		"oversize":          `UPDATE users SET password_hash=CAST(zeroblob(1048577) AS TEXT)`,
		"audit counter":     `UPDATE sqlite_sequence SET seq=seq+1 WHERE name='audit_log'`,
		"duplicate counter": `INSERT INTO sqlite_sequence(name,seq) VALUES('journal',1),('journal',2)`,
		"route":             `INSERT INTO tenant_routes SELECT 'agent_host',randomblob(32),id,1 FROM tenants`,
		"claim":             `INSERT INTO device_claims SELECT randomblob(32),id,1 FROM tenants`,
		"temp shadow":       `CREATE TEMP TABLE audit_log(seq INTEGER)`,
		"unknown table":     `CREATE TABLE extra(x INTEGER)`,
		"empty shape":       `ALTER TABLE device_claims ADD COLUMN extra TEXT`,
	} {
		t.Run(name, func(t *testing.T) {
			tx := cellInventoryTx(t, db.SQL())
			cellInventoryExec(t, tx, change)
			refuseActiveTag(t, t.Context(), tx, v, p, f)
			projectionOK(t, tx.Rollback())
		})
	}
}
