package splitrecovery

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestCompletedCellInventoryMACEvent(t *testing.T) {
	f := atCellFlip(t)
	at := f.w.FlipMS + 1
	for name, change := range map[string]func(*audit.Event){
		"actor":            func(e *audit.Event) { e.Actor = "system" },
		"action":           func(e *audit.Event) { e.Action = "migration.aborted" },
		"type":             func(e *audit.Event) { e.ObjectType = "instance" },
		"attempt":          func(e *audit.Event) { e.ObjectID = store.NewID("split") },
		"outcome":          func(e *audit.Event) { e.Outcome = audit.OutcomeDenied },
		"version":          func(e *audit.Event) { e.Detail["version"] = 2 },
		"noncanonical":     func(e *audit.Event) { e.Detail["version"] = json.RawMessage(`1.0`) },
		"plan":             func(e *audit.Event) { e.Detail["plan_sha256"] = strings.Repeat("7", 64) },
		"platform hash":    func(e *audit.Event) { e.Detail["platform_hash"] = f.w.Ref.Prepared.PlatformHead.Hash },
		"platform seq":     func(e *audit.Event) { e.Detail["platform_seq"] = f.a.Seq - 1 },
		"flip hash":        func(e *audit.Event) { e.Detail["flip_hash"] = f.w.Ref.Prepared.CombinedHead.Hash },
		"flip seq":         func(e *audit.Event) { e.Detail["flip_seq"] = f.w.FlipHead.Seq - 1 },
		"missing platform": func(e *audit.Event) { delete(e.Detail, "platform_hash") },
		"extra":            func(e *audit.Event) { e.Detail["extra"] = true },
	} {
		t.Run(name, func(t *testing.T) {
			tx := f.finish(t, at)
			e := f.event()
			change(&e)
			f.appendAt(t, tx, at, e) // Valid chain through F, wrong event at C.
			f.refuse(t, t.Context(), tx)
			projectionOK(t, tx.Rollback())
		})
	}
	for _, times := range [][2]int64{{at, at + 1}, {at, at - 1}, {f.w.FlipMS - 1, f.w.FlipMS - 1}} {
		tx := f.finish(t, times[0])
		f.appendAt(t, tx, times[1], f.event())
		f.refuse(t, t.Context(), tx)
		projectionOK(t, tx.Rollback())
	}
	// Even a matching C event cannot establish an impossible platform head.
	for _, bad := range []audit.Head{{}, {Seq: 3, Rows: 2, Hash: f.a.Hash}, {Seq: 4, Rows: 4, Hash: f.a.Hash},
		{Seq: 3, Rows: 3, Hash: f.w.FlipHead.Hash}, {Seq: 3, Rows: 3, Hash: f.w.Ref.Prepared.PlatformHead.Hash},
		{Seq: 3, Rows: 3, Hash: audit.GenesisHash}, {Seq: 3, Rows: 3, Hash: strings.Repeat("A", 64)}} {
		other := f
		other.a = bad
		tx := f.finish(t, at)
		f.appendAt(t, tx, at, other.event())
		other.refuse(t, t.Context(), tx)
		projectionOK(t, tx.Rollback())
	}
	// Individually valid alternative D and C, but D differs from H and F.
	other := f
	other.w.Ref.Plan.ProjectionSHA256 = strings.Repeat("6", 64)
	var err error
	other.w.Ref.Digest, err = other.w.Ref.Plan.Digest()
	projectionOK(t, err)
	if !other.w.valid() {
		t.Fatal("alternate plan must be structurally valid")
	}
	tx := f.finish(t, at)
	f.appendAt(t, tx, at, other.event())
	other.refuse(t, t.Context(), tx)
	projectionOK(t, tx.Rollback())
}

func TestCompletedCellInventoryMACRejects(t *testing.T) {
	f := atCellFlip(t)
	f.commitC(t)
	for _, tc := range []struct{ name, change string }{
		{"staging", `UPDATE split_attempts SET phase='staging_started',revision=3`},
		{"aborted", `UPDATE split_attempts SET phase='aborted'`},
		{"revision", `UPDATE split_attempts SET revision=5`},
		{"admission", `UPDATE split_attempts SET admitted_ms=admitted_ms+1`},
		{"time", `UPDATE split_attempts SET changed_ms=changed_ms+1`},
		{"order", `UPDATE split_attempts SET order_body=randomblob(length(order_body))`},
		{"foreign order", `UPDATE split_attempts SET installation_id='inst_'||lower(hex(randomblob(12)))`},
		{"open slot", `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms,used_ms,used_by)
			SELECT 'apv_'||lower(hex(randomblob(12))),kind,state,action,created_by,created_ms,expires_ms,used_ms,'split_'||lower(hex(randomblob(12))) FROM approvals;
			INSERT INTO split_attempts SELECT a.used_by,s.installation_id,a.id,s.order_body,s.order_tag,'staging_started',s.phase_tag,s.admitted_ms,s.changed_ms,3
			FROM approvals a,split_attempts s WHERE a.id<>s.approval_id`},
		{"wrong grant", `UPDATE approvals SET used_by='other'`},
		{"wrong instance", `UPDATE instance SET instance_id='other'`},
		{"wrong tenant", `UPDATE database_role SET tenant_id='other'`},
		{"wrong role", `UPDATE database_role SET role='combined',tenant_id=NULL,platform_instance_id=NULL`},
		{"platform residue", `INSERT INTO agent_console_address(singleton) VALUES(1)`},
		{"verifier", `UPDATE users SET password_hash=` + combinedTestVerifier},
		{"probe missing", `DELETE FROM secrets`},
		{"bad counter", `UPDATE sqlite_sequence SET seq=seq+1 WHERE name='audit_log'`},
		{"duplicate counter", `INSERT INTO sqlite_sequence(name,seq) VALUES('journal',1),('journal',2)`},
		{"temporary shadow", `CREATE TEMP TABLE split_attempts(n INTEGER)`},
		{"unexpected table", `CREATE TABLE unexpected(n INTEGER PRIMARY KEY)`},
		{"empty shape", `ALTER TABLE host_pauses ADD COLUMN unexpected TEXT`},
		{"wrong type", `UPDATE users SET display_name=zeroblob(2)`},
		{"oversized", `UPDATE discovery_ct_entries SET certificate=zeroblob(1048577)`},
		{"disabled checks", `PRAGMA ignore_check_constraints=1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := cellInventoryTx(t, f.db.SQL())
			cellInventoryExec(t, tx, tc.change)
			f.refuse(t, t.Context(), tx)
			projectionOK(t, tx.Rollback())
		})
	}
}

func TestCompletedCellInventoryMACDrift(t *testing.T) {
	f := atCellFlip(t)
	want := f.commitC(t)
	for _, change := range []string{
		`UPDATE split_attempts SET phase_tag=randomblob(32)`,
		`UPDATE split_attempts SET order_tag=randomblob(32)`,
		`UPDATE secrets SET wrapped_dek=randomblob(length(wrapped_dek))`,
		`UPDATE discovery_ct_entries SET certificate=randomblob(length(certificate))`,
		`UPDATE policy SET auto_rollback=1-auto_rollback`,
		`UPDATE users SET display_name='fixture'||char(0)||'suffix'`,
		`INSERT INTO host_pauses VALUES('fixture',10,'test')`,
		`INSERT INTO sqlite_sequence(name,seq) VALUES('journal',17)`,
	} {
		tx := cellInventoryTx(t, f.db.SQL())
		cellInventoryExec(t, tx, change)
		if f.tag(t, tx) == want {
			t.Fatal("missed logical drift at C")
		}
		projectionOK(t, tx.Rollback())
	}
}

func TestCompletedCellInventoryMACInputs(t *testing.T) {
	f := atCellFlip(t)
	want := f.commitC(t)
	ctx, tx := t.Context(), projectionReader(t, f.db)
	for _, change := range []func(*completedCellFixture){
		func(g *completedCellFixture) { g.w.Ref.OrderSHA256[0] ^= 1 },
		func(g *completedCellFixture) { g.w.Ref.Digest = strings.Repeat("3", 64) },
		func(g *completedCellFixture) { g.w.Ref.Prepared.CombinedHead.Rows-- },
		func(g *completedCellFixture) { g.w.Ref.Prepared.PlatformHead.Rows-- },
		func(g *completedCellFixture) { g.w.FlipHead.Rows-- },
		func(g *completedCellFixture) { g.w.FlipHead.Hash = strings.Repeat("4", 64) },
		func(g *completedCellFixture) { g.w.FlipMS-- },
		func(g *completedCellFixture) { g.w.Phase = "completed" },
		func(g *completedCellFixture) { g.w.CellInventoryMAC = [32]byte{} },
		func(g *completedCellFixture) { g.a.Hash = strings.Repeat("5", 64) },
	} {
		other := f
		change(&other)
		other.refuse(t, ctx, tx)
	}
	zero := intentVault(t, 3)
	zero.Zero()
	for _, v := range []*vault.Vault{nil, zero} {
		other := f
		other.v = v
		other.refuse(t, ctx, tx)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	f.refuse(t, nil, tx)
	f.refuse(t, cancelled, tx)
	f.refuse(t, ctx, nil)
	if f.tag(t, tx) != want {
		t.Fatal("changed reader after refusal")
	}
	projectionOK(t, tx.Rollback())
	f.refuse(t, ctx, tx)
	f.db.SQL().SetMaxOpenConns(1)
	cellInventoryExec(t, f.db.SQL(), `PRAGMA foreign_keys=0`)
	writer := cellInventoryTx(t, f.db.SQL())
	f.refuse(t, ctx, writer)
	var fk, reader bool
	projectionOK(t, writer.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk))
	projectionOK(t, writer.QueryRowContext(ctx, `PRAGMA query_only`).Scan(&reader))
	if fk || reader {
		t.Fatal("unexpected connection mode after C check")
	}
}
