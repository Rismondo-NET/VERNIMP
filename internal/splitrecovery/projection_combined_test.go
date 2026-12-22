package splitrecovery

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Shape only, not an account credential. Neither the synthetic verifier nor
// the opaque register bytes leave SQLite except through the projection.
const combinedTestVerifier = `'$argon2id$v=19$m=65536,t=2,p=4$'||hex(randomblob(11))||'$'||substr(hex(randomblob(22)),1,43)`

func combinedProjectionFixture(t *testing.T) (*store.DB, *vault.Vault, Prepared) {
	t.Helper()
	return combinedProjectionHistory(t, nil)
}

// C needs the real synthetic H0 to calculate D before H is appended. Older
// projection fixtures deliberately use an opaque digest instead.
func combinedProjectionHistory(t *testing.T, plan *Plan) (*store.DB, *vault.Vault, Prepared) {
	t.Helper()
	ctx, db, v := t.Context(), cellInventoryDB(t), intentVault(t, 3)
	p, _, _ := redundantTestBoxes(t, v)
	i := p.Intent
	clk := clock.NewFake(time.Unix(1700000000, 0))
	keys := keystore.Keystore{Vault: v, Clock: clk}
	projectionOK(t, keys.CheckKEK(ctx, db))
	projectionOK(t, store.CreateInstance(ctx, db.SQL(), i.InstallationID, clk.Now()))
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := db.SQL().ExecContext(ctx, query, args...)
		projectionOK(t, err)
	}
	exec(`INSERT INTO users(id,username,role,password_hash,created_ms) VALUES(?, 'first','admin',`+combinedTestVerifier+`,1)`, i.AdminID)
	exec(`INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms,used_ms,used_by)
		VALUES(?,'single_use','used',?,?,?,?,?,?)`, i.ApprovalID, PlanAction, i.AdminID, store.Ms(clk.Now()), store.Ms(clk.Now())+60000, store.Ms(clk.Now()), i.AttemptID)
	exec(`INSERT INTO split_attempts VALUES(?,?,?,randomblob(48),randomblob(32),'staging_started',randomblob(32),?,?,3)`,
		i.AttemptID, i.InstallationID, i.ApprovalID, store.Ms(clk.Now()), store.Ms(clk.Now()))
	exec(`INSERT INTO sessions(id_hash,user_id,csrf_hash,created_ms,expires_ms,last_seen_ms) VALUES(hex(randomblob(32)),?,hex(randomblob(32)),1,2,1)`, i.AdminID)
	exec(`INSERT INTO idempotent_answers VALUES('actor','route','two',hex(randomblob(32)),200,'{}',1),
		('actor','route','one',hex(randomblob(32)),200,'{}',1)`)
	exec(`INSERT INTO discovery_ct_entries SELECT id,revision,1,randomblob(40) FROM discovery_sources`)
	log := audit.New(db, clk)
	projectionOK(t, log.Append(ctx, audit.Event{Actor: "system", Action: "fixture.before"}))
	digest := cellTestPlanDigest
	var err error
	if plan != nil {
		plan.H0, err = log.Head(ctx)
		projectionOK(t, err)
		digest, err = plan.Digest()
		projectionOK(t, err)
	}
	for _, action := range []string{"approval.created", "approval.used"} {
		projectionOK(t, log.Append(ctx, audit.Event{Actor: i.AdminID, Action: action, ObjectType: "approval", ObjectID: i.ApprovalID}))
	}
	projectionOK(t, log.Append(ctx, audit.Event{Actor: i.AdminID, Action: "migration.authorized", ObjectType: "split_attempt", ObjectID: i.AttemptID,
		Detail: map[string]any{"plan_sha256": digest}}))
	p.Intent.ChainHead, err = log.Head(ctx)
	projectionOK(t, err)
	for _, action := range []string{"migration.backup_publish_intent", "migration.backup_created"} {
		projectionOK(t, log.Append(ctx, audit.Event{Actor: "system:migration", Action: action, ObjectType: "instance", ObjectID: i.InstallationID}))
	}
	p.CombinedHead, err = log.Head(ctx)
	projectionOK(t, err)
	return db, v, p
}

func combinedTag(t *testing.T, tx *sql.Tx, v *vault.Vault, p Prepared) [32]byte {
	t.Helper()
	changes := func() int64 {
		var count int64
		projectionOK(t, tx.QueryRowContext(t.Context(), `SELECT total_changes()`).Scan(&count))
		return count
	}
	before := changes()
	tag, err := CombinedProjectionMAC(t.Context(), tx, v, p)
	if err != nil || tag == ([32]byte{}) || before != changes() {
		t.Fatal("expected a read-only combined projection")
	}
	return tag
}

func refuseCombinedTag(t *testing.T, ctx context.Context, tx *sql.Tx, v *vault.Vault, p Prepared) {
	t.Helper()
	want := errProjectionMAC
	if ctx.Err() != nil {
		want = ctx.Err()
	}
	if got, err := CombinedProjectionMAC(ctx, tx, v, p); got != ([32]byte{}) || err != want {
		t.Fatal("expected neutral refusal without any projection")
	}
}

// schemaDescriptor is the line for one table of combinedTables, as the
// migrations define it.
func schemaDescriptor(t *testing.T, tx *sql.Tx, name string) projectionTable {
	t.Helper()
	table := projectionTable{name: name, rows: -1}
	projectionOK(t, tx.QueryRowContext(t.Context(), `SELECT group_concat(name||':'||
			CASE type WHEN 'INTEGER' THEN 'i' WHEN 'TEXT' THEN 't' WHEN 'BLOB' THEN 'b' ELSE '!' END||
			CASE WHEN pk=0 AND "notnull"=0 THEN '?' ELSE '' END, ' ' ORDER BY cid),
		coalesce(group_concat('s."'||name||'"'||CASE WHEN type='TEXT' THEN ' COLLATE BINARY' ELSE '' END, ',' ORDER BY pk) FILTER (WHERE pk>0),'')
		FROM main.pragma_table_xinfo(?,'main')`, name).Scan(&table.fields, &table.order))
	return table
}

func (d projectionTable) source() string {
	return fmt.Sprintf("{%q, %q, `%s`, %d},", d.name, d.fields, d.order, d.rows)
}

func schemaTables(t *testing.T, tx *sql.Tx) []string {
	t.Helper()
	rows, err := tx.QueryContext(t.Context(), `SELECT name FROM main.sqlite_schema WHERE type='table' ORDER BY name`)
	projectionOK(t, err)
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		projectionOK(t, rows.Scan(&name))
		names = append(names, name)
	}
	projectionOK(t, rows.Err())
	return names
}

// A migration that adds a table or a column fails here, by name and with the
// line that combinedTables needs.
func TestCombinedProjectionMACSchema(t *testing.T) {
	db, v, _ := combinedProjectionFixture(t)
	tx, ctx := projectionReader(t, db), t.Context()
	key, err := v.MAC("synthetic combined descriptor test", nil)
	defer clear(key)
	projectionOK(t, err)
	h := hmac.New(sha256.New, key)
	compiled, previous := map[string]projectionTable{}, ""
	for _, table := range combinedTables() {
		if previous >= table.name {
			t.Errorf("%s is not in alphabetical order", table.name)
		}
		previous, compiled[table.name] = table.name, table
	}
	for _, name := range schemaTables(t, tx) {
		if _, ok := store.SplitTablePlan(name); !ok {
			t.Errorf("table %s is not classified in internal/store", name)
		}
		table, ok := compiled[name]
		delete(compiled, name)
		if name == "sqlite_sequence" {
			if table.order != `s."name" COLLATE BINARY` {
				t.Error("counter order must use unique binary names")
			}
			continue
		}
		if want := schemaDescriptor(t, tx, name); !ok || table != want {
			t.Errorf("combinedTables needs this line for %s:\n%s", name, want.source())
		} else if !combinedTable(ctx, tx, h, table) {
			t.Errorf("the descriptor of %s is not accepted", name)
		}
	}
	for name := range compiled {
		t.Errorf("combinedTables names %s, which no migration creates", name)
	}
}

func TestCombinedProjectionMACReaderWriter(t *testing.T) {
	db, v, p := combinedProjectionFixture(t)
	ctx := t.Context()
	reader := projectionReader(t, db)
	before := combinedTag(t, reader, v, p)
	writerDB, err := store.OpenExisting(ctx, db.Path())
	projectionOK(t, err)
	t.Cleanup(func() { _ = writerDB.Close() })
	writer := cellInventoryTx(t, writerDB.SQL())
	if got := combinedTag(t, writer, v, p); !hmac.Equal(before[:], got[:]) {
		t.Fatal("unchanged reader and writer disagree")
	}
	cellInventoryExec(t, writer, `UPDATE users SET password_hash=`+combinedTestVerifier)
	changed := combinedTag(t, writer, v, p)
	if hmac.Equal(before[:], changed[:]) || combinedTag(t, reader, v, p) != before {
		t.Fatal("missed a verifier-only change or lost the pinned reader")
	}
	projectionOK(t, writer.Rollback())
	if combinedTag(t, projectionReader(t, db), v, p) != before {
		t.Fatal("rollback did not restore the original projection")
	}
	cellInventoryExec(t, db.SQL(), `UPDATE policy SET auto_rollback=1-auto_rollback`)
	log := audit.New(db, clock.NewFake(time.Unix(1700000001, 0)))
	head, err := log.Head(ctx)
	projectionOK(t, err)
	if head != p.CombinedHead || combinedTag(t, reader, v, p) != before || combinedTag(t, projectionReader(t, db), v, p) == before {
		t.Fatal("missed committed drift without an audit change")
	}
}
