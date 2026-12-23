package app

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Every column of every table that the review covers binds the conversion to
// what was reviewed. The columns come from the schema, so a later one that the
// review would not notice fails here with its name.
func TestSplitPlanNoticesEveryChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSeededSite(t)
	token := tokenLine.FindStringSubmatch(s.mustInit())[1]
	a := s.open()
	admin, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", vault.SecretString(store.NewID("test")))
	splitCheck(t, err)
	instance, _, err := store.GetInstance(ctx, a.DB.SQL())
	splitCheck(t, err)
	fillInstallation(t, ctx, a.DB.SQL(), a.Keys)
	path := a.DB.Path()
	splitCheck(t, a.Close())
	raw, err := os.ReadFile(path)
	splitCheck(t, err)
	const parts = 4
	for part := range parts {
		t.Run(strconv.Itoa(part), func(t *testing.T) {
			t.Parallel()
			copied := filepath.Join(t.TempDir(), "vernimp.db")
			splitCheck(t, os.WriteFile(copied, raw, 0600))
			noticesChanges(t, copied, instance, admin.ID, func(table int) bool { return table%parts == part })
		})
	}
}

func noticesChanges(t *testing.T, path, instance, admin string, mine func(int) bool) {
	t.Helper()
	ctx := t.Context()
	db, err := store.OpenExisting(ctx, path)
	splitCheck(t, err)
	defer func() { splitCheck(t, db.Close()) }()
	conn, err := db.SQL().Conn(ctx)
	splitCheck(t, err)
	defer func() { splitCheck(t, conn.Close()) }()
	for _, pragma := range []string{"foreign_keys=OFF", "ignore_check_constraints=ON"} {
		_, err = conn.ExecContext(ctx, "PRAGMA "+pragma)
		splitCheck(t, err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	splitCheck(t, err)
	defer func() { _ = tx.Rollback() }()
	exec := func(query string) error { _, err := tx.ExecContext(ctx, query); return err }
	digest := func() string {
		got, err := splitrecovery.PlanProjectionSHA256(ctx, tx, instance, admin)
		if err != nil {
			return ""
		}
		return got
	}
	want := digest()
	if want == "" {
		t.Fatal("the installation has no review digest")
	}
	// The history is bound by its head, the others by the admission itself.
	covered := map[string]bool{"approvals": true, "audit_log": true, "split_attempts": true, "sessions": true, "sign_in_flows": true}
	checked := 0
	for i, table := range tableNames(t, ctx, tx) {
		if !mine(i) || covered[table] || emptyTable(t, ctx, tx, table) {
			continue
		}
		changes := map[string]string{"a row": `DELETE FROM main."` + table + `" WHERE rowid=(SELECT min(rowid) FROM main."` + table + `")`}
		if withoutRowID(ctx, t, tx, table) {
			changes = map[string]string{"a row": `DELETE FROM main."` + table + `"`}
		}
		for _, column := range textRows(t, ctx, tx, `SELECT name FROM pragma_table_xinfo('`+table+`') WHERE hidden=0`) {
			column = column[len("name=string:") : len(column)-1]
			changes[column] = `UPDATE main."` + table + `" SET "` + column + `"=CASE typeof("` + column + `")
				WHEN 'integer' THEN "` + column + `"+1000000 WHEN 'blob' THEN CAST("` + column + `"||'x' AS BLOB) WHEN 'null' THEN 1 ELSE "` + column + `"||'x' END`
		}
		for name, change := range changes {
			splitCheck(t, exec("SAVEPOINT drift"))
			if err := exec(change); err != nil {
				t.Errorf("%s, %s: the test cannot change it: %v", table, name, err)
			} else if digest() == want {
				t.Errorf("%s, %s: a change after the review goes unnoticed", table, name)
			}
			splitCheck(t, exec("ROLLBACK TO drift"))
			splitCheck(t, exec("RELEASE drift"))
			checked++
		}
	}
	if digest() != want {
		t.Error("the digest of the unchanged installation is not stable")
	}
	t.Logf("%d changes checked", checked)
}

func withoutRowID(ctx context.Context, t *testing.T, tx *sql.Tx, table string) bool {
	t.Helper()
	var without bool
	splitCheck(t, tx.QueryRowContext(ctx, `SELECT wr FROM pragma_table_list WHERE schema='main' AND name=?`, table).Scan(&without))
	return without
}
