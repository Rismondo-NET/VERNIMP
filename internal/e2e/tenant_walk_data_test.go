package e2e_test

import (
	"cmp"
	"database/sql"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// walkMark is in every name of the tenant that the walk attacks. Requests carry
// only its beginning, so that an answer with the whole word is a leak.
const (
	walkMark   = "zqforeign"
	walkSearch = "zqfor"
)

var walkID = regexp.MustCompile(`\b[a-z][a-z0-9]{1,11}_[0-9a-f]{24}\b`)

// walkWorlds are the installations whose data both tenants get: together they
// used every endpoint.
var walkWorlds = map[string]func(*testing.T) *world{
	"0 core": func(t *testing.T) *world {
		w := newWorldWith(t, worldOptions{loopback: true})
		c := exerciseCoreEndpoints(t, w)
		for _, area := range slices.Sorted(maps.Keys(beforeSignOut)) {
			beforeSignOut[area](w, c)
		}
		for _, area := range slices.Sorted(maps.Keys(afterSignOut)) {
			afterSignOut[area](w, nil)
		}
		return w
	},
	"1 scep": exerciseSCEP, "2 scep adcs": exerciseSCEPADCS, "3 est": exerciseEST, "4 ca reissue": exerciseCAReissue,
	"5 binding switch": exerciseBindingSwitch, "6 adcs directory": exerciseADCSDirectory, "7 reports": exerciseReportMail,
}

// walkFiles holds the databases of the worlds for all walks of one process.
var walkFiles struct {
	sync.Mutex
	raw map[string][]byte
}

func walkFile(t *testing.T, name string) string {
	t.Helper()
	walkFiles.Lock()
	defer walkFiles.Unlock()
	if walkFiles.raw[name] == nil {
		w := walkWorlds[name](t)
		w.close()
		if wal, err := os.Stat(w.cfg.Database + "-wal"); err == nil && wal.Size() > 0 {
			t.Fatalf("%s: the database is not complete without its log", name)
		}
		raw, err := os.ReadFile(w.cfg.Database)
		cellOK(t, err)
		if walkFiles.raw == nil {
			walkFiles.raw = map[string][]byte{}
		}
		walkFiles.raw[name] = raw
	}
	path := filepath.Join(t.TempDir(), "source.db")
	cellOK(t, os.WriteFile(path, walkFiles.raw[name], 0o600))
	return path
}

func walkTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	return walkStrings(t, db, `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
}

func walkStrings(t *testing.T, db *sql.DB, query string, args ...any) (out []string) {
	t.Helper()
	rows, err := db.Query(query, args...)
	cellOK(t, err)
	defer rows.Close()
	for rows.Next() {
		var s string
		cellOK(t, rows.Scan(&s))
		out = append(out, s)
	}
	cellOK(t, rows.Err())
	return out
}

// walkImported reports whether a table of a combined installation is content of
// a tenant. The identity of the file, its history and its accounts stay.
func walkImported(table string) bool {
	switch plan, ok := store.SplitTablePlan(table); {
	case !ok, plan == store.SplitMovePlatform, plan == store.SplitDiscard, plan == store.SplitNewPlatform, plan == store.SplitDatabaseRole,
		plan == store.SplitSchemaHistory, plan == store.SplitSQLiteManaged, plan == store.SplitInstance, plan == store.SplitUsers, plan == store.SplitAudit:
		return false
	}
	return table != "idempotent_answers" && table != "split_attempts" && table != "console_selections"
}

// walkOther gives an identifier the form that it has in the second tenant.
func walkOther(id string) string {
	prefix, digits, _ := strings.Cut(id, "_")
	return prefix + "_" + walkDigits(digits)
}

func walkDigits(digits string) string {
	return strings.Map(func(r rune) rune {
		const hex = "0123456789abcdef"
		return rune(hex[(strings.IndexRune(hex, r)+5)%16])
	}, digits)
}

// walkAgent is the fingerprint of an agent. Each belongs to one tenant.
var walkAgent = regexp.MustCompile(`^[0-9a-f]{64}$`)

// walkFill copies the content of every world into the closed file of a tenant.
func walkFill(t *testing.T, path string, second, mark bool) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	cellOK(t, err)
	defer db.Close()
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`PRAGMA foreign_keys=OFF`)
	cellOK(t, err)
	for i, name := range slices.Sorted(maps.Keys(walkWorlds)) {
		verb := "INSERT OR IGNORE"
		if i == 0 {
			verb = "INSERT OR REPLACE" // the settings of the first world count
		}
		src, err := sql.Open("sqlite", walkFile(t, name))
		cellOK(t, err)
		tx, err := db.Begin()
		cellOK(t, err)
		for _, table := range walkTables(t, src) {
			if walkImported(table) {
				walkCopy(t, src, tx, verb, table, i, second)
			}
		}
		cellOK(t, tx.Commit())
		cellOK(t, src.Close())
	}
	// A setting or an address exists once, so the one of a later world was left
	// out. What belongs to it goes too, as if it had been deleted.
	for range 20 {
		orphans := walkStrings(t, db, `SELECT DISTINCT "table"||' WHERE rowid='||rowid FROM pragma_foreign_key_check WHERE parent<>'users' AND rowid IS NOT NULL`)
		for _, row := range orphans {
			_, err := db.Exec(`DELETE FROM ` + row)
			cellOK(t, err)
		}
		if len(orphans) == 0 {
			break
		}
	}
	if !mark {
		return
	}
	marked := int64(0)
	for _, table := range walkTables(t, db) {
		if !walkImported(table) {
			continue
		}
		for _, col := range walkStrings(t, db, `SELECT name FROM pragma_table_info(?) WHERE name IN
			('name','display_name','reason','subject','customer','description','label','hostname','message','title','note','last_error','error')`, table) {
			r, err := db.Exec(fmt.Sprintf(`UPDATE %q SET %[2]q=%[2]q||'-%[3]s' WHERE typeof(%[2]q)='text' AND %[2]q<>''`, table, col, walkMark))
			if err != nil {
				continue // the column takes only certain words
			}
			n, err := r.RowsAffected()
			cellOK(t, err)
			marked += n
		}
	}
	if marked < 100 {
		t.Fatalf("only %d names of the other tenant are marked", marked)
	}
}

func walkCopy(t *testing.T, src *sql.DB, tx *sql.Tx, verb, table string, world int, second bool) {
	t.Helper()
	rows, err := src.Query(fmt.Sprintf(`SELECT * FROM %q`, table))
	cellOK(t, err)
	defer rows.Close()
	cols, err := rows.Columns()
	cellOK(t, err)
	name := slices.Index(cols, "name")
	values, into := make([]any, len(cols)), make([]any, len(cols))
	for i := range values {
		into[i] = &values[i]
	}
	insert := fmt.Sprintf(`%s INTO %q VALUES(?%s)`, verb, table, strings.Repeat(",?", len(cols)-1))
	for rows.Next() {
		cellOK(t, rows.Scan(into...))
		for i, v := range values {
			if s, ok := v.(string); ok && second {
				if table == "worker_hosts" {
					s = walkAgent.ReplaceAllStringFunc(s, walkDigits)
				}
				values[i] = walkID.ReplaceAllStringFunc(s, walkOther)
			}
		}
		done, err := tx.Exec(insert, values...)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		// Two worlds may use the same name.
		if n, _ := done.RowsAffected(); n == 0 && name >= 0 {
			values[name] = fmt.Sprintf("%v %d", values[name], world)
			if _, err := tx.Exec(insert, values...); err != nil {
				t.Fatalf("%s: %v", table, err)
			}
		}
	}
	cellOK(t, rows.Err())
}

// newWalkSite is an installation in which both tenants are full of data and the
// names of one carry the mark.
func newWalkSite(t *testing.T, victim string) *tenantSite {
	t.Helper()
	w, opt := cellWorld(t)
	w.cfg.PublicURL = "https://127.0.0.1"
	walkFill(t, w.cfg.Database, false, victim == "alpha")
	walkFill(t, filepath.Join(w.dir, "tenants", "beta", "1", "cell.db"), true, victim == "beta")
	walkAdapters(&w.cfg, &opt)
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	w.app = a
	for _, id := range []string{"alpha", "beta"} {
		if a.API.SessionCell(w.ctx, id) == nil {
			t.Fatalf("tenant %s is closed: %s", id, w.logs.String())
		}
	}
	return &tenantSite{w, t, a}
}

// walkStock is what a tenant has, by the column that holds the identifier.
type walkStock struct {
	ids   map[string][]string
	all   map[string]bool
	pairs map[string][][2]string // child column -> parent and child
}

func newWalkStock(t *testing.T, db *sql.DB) walkStock {
	t.Helper()
	s := walkStock{map[string][]string{}, map[string]bool{}, map[string][][2]string{}}
	for _, table := range walkTables(t, db) {
		if table == "audit_log" || table == "users" || strings.HasPrefix(table, "sqlite_") {
			continue
		}
		for _, col := range walkStrings(t, db, `SELECT name FROM pragma_table_info(?)`, table) {
			for _, v := range walkStrings(t, db, fmt.Sprintf(`SELECT DISTINCT %[1]q FROM %[2]q WHERE typeof(%[1]q)='text' AND %[1]q LIKE '%%\_%%' ESCAPE '\' ORDER BY 1 LIMIT 400`, col, table)) {
				for _, id := range walkID.FindAllString(v, -1) {
					if !strings.HasPrefix(id, "usr_") {
						s.all[id] = true
					}
				}
				if walkID.FindString(v) == v {
					s.ids[table+"."+col] = append(s.ids[table+"."+col], v)
				}
			}
		}
	}
	for child, p := range walkParents {
		table, _, _ := strings.Cut(child, ".")
		rows, err := db.Query(fmt.Sprintf(`SELECT %q,%q FROM %q ORDER BY 2`, p.column, strings.TrimPrefix(child, table+"."), table))
		cellOK(t, err)
		for rows.Next() {
			var pair [2]string
			cellOK(t, rows.Scan(&pair[0], &pair[1]))
			s.pairs[child] = append(s.pairs[child], pair)
		}
		cellOK(t, rows.Err())
		cellOK(t, rows.Close())
	}
	return s
}

// pick returns one identifier of a column. A route below a parent gets a child
// that really belongs to it.
func (s walkStock) pick(route, column string, n int) string {
	for child, p := range walkParents {
		if pairs := s.pairs[child]; strings.Contains(route, p.marker) && len(pairs) > 0 {
			switch column {
			case p.parent:
				return pairs[n%len(pairs)][0]
			case p.child:
				return pairs[n%len(pairs)][1]
			}
		}
	}
	if ids := s.ids[column]; len(ids) > 0 {
		return ids[n%len(ids)]
	}
	return ""
}

// walkRows is every row of a database as text.
func walkRows(t *testing.T, db *sql.DB) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, table := range walkTables(t, db) {
		rows, err := db.Query(fmt.Sprintf(`SELECT * FROM %q`, table))
		cellOK(t, err)
		cols, err := rows.Columns()
		cellOK(t, err)
		values, into := make([]any, len(cols)), make([]any, len(cols))
		for i := range values {
			into[i] = &values[i]
		}
		for rows.Next() {
			cellOK(t, rows.Scan(into...))
			var b strings.Builder
			b.WriteString(table + ": ")
			for i, v := range values {
				if raw, ok := v.([]byte); ok {
					v = fmt.Sprintf("%x", raw)
				}
				fmt.Fprintf(&b, "%s=%v|", cols[i], v)
			}
			out[b.String()]++
		}
		cellOK(t, rows.Err())
		cellOK(t, rows.Close())
	}
	return out
}

// walkChanges lists the rows that are new or gone.
func walkChanges(before, after map[string]int) (out []string) {
	for row, n := range after {
		if n > before[row] {
			out = append(out, "+"+row)
		}
	}
	for row, n := range before {
		if n > after[row] {
			out = append(out, "-"+row)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(a[1:], b[1:]) })
	return out
}
