package backup

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// upgradeLab is one split installation as separate closed copies: a platform
// with a default, an active, a suspended and a deleted tenant, and one cell for
// each tenant that is not deleted. All values are invented.
type upgradeLab struct {
	dir, platform, instance string
	cells                   map[string]string
}

var upgradeTenants = []struct {
	id, state string
	isDefault bool
}{{"tenant_default", "active", true}, {"tenant_open", "active", false}, {"tenant_held", "suspended", false}, {"tenant_gone", "deleted", false}}

func newUpgradeLab(t *testing.T, version int) upgradeLab {
	t.Helper()
	dir := t.TempDir()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	l := upgradeLab{dir: dir, platform: filepath.Join(dir, "platform.db"), instance: store.NewID("inst"), cells: map[string]string{}}
	seedVersionSnapshot(t, t.Context(), version, l.platform)
	db, err := store.OpenExisting(t.Context(), l.platform)
	must(t, err)
	ctx := t.Context()
	preparing := store.DatabaseRole{Role: "platform", Preparing: true}
	must(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, preparing))
	must(t, store.SetDatabaseRole(ctx, db.SQL(), preparing, store.DatabaseRole{Role: "platform"}))
	must(t, store.CreateInstance(ctx, db.SQL(), l.instance, clk.Now()))
	must(t, audit.New(db, clk).Append(ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: l.instance}))
	for _, tn := range upgradeTenants {
		must(t, store.CreateTenant(ctx, db.SQL(), store.Tenant{ID: tn.id, Name: tn.id, Default: tn.isDefault, SchemaVersion: version, Created: clk.Now()}))
		switch tn.state {
		case "suspended":
			must(t, store.ChangeTenantState(ctx, db.SQL(), tn.id, "active", "suspended", clk.Now()))
		case "deleted":
			must(t, store.ChangeTenantState(ctx, db.SQL(), tn.id, "active", "suspended", clk.Now()))
			must(t, store.ChangeTenantState(ctx, db.SQL(), tn.id, "suspended", "deleting", clk.Now()))
			// As a server of that version left it. Today's store.TombstoneTenant
			// also empties tables that such a database does not have yet.
			_, err := db.SQL().ExecContext(ctx, `UPDATE tenants SET state='deleted',name=NULL,state_ms=? WHERE id=? AND state='deleting'`,
				store.Ms(clk.Now().Add(31*24*time.Hour)), tn.id)
			must(t, err)
			continue
		}
		l.cells[tn.id] = filepath.Join(dir, tn.id+".db")
		l.writeCell(t, l.cells[tn.id], version, tn.id)
	}
	// Live copies are in WAL mode; a closed one has no sidecars.
	_, err = db.SQL().ExecContext(ctx, `PRAGMA journal_mode=WAL`)
	must(t, errors.Join(err, db.Close()))
	return l
}

func (l upgradeLab) writeCell(t *testing.T, path string, version int, id string) {
	t.Helper()
	ctx := t.Context()
	seedVersionSnapshot(t, ctx, version, path)
	db, err := store.OpenExisting(ctx, path)
	must(t, err)
	instance := store.NewID("inst")
	must(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: l.instance}))
	must(t, store.CreateInstance(ctx, db.SQL(), instance, time.Unix(1, 0)))
	must(t, audit.New(db, clock.NewFake(time.Unix(2, 0))).Append(ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: instance}))
	must(t, db.Close())
}

func (l upgradeLab) files() []string {
	files := []string{l.platform}
	for _, p := range l.cells {
		files = append(files, p)
	}
	return files
}

func fileDigests(t *testing.T, dir string) map[string][32]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	out := map[string][32]byte{}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		must(t, err)
		out[e.Name()] = sha256.Sum256(raw)
	}
	return out
}

func sameDigests(a, b map[string][32]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// upgradeSource is one migration older than this binary. Numbers can have gaps,
// so the previous one is read from a database, not calculated.
func upgradeSource(t *testing.T) (int, int) {
	t.Helper()
	latest, err := store.LatestSchemaVersion()
	must(t, err)
	db, err := store.OpenMigrationReference(t.Context(), latest-1, nil)
	must(t, err)
	defer db.Close()
	var from int
	must(t, db.SQL().QueryRowContext(t.Context(), `SELECT max(version) FROM schema_migrations`).Scan(&from))
	return from, latest
}

func upgradeFrom(t *testing.T, l upgradeLab, from int) error {
	if from >= minimumUpgradeSchema {
		return UpgradeTenantCopies(t.Context(), l.platform, l.cells)
	}
	return upgradeCopies(t.Context(), l.platform, l.cells, from)
}

func TestUpgradeTenantCopiesMigratesEveryDatabase(t *testing.T) {
	limitBackup(t)
	ctx := t.Context()
	from, latest := upgradeSource(t)
	l := newUpgradeLab(t, from)
	if v, err := sourceSchema(ctx, l.platform, from); err != nil || v != from {
		t.Fatalf("source schema %d, %v", v, err)
	}
	if _, err := TenantSourceSchema(ctx, l.platform); (from >= minimumUpgradeSchema) != (err == nil) {
		t.Fatalf("public source check at %d: %v", from, err)
	}
	before := map[string]copyState{}
	for _, p := range l.files() {
		s, err := inspectCopy(ctx, p, from, latest)
		must(t, err)
		before[p] = s
	}
	digests := fileDigests(t, l.dir)
	must(t, upgradeFrom(t, l, from))
	after := fileDigests(t, l.dir)
	if len(after) != len(digests) {
		t.Fatal("the upgrade left or removed a file")
	}
	for _, p := range l.files() {
		if after[filepath.Base(p)] == digests[filepath.Base(p)] {
			t.Fatal("a copy was not migrated")
		}
		v, err := TenantSourceSchema(ctx, p)
		if err != nil || v != latest {
			t.Fatalf("upgraded schema %d, %v", v, err)
		}
		s, err := inspectCopy(ctx, p, latest, latest)
		must(t, err)
		if !s.complete || s.role != before[p].role || s.instance != before[p].instance || s.audit != before[p].audit {
			t.Fatal("role, instance or audit changed")
		}
	}
	s, err := inspectCopy(ctx, l.platform, latest, latest)
	must(t, err)
	for _, tn := range s.tenants {
		want := latest
		if tn.State == "deleted" {
			want = from
		}
		if tn.SchemaVersion != want || tn.Generation != 1 {
			t.Fatalf("registry %s records schema %d generation %d", tn.ID, tn.SchemaVersion, tn.Generation)
		}
	}
	// The result is current: a second run is a no-op.
	must(t, UpgradeTenantCopies(ctx, l.platform, l.cells))
	if !sameDigests(after, fileDigests(t, l.dir)) {
		t.Fatal("a current installation was rewritten")
	}
}

func TestUpgradeTenantCopiesCurrentIsNoop(t *testing.T) {
	limitBackup(t)
	_, latest := upgradeSource(t)
	l := newUpgradeLab(t, latest)
	digests := fileDigests(t, l.dir)
	must(t, UpgradeTenantCopies(t.Context(), l.platform, l.cells))
	if !sameDigests(digests, fileDigests(t, l.dir)) {
		t.Fatal("a current installation was rewritten")
	}
}

func TestUpgradeTenantCopiesRefusesBeforeWriting(t *testing.T) {
	limitBackup(t)
	from, latest := upgradeSource(t)
	exec := func(t *testing.T, path string, statements ...string) {
		db, err := store.OpenExisting(t.Context(), path)
		must(t, err)
		conn, err := db.SQL().Conn(t.Context())
		must(t, err)
		for _, s := range statements {
			_, err = conn.ExecContext(t.Context(), s)
			must(t, err)
		}
		must(t, errors.Join(conn.Close(), db.Close()))
	}
	cases := []struct {
		name, code string
		minimum    int
		change     func(*testing.T, *upgradeLab)
	}{
		{"suspended tenant missing", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) { delete(l.cells, "tenant_held") }},
		{"default tenant missing", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) { delete(l.cells, "tenant_default") }},
		{"deleted tenant named", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) {
			l.cells["tenant_gone"] = filepath.Join(l.dir, "gone.db")
			l.writeCell(t, l.cells["tenant_gone"], from, "tenant_gone")
		}},
		{"unknown tenant", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) {
			l.cells["tenant_new"] = filepath.Join(l.dir, "new.db")
			l.writeCell(t, l.cells["tenant_new"], from, "tenant_new")
		}},
		{"cells swapped", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) {
			l.cells["tenant_open"], l.cells["tenant_held"] = l.cells["tenant_held"], l.cells["tenant_open"]
		}},
		{"platform as cell", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) { l.cells["tenant_open"] = l.platform }},
		{"copied cell", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) {
			raw, err := os.ReadFile(l.cells["tenant_open"])
			must(t, err)
			l.cells["tenant_open"] = filepath.Join(l.dir, "copy.db")
			must(t, os.WriteFile(l.cells["tenant_open"], raw, 0o600))
			must(t, os.WriteFile(l.cells["tenant_held"], raw, 0o600))
		}},
		{"hard link", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) {
			alias := filepath.Join(l.dir, "alias.db")
			must(t, os.Link(l.cells["tenant_open"], alias))
			l.cells["tenant_open"] = alias
		}},
		{"sidecar", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) { must(t, os.WriteFile(l.cells["tenant_open"]+"-wal", nil, 0o600)) }},
		{"relative path", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) { l.cells["tenant_open"] = filepath.Base(l.cells["tenant_open"]) }},
		{"registry schema", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) {
			exec(t, l.platform, `UPDATE tenants SET schema_version=schema_version+1 WHERE id='tenant_held'`)
		}},
		{"mixed versions", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) {
			must(t, os.Remove(l.cells["tenant_open"]))
			l.writeCell(t, l.cells["tenant_open"], latest, "tenant_open")
		}},
		{"schema drift", "backup_schema_invalid", 0, func(t *testing.T, l *upgradeLab) {
			exec(t, l.cells["tenant_held"], `CREATE TABLE drift (x INTEGER)`)
		}},
		{"orphan row", upgradeRefused, 0, func(t *testing.T, l *upgradeLab) {
			exec(t, l.platform, `PRAGMA foreign_keys=OFF`, `INSERT INTO tenant_routes(kind,digest,tenant_id,created_ms) VALUES('agent_host',zeroblob(32),'tenant_none',0)`)
		}},
		{"below minimum", "backup_schema_invalid", from + 1, func(*testing.T, *upgradeLab) {}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newUpgradeLab(t, from)
			c.change(t, &l)
			digests := fileDigests(t, l.dir)
			minimum := from
			if c.minimum != 0 {
				minimum = c.minimum
			}
			err := upgradeCopies(t.Context(), l.platform, l.cells, minimum)
			if cause.Of(err).Code != c.code {
				t.Fatalf("got %v (%s), want %s", err, cause.Of(err).Code, c.code)
			}
			if strings.Contains(err.Error(), l.dir) {
				t.Fatal("path exposed")
			}
			if !sameDigests(digests, fileDigests(t, l.dir)) {
				t.Fatal("a refused upgrade changed a file")
			}
		})
	}
}
