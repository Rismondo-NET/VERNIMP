package updater

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// moveHooks stops the helper right after a chosen durable rename, per test
// data directory, as a crash there would.
var moveHooks sync.Map

func init() {
	dispatch := func(to string) error {
		var err error
		moveHooks.Range(func(k, v any) bool {
			if strings.HasPrefix(to, k.(string)) {
				err = v.(func(string) error)(to)
				return false
			}
			return true
		})
		return err
	}
	afterMove.Store(&dispatch)
}

var errRenameCrash = errors.New("simulated crash after a rename")

// onMoves calls f after every durable rename below dir until the returned stop.
func onMoves(dir string, f func(string) error) (stop func()) {
	moveHooks.Store(dir+string(filepath.Separator), f)
	return func() { moveHooks.Delete(dir + string(filepath.Separator)) }
}

// newMemberDB makes one database with its own random key-encryption key,
// instance, audit record and anchor. All of it is made up at test time.
func newMemberDB(ctx context.Context, clk clock.Clock, dbPath, keyPath, instance string) error {
	for _, p := range []string{dbPath, keyPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, fmt.Appendf(nil, "%x", raw), 0o600); err != nil {
		return err
	}
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	v, err := vault.Load(keyPath, 1)
	if err != nil {
		return err
	}
	defer v.Zero()
	if err := (&keystore.Keystore{Vault: v, Clock: clk}).CheckKEK(ctx, db); err != nil {
		return err
	}
	if err := store.CreateInstance(ctx, db.SQL(), instance, clk.Now()); err != nil {
		return err
	}
	aud := audit.New(db, clk)
	if err := aud.Append(ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: instance}); err != nil {
		return err
	}
	head, err := aud.Head(ctx)
	if err != nil {
		return err
	}
	return os.WriteFile(dbPath+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, clk.Now().Unix()), 0o600)
}

// setSeed is a set of three databases (two tenants, the platform) and their
// verified set backup, as file contents, made once per test binary.
type setSeed struct {
	files    map[string][]byte
	instance string
	tenants  []string
}

const setTx = "update_set"

var setTemplate = sync.OnceValues(func() (setSeed, error) {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "vernimp-updater-set-")
	if err != nil {
		return setSeed{}, err
	}
	defer os.RemoveAll(dir)
	seed := setSeed{instance: store.NewID("inst"), tenants: []string{store.NewID("tenant"), store.NewID("tenant")}}
	l := buildSetLab(dir, seed)
	if err := newMemberDB(ctx, l.clk, filepath.Join(dir, platformFile), l.key, seed.instance); err != nil {
		return seed, err
	}
	for _, m := range l.plan.Members[:len(l.plan.Members)-1] {
		key, _, _ := l.keys(m)
		if err := newMemberDB(ctx, l.clk, filepath.Join(dir, filepath.FromSlash(m.Path)), key, m.Instance); err != nil {
			return seed, err
		}
	}
	if err := os.Mkdir(l.dir, 0o700); err != nil {
		return seed, err
	}
	if err := l.set(actionBackup).backup(ctx); err != nil {
		return seed, err
	}
	seed.files = map[string][]byte{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		seed.files[rel], err = os.ReadFile(p)
		return err
	})
	return seed, err
})

type setLab struct {
	clk       *clock.Fake
	data, dir string
	key       string
	t         transaction
	cfg       app.Config
	plan      setPlan
	keys      memberKeys
	instances map[string]string
}

// buildSetLab describes the set below data. The first tenant is the default
// one, in the configured database; the second lives in its generation 1.
func buildSetLab(data string, seed setSeed) *setLab {
	l := &setLab{clk: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), data: data, key: filepath.Join(data, "kek")}
	l.t = transaction{ID: setTx, Instance: seed.instance, Version: "1.0.0"}
	l.dir = filepath.Join(data, setTx)
	l.cfg = app.Config{Database: filepath.Join(data, "vernimp.db"), KEKVersion: 1}
	var tenants []setMember
	for i, id := range seed.tenants {
		p := "vernimp.db"
		if i > 0 {
			p = "tenants/" + id + "/1/cell.db"
		}
		tenants = append(tenants, setMember{Name: tenantMemberName(id), Tenant: id, Path: p, Instance: "inst_" + strings.TrimPrefix(id, "tenant_")})
	}
	slices.SortFunc(tenants, func(a, b setMember) int { return strings.Compare(a.Name, b.Name) })
	l.plan = setPlan{Version: setFormat, ID: setTx, Members: append(tenants, setMember{Name: platformMember, Path: platformFile, Instance: seed.instance})}
	l.keys = func(m setMember) (string, uint32, error) {
		if m.Tenant == "" {
			return l.key, 1, nil
		}
		return filepath.Join(data, "keys", m.Tenant), 1, nil
	}
	return l
}

func (l *setLab) set(action string) *fileSet {
	t := l.t
	t.Action = action
	if action != actionBackup {
		t.Archive = setReceiptFile
	}
	plan := l.plan
	return &fileSet{clk: l.clk, cfg: l.cfg, t: t, dir: l.dir, data: l.data, key: l.key, keys: l.keys, plan: l.plan,
		discover: func(context.Context) (*setPlan, error) { return &plan, nil }}
}

func (l *setLab) databases() []string {
	var out []string
	for _, m := range l.plan.Members {
		out = append(out, filepath.Join(l.data, filepath.FromSlash(m.Path)))
	}
	return out
}

func newSetLab(t *testing.T) *setLab {
	t.Helper()
	seed, err := setTemplate()
	must(t, err)
	data := t.TempDir()
	for rel, b := range seed.files {
		p := filepath.Join(data, rel)
		must(t, os.MkdirAll(filepath.Dir(p), 0o700))
		must(t, os.WriteFile(p, b, 0o600))
	}
	return buildSetLab(data, seed)
}

// candidateWritesAll is the new version using every database of the set.
func (l *setLab) candidateWritesAll(t *testing.T, action string) {
	t.Helper()
	for i, p := range l.databases() {
		db, err := store.Open(t.Context(), p)
		must(t, err)
		must(t, audit.New(db, l.clk).Append(t.Context(), audit.Event{Actor: "system", Action: action, ObjectType: "instance", ObjectID: l.plan.Members[i].Instance}))
		must(t, db.Close())
	}
}

func (l *setLab) assertRestored(t *testing.T, step string, gone ...string) {
	t.Helper()
	for _, p := range l.databases() {
		for _, action := range gone {
			if n := auditCount(t, t.Context(), p, action); n != 0 {
				t.Fatalf("%s: %s still holds %s (%d)", step, filepath.Base(p), action, n)
			}
		}
		if n := auditCount(t, t.Context(), p, "update.rollback_restored"); n != 1 {
			t.Fatalf("%s: %s has %d rollback markers", step, filepath.Base(p), n)
		}
	}
}

func TestSetBackupWritesTheLayoutAndRollbackRestoresEveryMember(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l := newSetLab(t)
	var want []string
	for _, m := range l.plan.Members {
		want = append(want, m.Name+"/", m.Name+"/before.vbackup")
	}
	sameTree(t, "set backup", tree(t, l.dir), append(want, setPlanFile, setReceiptFile)...)
	// A second backup call checks the receipt and changes nothing.
	before := tree(t, l.dir)
	must(t, l.set(actionBackup).backup(ctx))
	sameTree(t, "backup re-entry", tree(t, l.dir), before...)

	l.candidateWritesAll(t, "candidate.wrote")
	f, err := l.set(actionInspect).inspect(ctx)
	must(t, err)
	if !f.ArchiveOK || f.Class != "new" || f.Members["new"] != 3 || f.Instance != l.t.Instance {
		t.Fatalf("facts before rollback %+v", f)
	}
	must(t, l.set(actionRestore).rollback(ctx))
	l.assertRestored(t, "rollback", "candidate.wrote")
	for _, m := range l.plan.Members {
		if n := auditCount(t, ctx, filepath.Join(l.dir, m.Name, "failed.db"), "candidate.wrote"); n != 1 {
			t.Fatalf("%s: the candidate's database was not kept (%d)", m.Name, n)
		}
	}
	must(t, l.set(actionRestore).rollback(ctx))
	l.assertRestored(t, "re-entry", "candidate.wrote")
	f, err = l.set(actionInspect).inspect(ctx)
	must(t, err)
	if f.Class != "backup" || f.Members["backup"] != 3 || f.Detail != "" {
		t.Fatalf("facts after rollback %+v", f)
	}
	// A candidate that runs again (recover forward) is rolled back as a new
	// generation of every member.
	l.candidateWritesAll(t, "candidate.second")
	must(t, l.set(actionRestore).rollback(ctx))
	l.assertRestored(t, "second generation", "candidate.wrote", "candidate.second")
	for _, m := range l.plan.Members {
		if _, err := os.Lstat(filepath.Join(l.dir, m.Name, "g1", "restore-ready")); err != nil {
			t.Fatalf("%s: no second generation: %v", m.Name, err)
		}
	}
}

// Rollback is all-or-nothing: a crash after any rename leaves files that a
// re-run finishes into one restored set, never a mix as the end state.
func TestSetRollbackFinishesAfterACrashAtEveryRename(t *testing.T) {
	limitRollback(t)
	t.Run("candidate writes", func(t *testing.T) { checkSetRollbackMoves(t, true) })
	t.Run("no candidate writes", func(t *testing.T) { checkSetRollbackMoves(t, false) })
}

func checkSetRollbackMoves(t *testing.T, writes bool) {
	ctx := t.Context()
	prepare := func() *setLab {
		l := newSetLab(t)
		if writes {
			l.candidateWritesAll(t, "candidate.wrote")
		}
		return l
	}
	l := prepare()
	var want, published []string
	for _, db := range l.databases() {
		want = append(want, db+".audit-anchor", db)
	}
	total := 0
	stop := onMoves(l.data, func(to string) error {
		total++
		if slices.Contains(want, to) {
			published = append(published, to)
		}
		return nil
	})
	err := l.set(actionRestore).rollback(ctx)
	stop()
	must(t, err)
	if !slices.Equal(published, want) || published[len(published)-1] != filepath.Join(l.data, platformFile) {
		t.Fatalf("expected tenant anchors and databases then platform last; published %v", published)
	}
	t.Logf("a set rollback makes %d durable renames; each is a crash point", total)
	for crashAt := 1; crashAt <= total; crashAt++ {
		l := prepare()
		n := 0
		var at string
		stop := onMoves(l.data, func(to string) error {
			if n++; n == crashAt {
				at, _ = filepath.Rel(l.data, to)
				return errRenameCrash
			}
			return nil
		})
		err := l.set(actionRestore).rollback(ctx)
		stop()
		if !errors.Is(err, errRenameCrash) {
			t.Fatalf("crash %d: %v", crashAt, err)
		}
		// A uniform class can occur even mid-publication. No interrupted
		// rollback_data has proved the whole set, even after the last move.
		f, err := l.set(actionInspect).inspect(ctx)
		must(t, err)
		if len(f.Members) > 1 && f.Class != "mixed" {
			t.Fatalf("crash %d after %s: expected mixed, got %+v", crashAt, at, f)
		}
		if filepath.Join(l.data, at) == l.databases()[0] && writes && (f.Class != "mixed" || f.Members["backup"] != 1 || f.Members["new"] != 2) {
			t.Fatalf("after first database publication: %+v", f)
		}
		o := goodObservation()
		o.Journal.Archive, o.Journal.Failed, o.Facts = setReceiptFile, PhaseUndoData, f
		if no := decide(o, ChoiceRollback); len(no) != 0 {
			t.Fatalf("crash %d after %s: rollback refused: %v", crashAt, at, no)
		}
		if no := decide(o, ChoiceForward); !slices.Contains(no, unfinishedSetReason) {
			t.Fatalf("crash %d after %s (%s): missing forward restriction: %v", crashAt, at, f.Class, no)
		}
		must(t, l.set(actionRestore).rollback(ctx))
		l.assertRestored(t, fmt.Sprintf("crash %d after %s", crashAt, filepath.ToSlash(at)), "candidate.wrote")
	}
}

// A crash at any rename of the backup is finished by a re-run, and the
// receipt it then writes verifies.
func TestSetBackupFinishesAfterACrashAtEveryRename(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	fresh := func() *setLab {
		l := newSetLab(t)
		must(t, os.RemoveAll(l.dir))
		must(t, os.Mkdir(l.dir, 0o700))
		return l
	}
	l := fresh()
	total := 0
	stop := onMoves(l.data, func(string) error { total++; return nil })
	must(t, l.set(actionBackup).backup(ctx))
	stop()
	if total != len(l.plan.Members)+2 {
		t.Fatalf("a set backup made %d renames", total)
	}
	t.Logf("a set backup makes %d durable renames; each is a crash point", total)
	for crashAt := 1; crashAt <= total; crashAt++ {
		l := fresh()
		n := 0
		stop := onMoves(l.data, func(string) error {
			if n++; n == crashAt {
				return errRenameCrash
			}
			return nil
		})
		err := l.set(actionBackup).backup(ctx)
		stop()
		if !errors.Is(err, errRenameCrash) {
			t.Fatalf("crash %d: %v", crashAt, err)
		}
		must(t, l.set(actionBackup).backup(ctx))
		if _, err := l.set(actionRestore).readReceipt(t.Context()); err != nil {
			t.Fatalf("crash %d: %v", crashAt, err)
		}
	}
}

// One damaged member archive stops the backup before the update starts: no
// receipt, so the helper reports no archive and root aborts.
func TestSetBackupStopsOnOneDamagedArchive(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l := newSetLab(t)
	must(t, os.RemoveAll(l.dir))
	must(t, os.Mkdir(l.dir, 0o700))
	// The backup stops right after the last member archive, before verification.
	n := 0
	stop := onMoves(l.data, func(string) error {
		if n++; n == 1+len(l.plan.Members) {
			return errRenameCrash
		}
		return nil
	})
	if err := l.set(actionBackup).backup(ctx); !errors.Is(err, errRenameCrash) {
		t.Fatal(err)
	}
	stop()
	victim := filepath.Join(l.dir, l.plan.Members[0].Name, "before.vbackup")
	raw, err := os.ReadFile(victim)
	must(t, err)
	raw[len(raw)/2] ^= 0xff
	must(t, os.WriteFile(victim, raw, 0o600))
	if err := l.set(actionBackup).backup(ctx); !errors.Is(err, errSetArchive) {
		t.Fatalf("a damaged member archive: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(l.dir, setReceiptFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a receipt was written for a damaged set: %v", err)
	}
	res := helperResult{}
	if err := l.set(actionBackup).run(ctx, &res); err == nil || res.Archive != "" {
		t.Fatalf("the helper reported %q: %v", res.Archive, err)
	}

	// A member that cannot be archived at all (its anchor is gone) stops it too.
	l2 := newSetLab(t)
	must(t, os.RemoveAll(l2.dir))
	must(t, os.Mkdir(l2.dir, 0o700))
	must(t, os.Remove(filepath.Join(l2.data, filepath.FromSlash(l2.plan.Members[1].Path))+".audit-anchor"))
	if err := l2.set(actionBackup).backup(ctx); err == nil {
		t.Fatal("a member without its anchor was backed up")
	}
	if _, err := os.Lstat(filepath.Join(l2.dir, setReceiptFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a receipt was written for an incomplete set: %v", err)
	}
}

// A damaged archive found at rollback stops it before any live file moves.
func TestSetRollbackRefusesADamagedArchiveBeforeChangingAnything(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l := newSetLab(t)
	l.candidateWritesAll(t, "candidate.wrote")
	victim := filepath.Join(l.dir, platformMember, "before.vbackup")
	raw, err := os.ReadFile(victim)
	must(t, err)
	raw[len(raw)-1] ^= 0xff
	must(t, os.WriteFile(victim, raw, 0o600))
	before := tree(t, l.data)
	if err := l.set(actionRestore).rollback(ctx); !errors.Is(err, errSetArchive) {
		t.Fatalf("rolled back with a damaged archive: %v", err)
	}
	sameTree(t, "refused rollback", tree(t, l.data), before...)
	for _, p := range l.databases() {
		if n := auditCount(t, ctx, p, "candidate.wrote"); n != 1 {
			t.Fatalf("%s was changed by a refused rollback", filepath.Base(p))
		}
	}
	f, err := l.set(actionInspect).inspect(ctx)
	must(t, err)
	if f.ArchiveOK || f.Detail == "" {
		t.Fatalf("facts with a damaged archive %+v", f)
	}
}

func TestSetReceiptIsRefusedWhenChanged(t *testing.T) {
	limitRollback(t)
	l := newSetLab(t)
	path := filepath.Join(l.dir, setReceiptFile)
	good, err := os.ReadFile(path)
	must(t, err)
	var r setReceipt
	must(t, json.Unmarshal(good, &r))
	edits := map[string]func(*setReceipt){
		"dropped member": func(r *setReceipt) { r.Members = r.Members[1:] },
		"other path":     func(r *setReceipt) { r.Members[0].Path = "../elsewhere.db" },
		"other digest":   func(r *setReceipt) { r.Members[1].SHA256 = strings.Repeat("0", 64) },
		"other version":  func(r *setReceipt) { r.Server = "0.9.0" },
		"other key":      func(r *setReceipt) { r.KeyVersion = 2 },
	}
	for name, edit := range edits {
		c := r
		c.Members = slices.Clone(r.Members)
		edit(&c)
		raw, err := json.Marshal(c)
		must(t, err)
		must(t, os.WriteFile(path, raw, 0o600))
		if _, err := l.set(actionRestore).readReceipt(t.Context()); !errors.Is(err, errSetReceipt) {
			t.Fatalf("%s: %v", name, err)
		}
		// Even re-signed with the right key, a receipt must have the shapes of a
		// discovery and name this transaction. (A roster re-signed with the
		// installation key is authentic by definition: the key is the anchor.)
		if name == "other path" || name == "other version" {
			signed, err := l.set(actionRestore).sign(c)
			must(t, err)
			must(t, os.WriteFile(path, signed, 0o600))
			if _, err := l.set(actionRestore).readReceipt(t.Context()); !errors.Is(err, errSetReceipt) {
				t.Fatalf("%s, signed: %v", name, err)
			}
		}
	}
	must(t, os.WriteFile(path, good, 0o600))
	if _, err := l.set(actionRestore).readReceipt(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Another installation key does not verify it.
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	must(t, os.WriteFile(l.key, fmt.Appendf(nil, "%x", raw), 0o600))
	if _, err := l.set(actionRestore).readReceipt(t.Context()); !errors.Is(err, errSetReceipt) {
		t.Fatalf("another key: %v", err)
	}
}

// The journal and the transaction directory must agree on the kind of backup.
func TestFindSetKeepsCombinedAndSetApart(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l := newLab(t)
	must(t, l.db.Close())
	tx := l.tx
	for _, action := range []string{actionRestore, actionInspect} {
		tx.Action, tx.Archive = action, ""
		if s, err := findSet(ctx, l.clk, l.cfg, tx, l.dir, l.key, nil); s != nil || err != nil {
			t.Fatalf("combined %s: %v %v", action, s, err)
		}
	}
	tx.Action, tx.Archive = actionBackup, ""
	if s, err := findSet(ctx, l.clk, l.cfg, tx, l.dir, l.key, nil); s != nil || err != nil {
		t.Fatalf("combined backup: %v %v", s, err)
	}
	tx.Archive = "before.vbackup"
	if _, err := findSet(ctx, l.clk, l.cfg, tx, l.dir, l.key, nil); err == nil {
		t.Fatal("a transaction naming the single archive was taken")
	}
	tx.Action, tx.Archive = actionRestore, setReceiptFile
	if s, err := findSet(ctx, l.clk, l.cfg, tx, l.dir, l.key, nil); err != nil || s == nil {
		t.Fatalf("set restore: %v", err)
	} else if err := s.rollback(ctx); !errors.Is(err, errSetReceipt) {
		t.Fatalf("a set restore without a receipt: %v", err)
	}
	must(t, os.WriteFile(filepath.Join(l.dir, setReceiptFile), []byte("{}"), 0o600))
	tx.Archive = ""
	if _, err := findSet(ctx, l.clk, l.cfg, tx, l.dir, l.key, nil); err == nil {
		t.Fatal("a combined journal restored over a set directory")
	}
	tx.Action = actionBackup
	if _, err := findSet(ctx, l.clk, l.cfg, tx, l.dir, l.key, nil); err == nil {
		t.Fatal("a combined backup accepted a set directory")
	}
}

// splitFiles writes a platform and two tenant databases with their roles, as
// tenants turned on would leave them. platformState and defaultRole let a test
// stop the switch half way.
func splitFiles(t *testing.T, preparing, flipped bool, cellPlatform string) (*setLab, []string) {
	t.Helper()
	ctx := t.Context()
	data := t.TempDir()
	seed := setSeed{instance: store.NewID("inst"), tenants: []string{store.NewID("tenant"), store.NewID("tenant")}}
	l := buildSetLab(data, seed)
	must(t, newMemberDB(ctx, l.clk, filepath.Join(data, platformFile), l.key, seed.instance))
	pdb, err := store.Open(ctx, filepath.Join(data, platformFile))
	must(t, err)
	defer pdb.Close()
	combined, prep := store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}
	must(t, store.SetDatabaseRole(ctx, pdb.SQL(), combined, prep))
	if !preparing {
		must(t, store.SetDatabaseRole(ctx, pdb.SQL(), prep, store.DatabaseRole{Role: "platform"}))
	}
	for i, id := range seed.tenants {
		p := filepath.Join(data, "vernimp.db")
		if i > 0 {
			p = filepath.Join(data, "tenants", id, "1", "cell.db")
		}
		key, _, _ := l.keys(setMember{Tenant: id})
		must(t, newMemberDB(ctx, l.clk, p, key, "inst_"+strings.TrimPrefix(id, "tenant_")))
		db, err := store.Open(ctx, p)
		must(t, err)
		schema, err := store.SchemaVersion(ctx, db.SQL())
		must(t, err)
		link := seed.instance
		if i > 0 && cellPlatform != "" {
			link = cellPlatform
		}
		if i > 0 || flipped {
			must(t, store.SetDatabaseRole(ctx, db.SQL(), combined, store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: link}))
		}
		must(t, db.Close())
		must(t, store.CreateTenant(ctx, pdb.SQL(), store.Tenant{ID: id, Name: "Tenant " + strings.TrimPrefix(id, "tenant_")[:6], Default: i == 0, Created: l.clk.Now(), SchemaVersion: schema}))
	}
	must(t, os.Mkdir(l.dir, 0o700))
	return l, seed.tenants
}

func TestDiscoverSetReadsTheRegistryAndRefusesWithoutKeys(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l, _ := splitFiles(t, false, true, "")
	tx := l.t
	tx.Action = actionBackup
	plan, err := discoverSet(ctx, l.cfg, tx)
	must(t, err)
	if plan == nil || !slices.Equal(plan.Members, l.plan.Members) {
		t.Fatalf("plan\n got  %+v\n want %+v", plan, l.plan.Members)
	}
	if !l.set(actionBackup).validPlan(ctx, *plan) {
		t.Fatal("the discovered plan does not pass its own check")
	}
	// The released helper has no key for a member archive: it refuses before
	// anything is written.
	s, err := findSet(ctx, l.clk, l.cfg, tx, l.dir, l.key, productionKeys)
	must(t, err)
	res := helperResult{}
	if err := s.run(ctx, &res); !errors.Is(err, errSetUnsupported) || res.Archive != "" {
		t.Fatalf("a set without member keys: %q %v", res.Archive, err)
	}
	sameTree(t, "refused set backup", tree(t, l.dir))
	if slices.Contains(capabilities(), CapabilityDatabaseSets) {
		t.Fatal("the report claims sets while the helper refuses them")
	}
}

func TestDiscoverSetDefaultGeneration(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l, ids := splitFiles(t, false, true, "")
	platform := filepath.Join(l.data, platformFile)
	db, err := store.OpenExisting(ctx, platform)
	must(t, err)
	row, err := store.GetTenant(ctx, db.SQL(), ids[0])
	must(t, err)
	must(t, db.Tx(ctx, func(tx *sql.Tx) error {
		return store.PublishTenantGeneration(ctx, tx, row.ID, 1, 2, row.SchemaVersion)
	}))
	now := l.clk.Now()
	must(t, store.ChangeTenantState(ctx, db.SQL(), ids[1], "active", "suspended", now))
	gone := store.NewID("tenant")
	must(t, store.CreateTenant(ctx, db.SQL(), store.Tenant{ID: gone, Name: "Retired", Created: now, SchemaVersion: row.SchemaVersion}))
	must(t, store.ChangeTenantState(ctx, db.SQL(), gone, "active", "suspended", now))
	must(t, store.ChangeTenantState(ctx, db.SQL(), gone, "suspended", "deleting", now))
	must(t, db.Tx(ctx, func(tx *sql.Tx) error {
		return store.TombstoneTenant(ctx, tx, gone, now.Add(31*24*time.Hour))
	}))
	must(t, db.Close())
	if plan, err := discoverSet(ctx, l.cfg, l.t); plan != nil || !errors.Is(err, errSetMismatch) {
		t.Fatal("missing generation fell back to the original default")
	}
	rel := "tenants/" + row.ID + "/2/cell.db"
	file := filepath.Join(l.data, filepath.FromSlash(rel))
	instance := store.NewID("inst")
	must(t, newMemberDB(ctx, l.clk, file, filepath.Join(l.data, "new-key"), instance))
	db, err = store.OpenExisting(ctx, file)
	must(t, err)
	must(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "tenant", TenantID: row.ID, PlatformInstanceID: l.t.Instance}))
	must(t, db.Close())
	plan, err := discoverSet(ctx, l.cfg, l.t)
	must(t, err)
	for i, m := range l.plan.Members {
		if m.Tenant == row.ID {
			l.plan.Members[i].Path, l.plan.Members[i].Instance = rel, instance
		}
	}
	if plan == nil || !slices.Equal(plan.Members, l.plan.Members) || !l.set(actionBackup).validPlan(ctx, *plan) {
		t.Fatal("expected the current default, suspended sibling and platform only")
	}
	bad := setPlan{Version: plan.Version, ID: plan.ID}
	for _, m := range plan.Members {
		if m.Tenant == row.ID {
			continue
		}
		if m.Tenant == ids[1] {
			m.Path = "tenants/" + m.Tenant + "/2/cell.db"
			must(t, os.MkdirAll(filepath.Dir(filepath.Join(l.data, filepath.FromSlash(m.Path))), 0o700))
		}
		bad.Members = append(bad.Members, m)
	}
	if l.set(actionRestore).validPlan(ctx, bad) {
		t.Fatal("a later sibling generation stood in for the missing default")
	}
	db, err = store.OpenExisting(ctx, platform)
	must(t, err)
	_, err = db.SQL().ExecContext(ctx, `UPDATE tenants SET is_default=0 WHERE id=?`, row.ID)
	must(t, err)
	must(t, db.Close())
	if _, err := discoverSet(ctx, l.cfg, l.t); !errors.Is(err, errSetMismatch) {
		t.Fatal("configured tenant accepted without registry default")
	}
}

func TestSetCellPathKeepsUpdaterLimits(t *testing.T) {
	base := filepath.Join(t.TempDir(), "custom.db")
	id := store.NewID("tenant")
	for _, row := range []store.Tenant{
		{ID: "cell-000", Default: true, Generation: 1},
		{ID: id, Default: true, Generation: 0},
		{ID: id, Generation: 1000000000},
	} {
		if row.Generation > 1 {
			must(t, os.MkdirAll(filepath.Join(filepath.Dir(base), "tenants", id, "1000000000"), 0o700))
		}
		if got, err := setCellPath(base, row); got != "" || !errors.Is(err, errSetMismatch) {
			t.Fatalf("unexpected path %q for %+v", got, row)
		}
	}
}

func TestSetRejectsLinkedDirectory(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l, _ := splitFiles(t, false, true, "")
	link := func(data string) {
		dir := filepath.Join(data, "tenants")
		must(t, os.Rename(dir, dir+"-real"))
		must(t, os.Symlink(dir+"-real", dir))
	}
	link(l.data)
	if _, err := discoverSet(ctx, l.cfg, l.t); !errors.Is(err, errSetMismatch) {
		t.Fatal("discovery followed a directory link")
	}
	l = newSetLab(t)
	link(l.data)
	if err := l.set(actionRestore).rollback(ctx); !errors.Is(err, errSetReceipt) {
		t.Fatalf("rollback through a directory link: %v", err)
	}
}

func TestSetReceiptDefaultGeneration(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l := newSetLab(t)
	s := l.set(actionRestore)
	must(t, os.Rename(l.cfg.Database, l.cfg.Database+".held"))
	r, err := s.readReceipt(ctx) // Original v1 rollback between renames.
	must(t, err)
	var id string
	for i, m := range r.Members {
		if m.Path == filepath.Base(l.cfg.Database) {
			id = m.Tenant
			r.Members[i].Path = "tenants/" + id + "/2/cell.db"
		}
	}
	dir := filepath.Join(l.data, "tenants", id, "2")
	must(t, os.MkdirAll(dir, 0o700))
	raw, err := s.sign(r)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(l.dir, setReceiptFile), raw, 0o600))
	if _, err := s.readReceipt(ctx); !errors.Is(err, errSetReceipt) {
		t.Fatal("no evidence for the default in an all-generation roster")
	}
	// In the existing combined-file fixture only the retired original needs
	// a real tenant role. The current default and platform are both absent.
	must(t, newMemberDB(ctx, l.clk, l.cfg.Database, filepath.Join(l.data, "old-key"), store.NewID("inst")))
	db, err := store.OpenExisting(ctx, l.cfg.Database)
	must(t, err)
	must(t, store.SetDatabaseRole(ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: l.t.Instance}))
	must(t, db.Close())
	must(t, os.Rename(filepath.Join(l.data, platformFile), filepath.Join(l.data, "platform.held")))
	must(t, s.rollback(ctx))
	must(t, s.rollback(ctx))
	if n := auditCount(t, ctx, filepath.Join(dir, "cell.db"), "update.rollback_restored"); n != 1 {
		t.Fatalf("new default rollback markers: %d", n)
	}
	if n := auditCount(t, ctx, l.cfg.Database, "update.rollback_restored"); n != 0 {
		t.Fatal("replaced the original default")
	}
}

func TestDiscoverSetDuringAndAroundTheSwitch(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	// Before the switch committed: the configured database is still combined,
	// and the platform file is a leftover that the server discards. Combined.
	l, _ := splitFiles(t, true, false, "")
	if plan, err := discoverSet(ctx, l.cfg, l.t); plan != nil || err != nil {
		t.Fatalf("combined with a preparing platform file: %+v %v", plan, err)
	}
	// After it committed, before the platform was finished: refused.
	l, _ = splitFiles(t, true, true, "")
	if _, err := discoverSet(ctx, l.cfg, l.t); !errors.Is(err, errSetMismatch) {
		t.Fatalf("a preparing platform after the switch: %v", err)
	}
	// A cell linked to another installation: refused.
	l, _ = splitFiles(t, false, true, "inst_elsewhere")
	if _, err := discoverSet(ctx, l.cfg, l.t); !errors.Is(err, errSetMismatch) {
		t.Fatalf("a cell of another platform: %v", err)
	}
	// A registered tenant without its file: refused.
	l, ids := splitFiles(t, false, true, "")
	must(t, os.Rename(filepath.Join(l.data, "tenants", ids[1], "1", "cell.db"), filepath.Join(l.data, "aside.db")))
	if _, err := discoverSet(ctx, l.cfg, l.t); !errors.Is(err, errSetMismatch) {
		t.Fatalf("a missing cell: %v", err)
	}
}

func TestStatusReportIsAddedWithoutChangingTheStatus(t *testing.T) {
	t.Parallel()
	s := updates.Status{RequestID: "update_x", State: updates.Installing, Installed: "1.0.0", ChangedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	plain, err := updates.MarshalStatus(s, nil)
	must(t, err)
	got, err := marshalStatus(s, nil, nil)
	must(t, err)
	if !bytes.Equal(plain, got) {
		t.Fatalf("without a report the status changed:\n%s\n%s", plain, got)
	}
	r := &Report{Executable: strings.Repeat("ab", 32), Capabilities: []string{CapabilityDatabaseSets}}
	got, err = marshalStatus(s, nil, r)
	must(t, err)
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, updates.StatusFile), got, 0o600))
	read, err := updates.ReadStatus(dir)
	must(t, err)
	if read.RequestID != s.RequestID || read.State != s.State || read.Installed != s.Installed || !read.ChangedAt.Equal(s.ChangedAt) || read.Candidate != nil {
		t.Fatalf("the server's reader sees %+v", read)
	}
	status, report, err := updates.ReadStatusWithReport(dir)
	must(t, err)
	if status.RequestID != s.RequestID || report == nil || report.Executable != r.Executable || !slices.Equal(report.Capabilities, r.Capabilities) {
		t.Fatal("status and updater report did not round-trip together")
	}
	for _, raw := range []string{`null`, `false`, `{}`, `{"executableSha256":"bad","capabilities":[]}`, `{"executableSha256":"` + r.Executable + `","capabilities":null}`} {
		broken := append(bytes.Clone(plain[:len(plain)-1]), `,"updater":`+raw+`}`...)
		must(t, os.WriteFile(filepath.Join(dir, updates.StatusFile), broken, 0o600))
		status, report, err := updates.ReadStatusWithReport(dir)
		must(t, err)
		if report != nil || status.RequestID != s.RequestID || status.State != s.State {
			t.Fatal("invalid optional report changed status recovery or was accepted")
		}
	}
	must(t, os.WriteFile(filepath.Join(dir, updates.StatusFile), plain, 0o600))
	legacy, absent, err := updates.ReadStatusWithReport(dir)
	must(t, err)
	if absent != nil || legacy.RequestID != s.RequestID {
		t.Fatal("legacy status must not attest updater capabilities")
	}
	var wire struct {
		Updater Report `json:"updater"`
	}
	must(t, json.Unmarshal(got, &wire))
	if wire.Updater.Executable != r.Executable || !slices.Equal(wire.Updater.Capabilities, r.Capabilities) {
		t.Fatalf("report on the wire: %s", got)
	}
	if self := selfReport(); self == nil || len(self.Executable) != 64 || self.Capabilities == nil {
		t.Fatalf("the running test binary was not described: %+v", self)
	}
}

func TestRecoverAcceptsAMixedSetOnlyForRollback(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"before.vbackup", setReceiptFile} {
		if !recordedArchive(name) {
			t.Fatal(name)
		}
	}
	if recordedArchive("") || recordedArchive("other.vbackup") || setArchive("before.vbackup") != "" || setArchive(setReceiptFile) != setReceiptFile {
		t.Fatal("recorded archive names")
	}
	o := goodObservation()
	o.Journal.Archive, o.Journal.Failed = setReceiptFile, PhaseUndoLink
	if no := decide(o, ChoiceForward); len(no) != 0 {
		t.Fatalf("forward refused before publication: %v", no)
	}
	o.Facts = &Facts{ArchiveOK: true, Class: "mixed", Members: map[string]int{"backup": 1, "new": 2}}
	if no := decide(o, ChoiceForward); len(no) != 1 || !strings.Contains(no[0], "mixed") {
		t.Fatalf("expected only a mixed-set refusal, got %v", no)
	}
	if no := decide(o, ChoiceRollback); len(no) != 0 {
		t.Fatalf("rollback of a half-restored set refused: %v", no)
	}
}
