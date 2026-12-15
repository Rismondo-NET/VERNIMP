package updater

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// rollbackLimit caps concurrent SQLite/backup tests in one test binary to 2:
// under -race, higher intra-package concurrency contends on modernc.org/sqlite's
// process-wide allocator/mutex locks and slows both wall time and CPU time.
var rollbackLimit = make(chan struct{}, 2)

func limitRollback(t *testing.T) {
	t.Helper()
	t.Parallel()
	rollbackLimit <- struct{}{}
	t.Cleanup(func() { <-rollbackLimit })
}

// lab is a real database with its audit anchor, its key file and the pre-update
// archive of one transaction, in a temporary data directory.
type lab struct {
	clk               *clock.Fake
	data, dbPath, key string
	instance          string
	tx                transaction
	dir, archive      string
	cfg               app.Config
	db                *store.DB
	aud               *audit.Writer
}

type labSeed struct {
	instance string
	key      []byte
	emptyDB  []byte
	db       []byte
	anchor   []byte
	archive  []byte
}

// labTemplate builds one clean pre-update database, audit anchor, test KEK and
// authenticated archive once per test binary. Each test copies those bytes into
// its own isolated t.TempDir and opens an independent database handle, so every
// rollback/inspect assertion runs for real without repeating backup.Create's
// schema-reference rebuilds on every setup.
var labTemplate = sync.OnceValues(func() (labSeed, error) {
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	dir, err := os.MkdirTemp("", "vernimp-updater-lab-")
	if err != nil {
		return labSeed{}, err
	}
	defer os.RemoveAll(dir)
	dbPath, keyPath := filepath.Join(dir, "vernimp.db"), filepath.Join(dir, "kek")
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return labSeed{}, err
	}
	keyBytes := fmt.Appendf(nil, "%x", raw)
	if err := os.WriteFile(keyPath, keyBytes, 0o600); err != nil {
		return labSeed{}, err
	}
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		return labSeed{}, err
	}
	if err := db.Close(); err != nil {
		return labSeed{}, err
	}
	emptyDB, err := os.ReadFile(dbPath)
	if err != nil {
		return labSeed{}, err
	}
	db, err = store.Open(ctx, dbPath)
	if err != nil {
		return labSeed{}, err
	}
	v, err := vault.Load(keyPath, 1)
	if err != nil {
		_ = db.Close()
		return labSeed{}, err
	}
	ks := &keystore.Keystore{Vault: v, Clock: clk}
	if err := ks.CheckKEK(ctx, db); err != nil {
		_ = db.Close()
		return labSeed{}, err
	}
	instance := store.NewID("inst")
	if err := store.CreateInstance(ctx, db.SQL(), instance, clk.Now()); err != nil {
		_ = db.Close()
		return labSeed{}, err
	}
	aud := audit.New(db, clk)
	if err := aud.Append(ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: instance}); err != nil {
		_ = db.Close()
		return labSeed{}, err
	}
	head, err := aud.Head(ctx)
	if err != nil {
		_ = db.Close()
		return labSeed{}, err
	}
	anchorBytes := fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, clk.Now().Unix())
	if err := os.WriteFile(dbPath+".audit-anchor", anchorBytes, 0o600); err != nil {
		_ = db.Close()
		return labSeed{}, err
	}
	txDir := filepath.Join(dir, "update_abc")
	if err := os.Mkdir(txDir, 0o700); err != nil {
		_ = db.Close()
		return labSeed{}, err
	}
	rec, err := backup.Create(ctx, backup.CreateOptions{Database: dbPath, Out: txDir, ServerVersion: "1.0.0", KEKFile: keyPath, KEKVersion: 1, Clock: clk})
	if err != nil {
		_ = db.Close()
		return labSeed{}, err
	}
	if err := db.Close(); err != nil {
		return labSeed{}, err
	}
	dbBytes, err := os.ReadFile(dbPath)
	if err != nil {
		return labSeed{}, err
	}
	archiveBytes, err := os.ReadFile(filepath.Join(txDir, rec.Name))
	if err != nil {
		return labSeed{}, err
	}
	return labSeed{
		instance: instance,
		key:      keyBytes,
		emptyDB:  emptyDB,
		db:       dbBytes,
		anchor:   anchorBytes,
		archive:  archiveBytes,
	}, nil
})

func newLab(t *testing.T) *lab {
	t.Helper()
	ctx := t.Context()
	seed, err := labTemplate()
	must(t, err)
	l := &lab{
		clk:      clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)),
		instance: seed.instance,
	}
	l.data = t.TempDir()
	l.dbPath, l.key = filepath.Join(l.data, "vernimp.db"), filepath.Join(l.data, "kek")
	must(t, os.WriteFile(l.key, seed.key, 0o600))
	must(t, os.WriteFile(l.dbPath, seed.db, 0o600))
	must(t, os.WriteFile(l.dbPath+".audit-anchor", seed.anchor, 0o600))
	db, err := store.Open(ctx, l.dbPath)
	must(t, err)
	l.db = db
	t.Cleanup(func() { _ = l.db.Close() })
	l.aud = audit.New(db, l.clk)
	l.tx = transaction{ID: "update_abc", Instance: l.instance, Version: "1.0.0", Action: actionRestore}
	l.dir = filepath.Join(l.data, l.tx.ID)
	must(t, os.Mkdir(l.dir, 0o700))
	l.archive = filepath.Join(l.dir, "before.vbackup")
	must(t, os.WriteFile(l.archive, seed.archive, 0o600))
	l.cfg = app.Config{Database: l.dbPath, KEKVersion: 1}
	return l
}

// stage is the staged copy that the restore-ready receipt of the first
// generation names.
func (l *lab) stage(t *testing.T) string {
	t.Helper()
	rec, have, err := readReceipt(l.dir)
	must(t, err)
	if !have {
		t.Fatal("no restore-ready receipt")
	}
	return filepath.Join(l.dir, rec.Stage)
}

// candidateWrites is what the new version does after the backup.
func (l *lab) candidateWrites(t *testing.T) {
	t.Helper()
	must(t, l.db.Tx(t.Context(), func(q *sql.Tx) error {
		return l.aud.AppendTx(t.Context(), q, audit.Event{Actor: "system", Action: "candidate.wrote", ObjectType: "instance", ObjectID: l.instance})
	}))
}

func auditCount(t *testing.T, ctx context.Context, path, action string) int {
	t.Helper()
	db, err := store.OpenSnapshot(ctx, path)
	must(t, err)
	defer db.Close()
	var n int
	must(t, db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action=?`, action).Scan(&n))
	return n
}

func TestRollbackFilesRestoresTheBackupAndKeepsTheFailedDatabase(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	must(t, os.WriteFile(l.dbPath+"-wal", []byte("stale wal"), 0o600))
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if _, err := os.Stat(l.dbPath + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("stale WAL left beside restored DB: %v", err)
	}
	if n := auditCount(t, ctx, l.dbPath, "candidate.wrote"); n != 0 {
		t.Fatalf("candidate write survived rollback: %d", n)
	}
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
		t.Fatalf("rollback event count %d", n)
	}
	if n := auditCount(t, ctx, filepath.Join(l.dir, "failed.db"), "candidate.wrote"); n != 1 {
		t.Fatalf("failed DB not retained: %d", n)
	}
}

// Re-entering after the rollback completed changes nothing.
func TestRollbackFilesReEntryAfterCompletionIsANoOp(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	before, _ := os.ReadFile(l.dbPath)
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	after, _ := os.ReadFile(l.dbPath)
	if string(before) != string(after) {
		t.Fatal("re-entry changed the restored DB")
	}
	if n := auditCount(t, ctx, filepath.Join(l.dir, "failed.db"), "candidate.wrote"); n != 1 {
		t.Fatalf("re-entry displaced the retained failed DB: %d", n)
	}
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
		t.Fatalf("rollback event count %d after re-entry", n)
	}
}

// A crash after the live database was moved aside but before the restored one
// was published: the live files are gone and the staged restore is complete.
func TestRollbackFilesResumesAfterTheLiveDatabaseWasMovedAside(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	stage := l.stage(t)
	must(t, os.Rename(l.dbPath, filepath.Join(stage, "database")))
	must(t, os.Rename(l.dbPath+".audit-anchor", filepath.Join(stage, "database.audit-anchor")))
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
		t.Fatalf("resumed publication wrong: %d", n)
	}
	if n := auditCount(t, ctx, l.dbPath, "candidate.wrote"); n != 0 {
		t.Fatal("the candidate's writes came back")
	}
	if _, err := os.Stat(l.dbPath + ".audit-anchor"); err != nil {
		t.Fatalf("the audit anchor was not republished: %v", err)
	}
}

// The original database had no audit anchor, so nothing was moved aside for it.
// After the restored anchor was published, a re-entry must not take it for an
// original and move it away.
func TestRollbackFilesReEntryKeepsARestoredFileThatHadNoOriginal(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	must(t, os.Remove(l.dbPath+".audit-anchor"))
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if _, err := os.Stat(l.dbPath + ".audit-anchor"); err != nil {
		t.Fatalf("the restored anchor was not published: %v", err)
	}
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if _, err := os.Stat(l.dbPath + ".audit-anchor"); err != nil {
		t.Fatalf("re-entry moved the restored anchor away: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(l.dir, "failed.db.audit-anchor")); !os.IsNotExist(err) {
		t.Fatalf("the restored anchor was kept as an original: %v", err)
	}
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
		t.Fatalf("rollback event count %d", n)
	}
}

// Something that is not the restored database sits at the live path although
// the restore had been published (a daemon started by hand, say). The restore
// is made again as a new generation; what was there is kept, not overwritten.
func TestRollbackFilesSetsAsideALiveFileThatIsNotTheRestoreAndRestoresAgain(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	stage := l.stage(t)
	must(t, os.Rename(l.dbPath, filepath.Join(stage, "database")))
	must(t, os.WriteFile(l.dbPath, []byte("a database somebody started meanwhile"), 0o600))
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
		t.Fatalf("the live database is not a restore: %d", n)
	}
	if b, err := os.ReadFile(filepath.Join(l.dir, "g1", "failed.db")); err != nil || string(b) != "a database somebody started meanwhile" {
		t.Fatalf("what was live was not kept: %q %v", b, err)
	}
}

func TestRollbackFilesRefusesAnArchiveOfAnotherInstanceOrVersion(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	must(t, l.db.Close())
	other := l.tx
	other.Instance = "inst_other"
	if err := rollbackFiles(ctx, l.clk, l.cfg, other, l.dir, l.archive, l.key); err == nil {
		t.Fatal("restored an archive of another instance")
	}
	other = l.tx
	other.Version = "9.9.9"
	if err := rollbackFiles(ctx, l.clk, l.cfg, other, l.dir, l.archive, l.key); err == nil {
		t.Fatal("restored an archive of another server version")
	}
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 0 {
		t.Fatal("the live database was replaced by a refused restore")
	}
}

func inspect(t *testing.T, l *lab) *Facts {
	t.Helper()
	f, err := inspectFiles(t.Context(), l.clk, l.cfg, l.tx, l.dir, l.archive, l.key)
	must(t, err)
	return f
}

func TestInspectClassifiesTheDatabaseFilesAgainstTheArchive(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	must(t, l.db.Close())
	if f := inspect(t, l); !f.ArchiveOK || f.Class != "backup" {
		t.Fatalf("a database equal to the backup: %+v", f)
	}
	// The candidate has used it.
	db, err := store.Open(ctx, l.dbPath)
	must(t, err)
	l.db, l.aud = db, audit.New(db, l.clk)
	l.candidateWrites(t)
	must(t, l.db.Close())
	if f := inspect(t, l); f.Class != "new" || f.HeadSeq <= f.ArchiveHeadSeq {
		t.Fatalf("a database the candidate wrote to: %+v", f)
	}
	// After the rollback restored the backup, only the rollback marker follows it.
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if f := inspect(t, l); f.Class != "backup" || !f.ArchiveOK {
		t.Fatalf("a restored database: %+v", f)
	}
	// No live database at all (a crash inside the rollback).
	must(t, os.Rename(l.dbPath, filepath.Join(l.data, "aside.db")))
	if f := inspect(t, l); f.Class != "missing" || !f.ArchiveOK {
		t.Fatalf("a missing database: %+v", f)
	}
}

func TestInspectDoesNotTrustADatabaseOfAnotherInstanceOrAnUnusableArchive(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	must(t, l.db.Close())
	must(t, os.Rename(l.dbPath, filepath.Join(l.data, "real.db")))
	seed, err := labTemplate()
	must(t, err)
	must(t, os.WriteFile(l.dbPath, seed.emptyDB, 0o600))
	db, err := store.Open(ctx, l.dbPath)
	must(t, err)
	must(t, store.CreateInstance(ctx, db.SQL(), "inst_another", l.clk.Now()))
	must(t, db.Close())
	if f := inspect(t, l); f.Class != "unknown" || !f.ArchiveOK {
		t.Fatalf("a database of another instance: %+v", f)
	}
	raw, err := os.ReadFile(l.archive)
	must(t, err)
	raw[len(raw)/2] ^= 0xff
	must(t, os.WriteFile(l.archive, raw, 0o600))
	if f := inspect(t, l); f.ArchiveOK || f.Detail == "" {
		t.Fatalf("a tampered archive was accepted: %+v", f)
	}
	must(t, os.Remove(l.archive))
	if f := inspect(t, l); f.ArchiveOK || f.Detail == "" {
		t.Fatalf("a missing archive was accepted: %+v", f)
	}
}

func TestPruneTransactionsKeepsOnlyWhatTheTransactionNames(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	dir := t.TempDir()
	for _, name := range []string{"update_old", "update_keep1", "update_keep2", "update_cur", "update_other"} {
		must(t, os.MkdirAll(filepath.Join(dir, name, "sub"), 0o700))
		must(t, os.WriteFile(filepath.Join(dir, name, "sub", "f"), []byte("x"), 0o600))
	}
	must(t, os.WriteFile(filepath.Join(dir, "update_afile"), []byte("x"), 0o600))
	outside := t.TempDir()
	must(t, os.WriteFile(filepath.Join(outside, "precious"), []byte("x"), 0o600))
	must(t, os.Symlink(outside, filepath.Join(dir, "update_link")))
	must(t, os.Mkdir(filepath.Join(dir, "backups"), 0o700))
	pruneTransactions(dir, transaction{ID: "update_cur", Keep: []string{"update_keep1", "update_keep2"}})
	for name, want := range map[string]bool{"update_old": false, "update_other": false, "update_keep1": true, "update_keep2": true, "update_cur": true, "update_afile": true, "update_link": true, "backups": true} {
		if _, err := os.Lstat(filepath.Join(dir, name)); (err == nil) != want {
			t.Errorf("%s present=%t, want %t", name, err == nil, want)
		}
	}
	if _, err := os.Stat(filepath.Join(outside, "precious")); err != nil {
		t.Fatal("the pruning followed a link")
	}
}

// The review's demonstration of the second rollback: the candidate ran again on
// the restored database (a recovery that went forward) and wrote, then the
// readiness failed again and the undo chain asks for the restore a second time.
// The second restore must restore, not report success and leave the candidate's
// database live.
func TestReviewSecondRollbackInTheSameTransactionRestores(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key)) // the first undo
	db, err := store.Open(ctx, l.dbPath)
	must(t, err)
	must(t, audit.New(db, l.clk).Append(ctx, audit.Event{Actor: "system", Action: "candidate.second", ObjectType: "instance", ObjectID: l.instance}))
	must(t, db.Close())
	if n := auditCount(t, ctx, l.dbPath, "candidate.second"); n != 1 {
		t.Fatalf("setup: %d", n)
	}
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if n := auditCount(t, ctx, l.dbPath, "candidate.second"); n != 0 {
		t.Fatalf("the second rollback left the candidate's database live (candidate.second=%d)", n)
	}
	if n := auditCount(t, ctx, filepath.Join(l.dir, "g1", "failed.db"), "candidate.second"); n != 1 {
		t.Fatalf("the second candidate database was not kept: %d", n)
	}
	// And a third call right after changes nothing (idempotent within a generation).
	before, _ := os.ReadFile(l.dbPath)
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	after, _ := os.ReadFile(l.dbPath)
	if string(before) != string(after) {
		t.Fatal("re-entry after the second restore changed the live database")
	}
	if _, err := os.Lstat(filepath.Join(l.dir, "g2")); err == nil {
		t.Fatal("re-entry made another generation")
	}
}

// A restore whose result does not match the archive is an error, not a success:
// the staged copy that the receipt names is not what the archive says.
func TestRollbackFilesProvesItsResult(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	candidate, err := os.ReadFile(l.dbPath)
	must(t, err)
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	// Put the host back to "restore staged, nothing published", but with the
	// candidate's database standing in for the staged copy.
	stage := l.stage(t)
	must(t, os.Remove(l.dbPath))
	for _, name := range []string{"failed.db", "failed.db-wal", "failed.db-shm", "failed.db-journal", "failed.db.audit-anchor"} {
		_ = os.Remove(filepath.Join(l.dir, name))
	}
	must(t, os.WriteFile(filepath.Join(stage, "database"), candidate, 0o600))
	if err := rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key); err == nil {
		t.Fatal("a restore that is not the archive's database was reported as done")
	}
}

// candidateRunsAgain is the candidate starting once more on the restored database
// (a recovery that went forward) and writing, then stopping.
func candidateRunsAgain(t *testing.T, l *lab, action string) {
	t.Helper()
	ctx := t.Context()
	db, err := store.Open(ctx, l.dbPath)
	must(t, err)
	must(t, audit.New(db, l.clk).Append(ctx, audit.Event{Actor: "system", Action: action, ObjectType: "instance", ObjectID: l.instance}))
	must(t, db.Close())
}

// The newest restore generation is the one that counts. Each failed forward
// attempt after the first rollback is another generation; a third one, and a
// crash inside the second, must still find the receipt of the newest, not of the
// first.
func TestRollbackFilesFollowsTheNewestGenerationThroughSeveralCycles(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key)) // the first undo
	for gen, action := range []string{"candidate.second", "candidate.third", "candidate.fourth"} {
		candidateRunsAgain(t, l, action)
		must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
		if n := auditCount(t, ctx, l.dbPath, action); n != 0 {
			t.Fatalf("generation %d left the candidate's database live (%s=%d)", gen+1, action, n)
		}
		if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
			t.Fatalf("generation %d: rollback event count %d", gen+1, n)
		}
		if n := auditCount(t, ctx, filepath.Join(l.dir, fmt.Sprintf("g%d", gen+1), "failed.db"), action); n != 1 {
			t.Fatalf("generation %d did not keep the candidate's database: %d", gen+1, n)
		}
		// Idempotent within the generation: no further generation appears.
		must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
		if _, err := os.Lstat(filepath.Join(l.dir, fmt.Sprintf("g%d", gen+2))); err == nil {
			t.Fatalf("re-entry after generation %d made another generation", gen+1)
		}
	}
	// A crash inside generation 3, after the live database was moved aside and
	// before the restored one was published, is finished in generation 3.
	stage := filepath.Join(l.dir, "g3")
	rec, have, err := readReceipt(stage)
	must(t, err)
	if !have {
		t.Fatal("no receipt in the newest generation")
	}
	must(t, os.Rename(l.dbPath, filepath.Join(stage, rec.Stage, "database")))
	must(t, os.Rename(l.dbPath+".audit-anchor", filepath.Join(stage, rec.Stage, "database.audit-anchor")))
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
		t.Fatalf("the crashed generation was not finished: %d", n)
	}
	if _, err := os.Lstat(filepath.Join(l.dir, "g4")); err == nil {
		t.Fatal("a crash inside generation 3 started generation 4")
	}
}

// Nit 4, state 1: the live database file was removed after an earlier restore
// completed (an operator, or a crash). A later rollback restores again as a new
// generation instead of failing for ever.
func TestRollbackFilesRestoresAgainWhenTheLiveDatabaseIsGoneAfterAnEarlierRestore(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	l.candidateWrites(t)
	must(t, l.db.Close())
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	must(t, os.Remove(l.dbPath))
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if n := auditCount(t, ctx, l.dbPath, "update.rollback_restored"); n != 1 {
		t.Fatalf("the live database is not a restore: %d", n)
	}
	if _, err := os.Lstat(filepath.Join(l.dir, "g1")); err != nil {
		t.Fatalf("no new generation: %v", err)
	}
}

// Nit 4, state 2: a restore that found no live database to set aside has no
// failed.db. After a later forward and a failure, the restore must still be made
// again.
func TestRollbackFilesRestoresAgainAfterAGenerationThatHadNothingToSetAside(t *testing.T) {
	limitRollback(t)
	if runtime.GOOS != "linux" {
		return // root-side file handling; it runs on Linux (CI and WSL)
	}
	ctx := t.Context()
	l := newLab(t)
	must(t, l.db.Close())
	must(t, os.Remove(l.dbPath))
	must(t, os.Remove(l.dbPath+".audit-anchor"))
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if _, err := os.Lstat(filepath.Join(l.dir, "failed.db")); !os.IsNotExist(err) {
		t.Fatalf("setup: the first generation set something aside: %v", err)
	}
	candidateRunsAgain(t, l, "candidate.second")
	must(t, rollbackFiles(ctx, l.clk, l.cfg, l.tx, l.dir, l.archive, l.key))
	if n := auditCount(t, ctx, l.dbPath, "candidate.second"); n != 0 {
		t.Fatalf("the candidate's database stayed live (%d)", n)
	}
	if n := auditCount(t, ctx, filepath.Join(l.dir, "g1", "failed.db"), "candidate.second"); n != 1 {
		t.Fatalf("the candidate's database was not kept: %d", n)
	}
}
