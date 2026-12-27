package updater

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

const helperFile = "transaction.json"

// Locations the offline helper reads and writes. Variables only so that a test
// can point them at a temporary tree; nothing else assigns them.
var (
	transactionDir = updates.Directory
	runtimeDir     = updates.Runtime
	configFile     = "/etc/vernimp/vernimpd.json"
)

var jobID = regexp.MustCompile(`^update_[a-z0-9]{1,64}$`)
var archiveName = regexp.MustCompile(`^[a-zA-Z0-9_.-]+\.vbackup$`)
var nonceRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Helper actions. "inspect" runs under the restore unit (the unit's argument
// stays "restore"), so an older helper executable, which does not know it,
// refuses the transaction instead of restoring: its Action is not "restore".
const (
	actionBackup  = "backup"
	actionRestore = "restore"
	actionInspect = "inspect"
)

// transaction is root's instruction to the helper. It is public (0640, root:
// service group) and holds nothing secret. Nonce makes the result file
// belong to exactly one start; Retain and Keep tell a backup which earlier
// transaction directories to keep.
type transaction struct {
	ID, Instance, Version, Action string
	Nonce                         string   `json:",omitempty"`
	Retain                        bool     `json:",omitempty"`
	Keep                          []string `json:",omitempty"`
	// Archive is set only for the restore or inspection of a set: root's journal
	// recorded before.vset as the pre-update archive. Empty is the single
	// archive of a combined installation, as it always was.
	Archive string `json:",omitempty"`
}

// helperResult is what the helper writes, as the service account, when its work
// is done. Root treats it as a claim to be checked against the transaction and
// the unit's own end state, never as an instruction.
type helperResult struct {
	ID, Action, Nonce string
	OK                bool
	FinishedAt        time.Time
	Archive           string `json:",omitempty"`
	Facts             *Facts `json:",omitempty"`
}

// Facts is what `recover` learns about the database files from the helper,
// which is the only process that opens them.
type Facts struct {
	// Class is "backup" (the live database is the pre-update one, possibly with the
	// rollback marker), "new" (it holds the candidate's migrations or later
	// records), "missing" (no live database file), "mixed" (a set whose files
	// are partly restored) or "unknown".
	Class string
	// ArchiveOK says that the pre-update archive was found, authenticated with the
	// key-encryption key and names this instance and the previous version.
	ArchiveOK                 bool
	Instance, ArchiveInstance string
	Schema, ArchiveSchema     int
	HeadSeq, ArchiveHeadSeq   int64
	ArchiveVersion            string
	Detail                    string
	// Members counts the classes of the files of a set (absent for one
	// database). Class "mixed" says that every file descends from its archive
	// but only some are restored: only a rollback may resolve that.
	Members map[string]int `json:",omitempty"`
}

// RunHelper is invoked by fixed systemd units under the service UID, with no
// network and their own KEK credential. Root never opens service-owned DB or
// backup paths. The publicly readable transaction file has no secret. When the
// work is done the helper writes its own result file into the tmpfs runtime
// directory; root checks it for content and freshness (host.go).
func RunHelper(ctx context.Context, clk clock.Clock, action string) error {
	if os.Geteuid() <= 0 || action != actionBackup && action != actionRestore {
		return errors.New("invalid offline update helper invocation")
	}
	raw, err := os.ReadFile(filepath.Join(transactionDir, helperFile))
	if err != nil {
		return err
	}
	var t transaction
	if len(raw) > 4096 || json.Unmarshal(raw, &t) != nil || !jobID.MatchString(t.ID) || t.Instance == "" || t.Version == "" ||
		!(action == t.Action || action == actionRestore && t.Action == actionInspect) || t.Nonce != "" && !nonceRE.MatchString(t.Nonce) {
		return errors.New("no matching offline update transaction")
	}
	cfg, err := app.LoadConfig(configFile)
	if err != nil {
		return err
	}
	creds := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(creds) {
		return errors.New("offline helper requires a systemd credential")
	}
	key := filepath.Join(creds, "kek")
	if cfg.KEKVersion == 0 {
		cfg.KEKVersion = 1
	}
	dir := filepath.Join(filepath.Dir(cfg.Database), t.ID)
	if err = os.Mkdir(dir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if st, e := os.Lstat(dir); e != nil || !st.IsDir() {
		return errors.New("unsafe offline update work directory")
	}
	lock, err := instancelock.Acquire(cfg.Database + ".lock")
	if err != nil {
		return err
	}
	defer lock.Release()
	result := helperResult{ID: t.ID, Action: t.Action, Nonce: t.Nonce, OK: true}
	if err = runAction(ctx, clk, cfg, t, dir, key, &result); err != nil {
		result.OK = false
		_ = writeResult(result)
		return err
	}
	result.FinishedAt = clk.Now().UTC()
	return writeResult(result)
}

// runAction does the transaction's work under the configured database's lock.
// A combined installation (one database) takes exactly the path it always took:
// one archive, before.vbackup, beside the receipts of one file. Several database
// files (platform and tenants) are a set (helper_set.go); which one this is comes
// from the files, never from the transaction alone.
func runAction(ctx context.Context, clk clock.Clock, cfg app.Config, t transaction, dir, key string, result *helperResult) error {
	set, err := findSet(ctx, clk, cfg, t, dir, key, productionKeys)
	if err != nil {
		return err
	}
	if set != nil {
		return set.run(ctx, result)
	}
	archive := filepath.Join(dir, "before.vbackup")
	switch t.Action {
	case actionBackup:
		if err = takeBackup(ctx, clk, cfg, t, dir, archive, key); err == nil {
			result.Archive = "before.vbackup"
			if t.Retain {
				pruneTransactions(filepath.Dir(cfg.Database), t)
			}
		}
	case actionRestore:
		err = rollbackFiles(ctx, clk, cfg, t, dir, archive, key)
	case actionInspect:
		result.Facts, err = inspectFiles(ctx, clk, cfg, t, dir, archive, key)
	}
	return err
}

// fileMember is one database file of the helper's work: the live database, the
// key-encryption key file and version that open its archive, the instance the
// archive must name, and the directory that holds its archive and receipts. A
// combined installation has exactly one, whose directory is the transaction's.
type fileMember struct {
	database, key, instance string
	kekVersion              uint32
	dir, archive            string
}

func combinedMember(cfg app.Config, t transaction, dir, archive, key string) fileMember {
	return fileMember{database: cfg.Database, key: key, kekVersion: cfg.KEKVersion, instance: t.Instance, dir: dir, archive: archive}
}

func takeBackup(ctx context.Context, clk clock.Clock, cfg app.Config, t transaction, dir, archive, key string) error {
	return backupFile(ctx, clk, t.Version, combinedMember(cfg, t, dir, archive, key))
}

// backupFile writes the member's pre-update archive once. An archive that is
// already there is kept: the update has not started while the backup step runs.
func backupFile(ctx context.Context, clk clock.Clock, version string, m fileMember) error {
	if st, e := os.Lstat(m.archive); e == nil && st.Mode().IsRegular() {
		return nil
	} else if !errors.Is(e, fs.ErrNotExist) {
		return errors.New("unsafe backup receipt")
	}
	r, err := backup.Create(ctx, backup.CreateOptions{Database: m.database, Out: m.dir, ServerVersion: version, KEKFile: m.key, KEKVersion: m.kekVersion, Clock: clk})
	if err != nil {
		return err
	}
	if !archiveName.MatchString(r.Name) {
		return errors.New("invalid backup receipt")
	}
	return durableMove(filepath.Join(m.dir, r.Name), m.archive)
}

// pruneTransactions removes the transaction directories (update_*, below the
// data directory, written by this account) that are neither this one nor named
// in Keep. Anything that is not a plain directory of that name is left alone.
// It is best effort: a leftover only costs disk until the next update.
func pruneTransactions(dataDir string, t transaction) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !jobID.MatchString(name) || name == t.ID || slices.Contains(t.Keep, name) {
			continue
		}
		if st, err := os.Lstat(filepath.Join(dataDir, name)); err == nil && st.IsDir() {
			_ = os.RemoveAll(filepath.Join(dataDir, name))
		}
	}
}

func writeResult(r helperResult) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if runtimeDir == updates.Runtime {
		if err = updates.EnsureRuntime(runtimeDir); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(runtimeDir, ".result-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(runtimeDir, updates.HelperResultFile))
}

// inspectFiles compares the live database with the pre-update archive without
// changing either. The archive is authenticated and restored into a scratch
// directory (and removed again); the live database is opened read-only. The
// classes follow from the audit chain: a database restored from the archive
// contains the archive's head row and nothing after it except the rollback
// marker, its erasure recovery records and the record that the backup itself
// was taken; one the candidate has used has a newer schema or later records.
func inspectFiles(ctx context.Context, clk clock.Clock, cfg app.Config, t transaction, dir, archive, key string) (*Facts, error) {
	return inspectFile(ctx, clk, t.Version, combinedMember(cfg, t, dir, archive, key))
}

func inspectFile(ctx context.Context, clk clock.Clock, version string, mb fileMember) (*Facts, error) {
	f := &Facts{Class: "unknown"}
	if st, err := os.Lstat(mb.archive); err != nil || !st.Mode().IsRegular() {
		f.Detail = "the pre-update archive is missing"
		return f, nil
	}
	m, err := authenticateArchive(ctx, clk, version, mb)
	if err != nil {
		if !errors.Is(err, errArchiveUnusable) {
			return nil, err
		}
		f.Detail = "the pre-update archive could not be authenticated for this instance and version"
		return f, nil
	}
	f.ArchiveOK, f.ArchiveInstance, f.ArchiveVersion, f.ArchiveSchema, f.ArchiveHeadSeq = true, m.InstanceID, m.ServerVersion, m.SchemaVersion, m.ChainHead.Seq
	classifyLive(ctx, mb.database, archiveHead{m.InstanceID, m.SchemaVersion, m.ChainHead.Seq, m.ChainHead.Hash}, f)
	return f, nil
}

var errArchiveUnusable = errors.New("the pre-update archive could not be authenticated for this instance and version")

// authenticateArchive restores the member's archive into a scratch directory
// beside it, which is removed again: the archive opens with its key, names the
// member's instance and the previous version, and its database, schema and
// audit anchor verify. Nothing live is read or changed. A failure to make the
// scratch directory is returned as it is; every other failure is
// errArchiveUnusable.
func authenticateArchive(ctx context.Context, clk clock.Clock, version string, mb fileMember) (backup.Manifest, error) {
	scratch, err := os.MkdirTemp(mb.dir, "inspect-")
	if err != nil {
		return backup.Manifest{}, err
	}
	defer os.RemoveAll(scratch)
	m, err := backup.RestoreUpdate(ctx, backup.RestoreOptions{Database: filepath.Join(scratch, "database"), From: mb.archive, KEKFile: mb.key, KEKVersion: mb.kekVersion, Clock: clk}, mb.instance, version)
	if err != nil {
		return m, errArchiveUnusable
	}
	return m, nil
}

// archiveHead is what the live database is compared with: the instance, the
// schema and the audit chain head that the authenticated archive names.
type archiveHead struct {
	Instance string
	Schema   int
	Seq      int64
	Hash     string
}

// classifyLive fills f.Class (and the live facts) for the database at path. It
// opens the file read-only and changes nothing.
func classifyLive(ctx context.Context, path string, a archiveHead, f *Facts) {
	if st, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		f.Class = "missing"
		return
	} else if err != nil || !st.Mode().IsRegular() {
		f.Detail = "the live database is not a regular file"
		return
	}
	db, err := store.OpenReadOnly(ctx, path)
	if err != nil {
		f.Detail = "the live database could not be opened read-only"
		return
	}
	defer db.Close()
	q := db.SQL()
	if f.Instance, _, err = store.GetInstance(ctx, q); err != nil {
		f.Detail = "the live database has no instance record"
		return
	}
	var head sql.NullInt64
	var at sql.NullString
	var extra int
	if err = q.QueryRowContext(ctx, `SELECT coalesce(max(version),0) FROM schema_migrations`).Scan(&f.Schema); err != nil {
		return
	}
	if err = q.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM audit_log`).Scan(&f.HeadSeq); err != nil {
		return
	}
	_ = q.QueryRowContext(ctx, `SELECT seq,hash FROM audit_log WHERE seq=?`, a.Seq).Scan(&head, &at)
	// markUpdateRollback can append one metrics revocation between the
	// archived head and its marker in the same transaction. A later
	// revocation is new work, even if it has the same actor and action.
	// Erasure reconciliation, by contrast, follows the rollback marker.
	if err = q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log AS e
		WHERE e.seq > ?1 AND e.action NOT IN ('update.rollback_restored','backup.created','backup.retention_stopped','backup.retention_finished')
		AND NOT (e.seq = ?1+1 AND e.prev_hash = ?2 AND e.actor='system:update'
			AND e.action='metrics.token_revoked' AND e.object_type='system' AND e.object_id='metrics' AND e.outcome='ok' AND e.detail='{}'
			AND EXISTS (SELECT 1 FROM audit_log AS m WHERE m.seq=e.seq+1 AND m.prev_hash=e.hash
				AND m.actor='system:update' AND m.action='update.rollback_restored' AND m.outcome='ok'
				AND m.object_type='instance' AND m.object_id=?3
				AND json_extract(m.detail,'$.fork_head_seq')=?1 AND json_extract(m.detail,'$.fork_head_hash')=?2))
		AND NOT (e.seq > (SELECT coalesce(min(seq),9223372036854775807) FROM audit_log WHERE seq>?1 AND action='update.rollback_restored')
		AND e.actor='system:erasure' AND e.action IN ('key.erasure_reapplied','key.erasure_preserved'))`, a.Seq, a.Hash, a.Instance).Scan(&extra); err != nil {
		return
	}
	switch {
	case f.Instance != a.Instance || !head.Valid || at.String != a.Hash || f.Schema < a.Schema:
		f.Detail = "the live database does not descend from the pre-update archive"
	case f.Schema == a.Schema && extra == 0:
		f.Class = "backup"
	default:
		f.Class = "new"
	}
}

// restoreReceipt is the restore-ready marker: which staged copy is the
// complete, authenticated restore, and what the archive says the database is,
// so that the result can be checked against it later without opening the
// archive again.
type restoreReceipt struct {
	Stage string
	Head  archiveHead
}

var generationRE = regexp.MustCompile(`^g([1-9][0-9]{0,2})$`)

// workDirectory is the directory of the newest restore generation of this
// transaction: dir itself for the first, dir/g<N> after that.
func workDirectory(dir string) (string, int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return dir, 0
	}
	top := 0
	for _, e := range entries {
		if m := generationRE.FindStringSubmatch(e.Name()); m != nil && e.IsDir() {
			if n, _ := strconv.Atoi(m[1]); n > top {
				top = n
			}
		}
	}
	if top == 0 {
		return dir, 0
	}
	return filepath.Join(dir, "g"+strconv.Itoa(top)), top
}

func readReceipt(work string) (restoreReceipt, bool, error) {
	var r restoreReceipt
	raw, err := os.ReadFile(filepath.Join(work, "restore-ready"))
	if errors.Is(err, fs.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if json.Unmarshal(raw, &r) != nil || !strings.HasPrefix(r.Stage, "restored-") || filepath.Base(r.Stage) != r.Stage || len(r.Stage) > 64 || r.Head.Hash == "" {
		return r, true, errors.New("invalid rollback receipt")
	}
	return r, true, nil
}

// rollbackFiles restores the authenticated pre-update archive over the live
// database, keeps the replaced files, and then proves that the live database is
// the archive's. Every call ends with that proof, whether it did the work or
// found it done. A restore that finished earlier in this transaction counts
// only while the live database still is that restore: if the candidate has run
// on it since (a recovery that went forward and failed again), or the file is
// gone, the files that were put back are no longer what is live, so a new
// generation restores again under dir/g<N>. Re-entering one generation after a
// crash is idempotent: a generation whose staged database has not yet been
// published is finished, never replaced.
func rollbackFiles(ctx context.Context, clk clock.Clock, cfg app.Config, t transaction, dir, archive, key string) error {
	m := combinedMember(cfg, t, dir, archive, key)
	work, rec, err := stageFile(ctx, clk, t.Version, m)
	if err != nil {
		return err
	}
	if err = publishFile(m, work, rec); err != nil {
		return err
	}
	return proveFile(ctx, m, rec)
}

// stageFile is the first half of a member's rollback and changes no live file:
// it chooses the generation (see rollbackFiles), and makes sure that the
// generation holds a complete, authenticated restore and its restore-ready
// receipt. A restore staged earlier and not yet published is resumed, never
// replaced.
func stageFile(ctx context.Context, clk clock.Clock, version string, m fileMember) (string, restoreReceipt, error) {
	work, gen := workDirectory(m.dir)
	if rec, have, err := readReceipt(work); err != nil {
		return work, rec, err
	} else if have {
		published, err := restorePublished(work, rec)
		if err != nil {
			return work, rec, err
		}
		_, e := os.Lstat(filepath.Join(work, "failed.db"))
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			return work, rec, e
		}
		// A generation whose staged database has been published is done, whether or
		// not it had a live file to set aside: if the live database is not that
		// restore (used since, or gone), restore again as a new generation. One that
		// has not published is incomplete and is resumed; only a live file that is
		// neither the original (set aside, so failed.db exists) nor the restore nor
		// absent makes a new generation then.
		classify := func() string {
			f := &Facts{}
			classifyLive(ctx, m.database, rec.Head, f)
			return f.Class
		}
		again := false
		switch {
		case published:
			again = classify() != "backup"
		case e == nil:
			class := classify()
			again = class != "backup" && class != "missing"
		}
		if again {
			work = filepath.Join(m.dir, "g"+strconv.Itoa(gen+1))
			if err := os.Mkdir(work, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return work, rec, err
			}
		}
	}
	rec, err := stageIn(ctx, clk, version, m, work)
	return work, rec, err
}

// proveFile ends every member's rollback, whether it did the work or found it
// done: the live database must be the archive's.
func proveFile(ctx context.Context, m fileMember, rec restoreReceipt) error {
	f := &Facts{}
	classifyLive(ctx, m.database, rec.Head, f)
	if f.Class != "backup" {
		return errors.New("the restored database does not match the pre-update archive")
	}
	return nil
}

// restorePublished says that the generation's staged database has been moved to
// the live path: publishFile publishes the staged database last, so its absence
// from the staging directory is the sign that the restore was completed.
func restorePublished(work string, rec restoreReceipt) (bool, error) {
	_, err := os.Lstat(filepath.Join(work, rec.Stage, "database"))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, nil
	case err != nil:
		return false, err
	}
	return false, nil
}

// stageIn makes the generation directory dir hold one complete authenticated
// restore and the marker that points at it, beside the live database. Before
// the marker is written the live DB is untouched. An authenticated extension
// of the live ledger may already be durable.
func stageIn(ctx context.Context, clk clock.Clock, version string, mb fileMember, dir string) (restoreReceipt, error) {
	marker := filepath.Join(dir, "restore-ready")
	rec, have, err := readReceipt(dir)
	if err != nil {
		return rec, err
	}
	if !have {
		stage, e := os.MkdirTemp(dir, "restored-")
		if e != nil {
			return rec, e
		}
		db := filepath.Join(stage, "database")
		m, e := backup.RestoreUpdate(ctx, backup.RestoreOptions{Database: db, RollbackDatabase: mb.database, From: mb.archive, KEKFile: mb.key, KEKVersion: mb.kekVersion, Clock: clk}, mb.instance, version)
		if e != nil {
			return rec, e
		}
		rec = restoreReceipt{Stage: filepath.Base(stage), Head: archiveHead{m.InstanceID, m.SchemaVersion, m.ChainHead.Seq, m.ChainHead.Hash}}
		raw, e := json.Marshal(rec)
		if e == nil {
			e = writeReceipt(dir, marker, raw)
		}
		return rec, e
	}
	db := filepath.Join(dir, rec.Stage, "database")
	if published, e := restorePublished(dir, rec); e != nil {
		return rec, e
	} else if !published {
		if e = backup.ResumeUpdateErasures(ctx, backup.RestoreOptions{Database: db, RollbackDatabase: mb.database, KEKFile: mb.key, KEKVersion: mb.kekVersion, Clock: clk}); e != nil {
			return rec, e
		}
	}
	return rec, nil
}

// publishFile is the second half of a member's rollback: it moves the live
// files of the database aside (once: a file already set aside is never
// replaced) and then publishes the staged anchor and database, the database
// last. Every step is a durable rename that a re-entry recognises.
func publishFile(mb fileMember, dir string, rec restoreReceipt) error {
	stage := filepath.Join(dir, rec.Stage)
	for _, suffix := range []string{"-wal", "-shm", "-journal", ".audit-anchor", ""} {
		previous := filepath.Join(dir, "failed.db"+suffix)
		live := mb.database + suffix
		if _, err := os.Lstat(previous); errors.Is(err, fs.ErrNotExist) {
			// If a previous crash already published this restored file but left no
			// original file, do not move the restored file aside on re-entry.
			if suffix == "" || suffix == ".audit-anchor" {
				if _, e := os.Lstat(filepath.Join(stage, "database"+suffix)); errors.Is(e, fs.ErrNotExist) {
					continue
				} else if e != nil {
					return e
				}
			}
			if _, e := os.Lstat(live); e == nil {
				if e = durableMove(live, previous); e != nil {
					return e
				}
			} else if !errors.Is(e, fs.ErrNotExist) {
				return e
			}
		} else if err != nil {
			return err
		}
	}
	for _, suffix := range []string{".audit-anchor", ""} {
		from, to := filepath.Join(stage, "database"+suffix), mb.database+suffix
		if _, err := os.Lstat(from); errors.Is(err, fs.ErrNotExist) {
			if st, e := os.Lstat(to); e != nil || !st.Mode().IsRegular() {
				return errors.New("restore result cannot be confirmed")
			}
		} else if err != nil {
			return err
		} else if _, e := os.Lstat(to); !errors.Is(e, fs.ErrNotExist) {
			return errors.New("restored data destination is not empty")
		} else if e = durableMove(from, to); e != nil {
			return e
		}
	}
	return nil
}

func writeReceipt(dir, to string, data []byte) error {
	f, err := os.CreateTemp(dir, ".receipt-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return durableMove(f.Name(), to)
}

func durableMove(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	if err := errors.Join(syncDir(filepath.Dir(from)), syncDir(filepath.Dir(to))); err != nil {
		return err
	}
	if hook := afterMove.Load(); hook != nil {
		return (*hook)(to)
	}
	return nil
}

// afterMove is nil outside tests. A test sets it once to stop the helper right
// after a chosen durable rename, as a crash at that point would.
var afterMove atomic.Pointer[func(to string) error]

func syncDir(dir string) error {
	// The helper runs on Linux. Windows FlushFileBuffers does not take a
	// directory handle; there the tests of the file logic run without it, as
	// the backup package does.
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
