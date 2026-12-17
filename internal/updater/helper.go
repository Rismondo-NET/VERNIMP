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
	"slices"
	"strconv"
	"strings"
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
	// records), "missing" (no live database file) or "unknown".
	Class string
	// ArchiveOK says that the pre-update archive was found, authenticated with the
	// key-encryption key and names this instance and the previous version.
	ArchiveOK                 bool
	Instance, ArchiveInstance string
	Schema, ArchiveSchema     int
	HeadSeq, ArchiveHeadSeq   int64
	ArchiveVersion            string
	Detail                    string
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
	archive := filepath.Join(dir, "before.vbackup")
	result := helperResult{ID: t.ID, Action: t.Action, Nonce: t.Nonce, OK: true}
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
	if err != nil {
		result.OK = false
		_ = writeResult(result)
		return err
	}
	result.FinishedAt = clk.Now().UTC()
	return writeResult(result)
}

func takeBackup(ctx context.Context, clk clock.Clock, cfg app.Config, t transaction, dir, archive, key string) error {
	if st, e := os.Lstat(archive); e == nil && st.Mode().IsRegular() {
		return nil
	} else if !errors.Is(e, fs.ErrNotExist) {
		return errors.New("unsafe backup receipt")
	}
	r, err := backup.Create(ctx, backup.CreateOptions{Database: cfg.Database, Out: dir, ServerVersion: t.Version, KEKFile: key, KEKVersion: cfg.KEKVersion, Clock: clk})
	if err != nil {
		return err
	}
	if !archiveName.MatchString(r.Name) {
		return errors.New("invalid backup receipt")
	}
	return durableMove(filepath.Join(dir, r.Name), archive)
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
	f := &Facts{Class: "unknown"}
	if st, err := os.Lstat(archive); err != nil || !st.Mode().IsRegular() {
		f.Detail = "the pre-update archive is missing"
		return f, nil
	}
	scratch, err := os.MkdirTemp(dir, "inspect-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(scratch)
	m, err := backup.RestoreUpdate(ctx, backup.RestoreOptions{Database: filepath.Join(scratch, "database"), From: archive, KEKFile: key, KEKVersion: cfg.KEKVersion, Clock: clk}, t.Instance, t.Version)
	if err != nil {
		f.Detail = "the pre-update archive could not be authenticated for this instance and version"
		return f, nil
	}
	f.ArchiveOK, f.ArchiveInstance, f.ArchiveVersion, f.ArchiveSchema, f.ArchiveHeadSeq = true, m.InstanceID, m.ServerVersion, m.SchemaVersion, m.ChainHead.Seq
	classifyLive(ctx, cfg.Database, archiveHead{m.InstanceID, m.SchemaVersion, m.ChainHead.Seq, m.ChainHead.Hash}, f)
	return f, nil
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
	// Only the offline restore's erasure records after its rollback marker are
	// part of the rollback. A deletion by the candidate is always a new record.
	if err = q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE seq>? AND action NOT IN ('update.rollback_restored','backup.created')
		AND NOT (seq > (SELECT coalesce(min(seq),9223372036854775807) FROM audit_log WHERE seq>? AND action='update.rollback_restored')
		AND actor='system:erasure' AND action IN ('key.erasure_reapplied','key.erasure_preserved'))`, a.Seq, a.Seq).Scan(&extra); err != nil {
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
	work, gen := workDirectory(dir)
	if rec, have, err := readReceipt(work); err != nil {
		return err
	} else if have {
		published, err := restorePublished(work, rec)
		if err != nil {
			return err
		}
		_, e := os.Lstat(filepath.Join(work, "failed.db"))
		if e != nil && !errors.Is(e, fs.ErrNotExist) {
			return e
		}
		// A generation whose staged database has been published is done, whether or
		// not it had a live file to set aside: if the live database is not that
		// restore (used since, or gone), restore again as a new generation. One that
		// has not published is incomplete and is resumed; only a live file that is
		// neither the original (set aside, so failed.db exists) nor the restore nor
		// absent makes a new generation then.
		classify := func() string {
			f := &Facts{}
			classifyLive(ctx, cfg.Database, rec.Head, f)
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
			work = filepath.Join(dir, "g"+strconv.Itoa(gen+1))
			if err := os.Mkdir(work, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
		}
	}
	rec, err := restoreIn(ctx, clk, cfg, t, work, archive, key)
	if err != nil {
		return err
	}
	f := &Facts{}
	classifyLive(ctx, cfg.Database, rec.Head, f)
	if f.Class != "backup" {
		return errors.New("the restored database does not match the pre-update archive")
	}
	return nil
}

// restorePublished says that the generation's staged database has been moved to
// the live path: restoreIn publishes the staged database last, so its absence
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

func restoreIn(ctx context.Context, clk clock.Clock, cfg app.Config, t transaction, dir, archive, key string) (restoreReceipt, error) {
	var rec restoreReceipt
	// The marker points at one complete authenticated restore alongside the live
	// database. Before the marker is written the live DB is untouched. An
	// authenticated extension of the live ledger may already be durable.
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
		m, e := backup.RestoreUpdate(ctx, backup.RestoreOptions{Database: db, RollbackDatabase: cfg.Database, From: archive, KEKFile: key, KEKVersion: cfg.KEKVersion, Clock: clk}, t.Instance, t.Version)
		if e != nil {
			return rec, e
		}
		rec = restoreReceipt{Stage: filepath.Base(stage), Head: archiveHead{m.InstanceID, m.SchemaVersion, m.ChainHead.Seq, m.ChainHead.Hash}}
		raw, e := json.Marshal(rec)
		if e == nil {
			e = writeReceipt(dir, marker, raw)
		}
		if e != nil {
			return rec, e
		}
	}
	name := rec.Stage
	stage := filepath.Join(dir, name)
	if have {
		db := filepath.Join(stage, "database")
		if published, e := restorePublished(dir, rec); e != nil {
			return rec, e
		} else if !published {
			if e = backup.ResumeUpdateErasures(ctx, backup.RestoreOptions{Database: db, RollbackDatabase: cfg.Database, KEKFile: key, KEKVersion: cfg.KEKVersion, Clock: clk}); e != nil {
				return rec, e
			}
		}
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal", ".audit-anchor", ""} {
		previous := filepath.Join(dir, "failed.db"+suffix)
		live := cfg.Database + suffix
		if _, err = os.Lstat(previous); errors.Is(err, fs.ErrNotExist) {
			// If a previous crash already published this restored file but left no
			// original file, do not move the restored file aside on re-entry.
			if suffix == "" || suffix == ".audit-anchor" {
				if _, e := os.Lstat(filepath.Join(stage, "database"+suffix)); errors.Is(e, fs.ErrNotExist) {
					continue
				} else if e != nil {
					return rec, e
				}
			}
			if _, e := os.Lstat(live); e == nil {
				if e = durableMove(live, previous); e != nil {
					return rec, e
				}
			} else if !errors.Is(e, fs.ErrNotExist) {
				return rec, e
			}
		} else if err != nil {
			return rec, err
		}
	}
	for _, suffix := range []string{".audit-anchor", ""} {
		from, to := filepath.Join(stage, "database"+suffix), cfg.Database+suffix
		if _, err = os.Lstat(from); errors.Is(err, fs.ErrNotExist) {
			if st, e := os.Lstat(to); e != nil || !st.Mode().IsRegular() {
				return rec, errors.New("restore result cannot be confirmed")
			}
		} else if err != nil {
			return rec, err
		} else if _, e := os.Lstat(to); !errors.Is(e, fs.ErrNotExist) {
			return rec, errors.New("restored data destination is not empty")
		} else if e = durableMove(from, to); e != nil {
			return rec, e
		}
	}
	return rec, nil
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
	return errors.Join(syncDir(filepath.Dir(from)), syncDir(filepath.Dir(to)))
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
