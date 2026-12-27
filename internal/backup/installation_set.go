package backup

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// With separate tenants the running service makes the backup itself: one set
// with an archive of the platform, one of every tenant and the records that a
// start needs. Only the service can read all of them while it runs.

// setsKept is the retention of the daily backup, as in vernimpd-backup.service.
const setsKept = 14

// maxStartRecords bounds the start records. A few hundred starts need far less.
const maxStartRecords = 32 << 20

// InstallationCell is the open database of one tenant. A suspended tenant has
// no writer: its file is closed, and the backup leaves every byte as it is.
type InstallationCell struct {
	DB         *store.DB
	Audit      *audit.Writer
	Generation int
}

// InstallationOptions borrows the handles of the running service. The caller
// keeps every tenant in its state until the set is finished. A tenant without a
// cell is recorded as failed, unless a restore left it out for good.
type InstallationOptions struct {
	Platform                  *store.DB
	Audit                     *audit.Writer
	Installation              *vault.Vault
	Cells                     map[string]InstallationCell
	Omitted                   []string
	Out, ServerVersion, Actor string
	Clock                     clock.Clock
	// StartRecords returns what a start of these databases needs besides them.
	// It is called before the first archive, so that it never runs ahead.
	StartRecords func(context.Context) ([]byte, error)
}

// CreateInstallation makes or resumes one set. The record is that of the
// platform's archive. Without a complete set there is no record.
func CreateInstallation(ctx context.Context, opt InstallationOptions) (Record, error) {
	if opt.Platform == nil || opt.Audit == nil || opt.Installation == nil || opt.Clock == nil || opt.StartRecords == nil ||
		opt.ServerVersion == "" || !filepath.IsAbs(opt.Out) {
		return Record{}, store.ErrConflict
	}
	cells := make(map[string]setCell, len(opt.Cells))
	for id, c := range opt.Cells {
		cells[id] = setCell{db: c.DB, aud: c.Audit, generation: c.Generation}
	}
	s := backupSet{platform: opt.Platform, installation: opt.Installation, service: &opt,
		opt: CreateOptions{Out: opt.Out, ServerVersion: opt.ServerVersion, Actor: opt.Actor, Clock: opt.Clock, cells: cells}}
	err := s.run(ctx)
	if err != nil && !errors.Is(err, errSetRetention) {
		if errors.Is(err, errIncomplete) {
			if missing, e := s.failed(ctx); e == nil && len(missing) > 0 {
				return Record{}, wrap("backup_set_incomplete", notBackedUp(missing), err)
			}
		}
		return Record{}, wrap("backup_file_failed", "the backup of the installation could not be completed or verified", err)
	}
	set, e := store.GetBackupSet(ctx, opt.Platform.SQL(), s.id)
	if e != nil {
		return Record{}, e
	}
	// The age counts from the start of the set: nothing in it is older.
	if e := RecordCopy(ctx, opt.Platform, opt.Audit, opt.Clock, set.Created); e != nil {
		return Record{}, e
	}
	alert := retentionAlert(retentionFolder(opt.Out))
	if err != nil {
		err = wrap("backup_retention_failed", "the backup succeeded, but older backups could not be removed", err)
		if ctx.Err() == nil { // an interrupted pass says nothing about the folder
			err = errors.Join(err, opt.Audit.RaiseAlert(ctx, opt.Platform.SQL(), "system", backupID, alert, retentionMessage(s.record.Name, retentionFolder(opt.Out), deleteFailed, -1)))
		}
		return s.record, err
	}
	if err := opt.Audit.CloseAlert(ctx, opt.Platform.SQL(), "system", backupID, alert); err != nil {
		return s.record, wrap("backup_retention_failed", "the backup and its cleanup succeeded, but the alert about an earlier cleanup could not be closed", err)
	}
	return s.record, nil
}

// notBackedUp names what the last set lacks, for the alert and the console.
func notBackedUp(names []string) string {
	return "Not backed up: " + strings.Join(names, ", ") + ". The last complete backup stays. Check free disk space and the state of the named tenants, then make another backup."
}

// failed lists the names of the members without an archive.
func (s *backupSet) failed(ctx context.Context) ([]string, error) {
	names, err := store.TenantTitles(ctx, s.platform.SQL())
	if err != nil {
		return nil, err
	}
	members, err := store.ListBackupSetMembers(ctx, s.platform.SQL(), s.id)
	var out []string
	for _, m := range members {
		if m.State != "failed" {
			continue
		}
		if m.Target == platformTarget {
			out = append(out, "the platform")
		} else {
			out = append(out, names[m.Target])
		}
	}
	return out, err
}

// writer is the journal that the service itself uses for a database, so that
// its alerts reach the notification channels.
func (s *backupSet) writer(db *store.DB) *audit.Writer {
	if s.service != nil {
		if db == s.platform {
			return s.service.Audit
		}
		for _, c := range s.opt.cells {
			if c.db == db && c.aud != nil {
				return c.aud
			}
		}
	}
	return audit.New(db, s.opt.Clock)
}

func (s *backupSet) closed(target string) bool {
	return s.service != nil && target != platformTarget && s.opt.cells[target].aud == nil
}

// snapshot copies the committed state. The connections of the service refuse
// VACUUM, and SQLite must not touch the closed file of a suspended tenant.
func (p *publication) snapshot(ctx context.Context, live *store.DB, to string) error {
	if p != nil && p.set.closed(p.target) {
		return copyClosed(ctx, live.Path(), to)
	}
	if p != nil && p.set.service != nil {
		own, err := store.OpenExisting(ctx, live.Path())
		if err != nil {
			return err
		}
		defer own.Close()
		live = own
	}
	_, err := live.SQL().ExecContext(ctx, `VACUUM INTO ?`, to)
	return err
}

func copyClosed(ctx context.Context, from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, contextReader{ctx, in})
	return errors.Join(err, out.Close())
}

// checkRegister refuses a conversion in progress. A set may hold a finished
// one: only the first tenant of a converted installation carries it.
func (p *publication) checkRegister(ctx context.Context, snapshot *store.DB) error {
	if p == nil || p.set.service == nil {
		return checkRestoreRegister(ctx, snapshot)
	}
	return checkSetRegister(ctx, snapshot)
}

func checkSetRegister(ctx context.Context, snapshot *store.DB) error {
	return snapshot.Tx(ctx, func(tx *sql.Tx) error {
		if store.CheckNoSplitAttempt(ctx, tx, false) == nil {
			return nil
		}
		role, err := store.GetDatabaseRole(ctx, tx)
		if err != nil {
			return err
		}
		id, _, err := store.GetInstance(ctx, tx)
		if err != nil {
			return err
		}
		if class, err := store.ClassifySplitRestart(ctx, tx, role, id); err != nil || role.Role != "tenant" || class != store.SplitRestartTerminal {
			return store.ErrConflict
		}
		return nil
	})
}

func startName(id string) string { return id + ".start" }

// writeStart publishes the start records of the set once. Their digest is in
// the journal before the platform's snapshot, so that archive authenticates them.
func (s *backupSet) writeStart(ctx context.Context) error {
	if s.service == nil {
		return nil
	}
	err := s.checkStart(ctx, s.platform.SQL())
	if err == nil || !errors.Is(err, os.ErrNotExist) && !errors.Is(err, store.ErrNotFound) {
		return evidenceError(err)
	}
	if _, err := s.prepared(ctx, platformTarget); err == nil {
		return parkReason("the start records are missing")
	} else if !errors.Is(err, store.ErrNotFound) {
		return evidenceError(err)
	}
	raw, err := s.service.StartRecords(ctx)
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxStartRecords {
		return errArchive
	}
	return publishFile(filepath.Join(s.opt.Out, startName(s.id)), raw, func() error {
		return store.BackupIntent(ctx, s.platform.SQL(), s.id, "start", s.instance, digest(raw), s.opt.Clock.Now())
	})
}

// checkStart compares the file with the digest in the journal of q.
func (s *backupSet) checkStart(ctx context.Context, q store.Querier) error {
	if s.service == nil {
		return nil
	}
	_, err := s.readStart(ctx, q)
	return err
}

func (s *backupSet) readStart(ctx context.Context, q store.Querier) ([]byte, error) {
	want, err := store.LastBackupIntent(ctx, q, s.id, "start", s.instance)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(s.opt.Out, startName(s.id))
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxStartRecords {
		return nil, errArchive
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if digest(raw) != want {
		return nil, errArchive
	}
	return raw, nil
}

// publishFile gives a complete, synced file its name. An existing one stays.
func publishFile(path string, raw []byte, record func() error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".manifest-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err = record(); err != nil {
		return err
	}
	return errors.Join(os.Link(f.Name(), path), syncDir(dir))
}

// newestComplete is the set that a restore takes. Retention keeps all of it.
func (s *backupSet) newestComplete(ctx context.Context) (string, error) {
	sets, err := store.ListBackupSets(ctx, s.platform.SQL())
	if err != nil {
		return "", err
	}
	for _, set := range sets {
		if set.State == "complete" && !strings.HasPrefix(set.ID, updateSetPrefix) {
			return set.ID, nil
		}
	}
	return "", nil
}

// pruneSets keeps the newest complete sets. An incomplete one stays only while
// it holds the newest usable archive of a database, so a long row of failures
// keeps the last of them and nothing else. A file goes only while it is the one
// that its set recorded.
func (s *backupSet) pruneSets(ctx context.Context) error {
	sets, err := store.ListBackupSets(ctx, s.platform.SQL())
	if err != nil {
		return err
	}
	tenants, err := store.ListTenants(ctx, s.platform.SQL())
	if err != nil {
		return err
	}
	open := map[string]bool{platformTarget: true} // no usable archive seen yet
	for _, t := range tenants {
		if t.State != "deleted" {
			open[t.ID] = true
		}
	}
	complete := 0
	var errs []error
	for _, set := range sets {
		if strings.HasPrefix(set.ID, updateSetPrefix) || set.State == "pending" {
			continue
		}
		keep := set.State == "complete" && complete < setsKept
		if keep {
			complete++
		}
		held, err := s.usable(ctx, set.ID, open)
		if err != nil {
			return err // nothing older may go on a guess
		}
		for _, target := range held {
			delete(open, target)
		}
		if !keep && len(held) == 0 {
			errs = append(errs, s.removeSet(ctx, set.ID))
		}
	}
	return errors.Join(errs...)
}

// usable lists the wanted databases that a restore could take from a set. It
// reads the signed list itself: the set that this server was restored from has
// no finished record here.
func (s *backupSet) usable(ctx context.Context, id string, wanted map[string]bool) (held []string, err error) {
	gone := func(err error) bool {
		return errors.Is(err, os.ErrNotExist) || errors.Is(err, errArchive) || errors.Is(err, errIncomplete)
	}
	list, err := readList(s.opt.Out, id, s.installation)
	if err == nil {
		if !slices.ContainsFunc(list.Members, func(m setMember) bool { return m.State == "success" && wanted[m.Target] }) {
			return nil, nil
		}
		_, err = list.platform(ctx, s.opt.Out)
	}
	if gone(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	for _, m := range list.Members {
		if m.State != "success" || !wanted[m.Target] {
			continue
		}
		if m.Target != platformTarget { // read above
			if _, err := list.part(ctx, s.opt.Out, m.Target); gone(err) {
				continue
			} else if err != nil {
				return nil, err
			}
		}
		held = append(held, m.Target)
	}
	return held, nil
}

func (s *backupSet) removeSet(ctx context.Context, id string) error {
	members, err := store.ListBackupSetMembers(ctx, s.platform.SQL(), id)
	if err != nil {
		return err
	}
	var gone []string
	dirs := []string{s.opt.Out}
	for _, m := range members {
		if m.State != "success" {
			continue
		}
		if _, err := memberFile(ctx, s.opt.Out, m); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		dir := memberDir(s.opt.Out, m.Target)
		gone = append(gone, filepath.Join(dir, m.Archive))
		dirs = append(dirs, dir)
	}
	// The manifest goes last. Until then the set counts as one to remove.
	for _, name := range []string{startName(id), id + ".vset"} {
		path := filepath.Join(s.opt.Out, name)
		if st, err := os.Lstat(path); err == nil && st.Mode().IsRegular() {
			gone = append(gone, path)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	if err := store.BackupIntent(ctx, s.platform.SQL(), id, "prune", s.instance, strconv.Itoa(len(gone))+" files", s.opt.Clock.Now()); err != nil {
		return err
	}
	for _, path := range gone {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	slices.Sort(dirs)
	var errs []error
	for _, dir := range slices.Compact(dirs) {
		errs = append(errs, syncDir(dir))
	}
	return errors.Join(errs...)
}

func (p *publication) writer(db *store.DB, clk clock.Clock) *audit.Writer {
	if p == nil {
		return audit.New(db, clk)
	}
	return p.set.writer(db)
}

// report opens the alert about a damaged record of deleted keys, where the
// source can take one.
func (p *publication) report(ctx context.Context, db *store.DB, clk clock.Clock, err error) error {
	if p != nil && p.set.closed(p.target) {
		return err
	}
	return erasure.Report(ctx, db, p.writer(db, clk), err)
}

// LastComplete is the start of the newest complete set, or zero.
func LastComplete(ctx context.Context, q store.Querier) (time.Time, error) {
	sets, err := store.ListBackupSets(ctx, q)
	if err != nil {
		return time.Time{}, err
	}
	i := slices.IndexFunc(sets, func(s store.BackupSet) bool {
		return s.State == "complete" && !strings.HasPrefix(s.ID, updateSetPrefix)
	})
	if i < 0 {
		return time.Time{}, nil
	}
	return sets[i].Created, nil
}
