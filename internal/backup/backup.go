package backup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const createdAction = "backup.created"

// Step reports one completed step and contains no filesystem paths or secrets.
type Step func(string)

func (s Step) say(msg string) {
	if s != nil {
		s(msg)
	}
}

// CreateOptions describes an online backup. Zero Keep disables pruning.
type CreateOptions struct {
	Database, Out, ServerVersion string
	// Actor identifies the administrator for an on-demand console backup.
	// Filesystem-authorized commands retain their existing audit identity.
	Actor      string
	KEKFile    string
	KEKVersion uint32
	Keep       int
	Clock      clock.Clock
	Progress   Step

	// Ordinary Create callers cannot supply split bindings. The offline
	// update entry builds its own bindings from pinned database handles.
	cells map[string]setCell
	// Borrowed, read-only MAC verifiers, one vault per retained installation
	// version. The caller owns their lifetime; Create owns only the live key.
	retained map[uint32]*vault.Vault
	// Only CreateCombined binds the full write stream to a migration result.
	migration *combinedPublication
}

// Record is the immutable history of one verified backup created by this instance.
type Record struct {
	CreatedAt     time.Time  `json:"createdAt"`
	Name          string     `json:"name"`
	SizeBytes     int64      `json:"sizeBytes"`
	ChainHead     audit.Head `json:"chainHead"`
	Authenticated bool       `json:"authenticated"`
	Warning       string     `json:"warning,omitempty"` // for the console, never recorded
}

// Create is the common backup-set entry for the timer, hook and console. A
// combined installation still produces exactly one archive, with no set writes.
// Never migrate the source or take the running server's instance lock.
func Create(ctx context.Context, opt CreateOptions) (Record, error) {
	var out Record
	if opt.Clock == nil || opt.Database == "" || opt.Out == "" || opt.ServerVersion == "" || opt.KEKFile == "" || opt.Keep < 0 {
		return out, errors.New("backup requires a database, output directory, server version, clock, key-encryption key file and non-negative retention")
	}
	v, err := loadKey(opt.KEKFile, opt.KEKVersion)
	if err != nil {
		return out, wrap("backup_key_unavailable", "the configured key-encryption key file could not be loaded", err)
	}
	defer v.Zero()
	live, err := store.OpenExisting(ctx, opt.Database)
	if err != nil {
		return out, wrap("backup_source_unavailable", "the existing database could not be opened", err)
	}
	defer live.Close()
	if ok, err := (&keystore.Keystore{Vault: v}).ProveKEK(ctx, live.SQL()); err != nil || !ok {
		return out, wrap("backup_key_unverified", "the configured key-encryption key could not be proved against the source database", err)
	}
	if opt.cells != nil {
		s := backupSet{opt: opt, platform: live, installation: v}
		if err := s.run(ctx); err != nil {
			var missing missingSetKey
			switch {
			case errors.Is(err, errSetRetention):
				msg := "the backup succeeded, but the retention pass did not finish"
				if errors.As(err, &missing) {
					msg += ": " + missing.Error()
				}
				return s.record, wrap("backup_retention_failed", msg, err)
			case errors.As(err, &missing):
				return s.record, wrap("backup_key_unavailable", missing.Error(), err)
			case errors.Is(err, errAbandoned):
				return s.record, wrap("backup_file_failed", errAbandoned.Error(), err)
			default:
				return s.record, wrap("backup_file_failed", "the backup set could not be completed or verified", err)
			}
		}
		return s.record, nil
	}
	return createArchive(ctx, opt, live, v, nil)
}

func createArchive(ctx context.Context, opt CreateOptions, live *store.DB, v *vault.Vault, member *publication) (Record, error) {
	var out Record
	if opt.migration == nil && (member == nil || member.set.service == nil) {
		if err := checkRestoreRegister(ctx, live); err != nil {
			return out, err
		}
	}
	// Read the anchor first: a concurrent anchor append cannot then name a
	// commit from after the SQLite snapshot. Ignore a partial final line.
	anchor, err := readAnchor(opt.Database + ".audit-anchor")
	if err != nil {
		return out, wrap("backup_anchor_invalid", "the source audit anchor is missing or unreadable", err)
	}
	if opt.migration == nil {
		if err := os.MkdirAll(opt.Out, 0o700); err != nil {
			return out, fileError(err)
		}
	}
	stage, err := os.MkdirTemp(opt.Out, ".vernimp-backup-")
	if err != nil {
		return out, fileError(err)
	}
	defer os.RemoveAll(stage)
	snapshot := filepath.Join(stage, databaseName)
	file, err := os.OpenFile(snapshot, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return out, fileError(err)
	}
	if err := file.Close(); err != nil {
		return out, fileError(err)
	}
	createdAt := opt.Clock.Now().UTC()
	if err := member.snapshot(ctx, live, snapshot); err != nil {
		return out, wrap("backup_snapshot_failed", "SQLite could not take the backup snapshot", err)
	}
	opt.Progress.say("SQLite snapshot taken.")
	m, err := describe(ctx, opt.Clock, snapshot, anchor, Manifest{FormatVersion: formatVersion, ServerVersion: opt.ServerVersion, CreatedAt: createdAt})
	if err != nil {
		return out, err
	}
	sha, err := fileDigest(ctx, snapshot)
	if err != nil {
		return out, fileError(err)
	}
	snap, err := store.OpenSnapshot(ctx, snapshot)
	if err != nil {
		return out, fileError(err)
	}
	if opt.migration == nil {
		if err := member.checkRegister(ctx, snap); err != nil {
			return out, errors.Join(err, snap.Close())
		}
	}
	if err := member.checkSnapshot(ctx, snap, m, v); err != nil {
		return out, wrap("backup_source_unavailable", "the snapshot does not match the backup source", errors.Join(err, snap.Close()))
	}
	if p := opt.migration; p != nil {
		if err := p.checkSnapshot(ctx, snap, m); err != nil {
			return out, errors.Join(err, snap.Close())
		}
	}
	ledger, err := erasure.Snapshot(ctx, snap, opt.Database, v)
	if err = errors.Join(err, snap.Close()); err != nil {
		return out, member.report(ctx, live, opt.Clock, err)
	}
	m.SHA256 = map[string]string{databaseName: sha, anchorName: digest(anchor), erasureName: digest(ledger)}
	name := namePrefix(m) + strings.TrimPrefix(store.NewID("archive"), "archive_") + ".vbackup"
	archive := filepath.Join(stage, name)
	f, err := os.OpenFile(archive, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return out, fileError(err)
	}
	var dst io.Writer = f
	if p := opt.migration; p != nil {
		dst = io.MultiWriter(f, p.stream)
	}
	err = writeArchive(ctx, dst, m, snapshot, &sidecars{anchor: anchor, ledger: ledger}, v)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return out, fileError(err)
	}
	opt.Progress.say("Authenticated archive written; it does not contain the key-encryption key.")
	if err := os.Remove(snapshot); err != nil {
		return out, fileError(err)
	}
	_, checked, err := verify(ctx, opt.Clock, archive, snapshot, v, false)
	if err != nil {
		return out, err
	}
	if p := opt.migration; p != nil {
		if checked.archiveSHA256 != p.digest() {
			return out, errArchive
		}
		p.verified = checked.archiveInfo
	}
	if err := proveKey(ctx, snapshot, v, nil); err != nil {
		return out, err
	}
	// Both ordinary restore and automatic rollback require this proof. Do it
	// before publishing or pruning the last usable recovery point.
	if err := proveIssuingCAKeys(ctx, snapshot, v); err != nil {
		return out, err
	}
	opt.Progress.say("Archive authentication, checksums, snapshot and audit chain verified.")
	st, err := os.Stat(archive)
	if err != nil {
		return out, fileError(err)
	}
	verified := Record{CreatedAt: m.CreatedAt, Name: name, SizeBytes: st.Size(), ChainHead: m.ChainHead, Authenticated: true}
	if member != nil {
		if err := member.prepare(ctx, archive, verified); err != nil {
			return out, err
		}
	}
	if p := opt.migration; p != nil {
		if err := p.prepare(ctx, archive, verified); err != nil {
			return out, err
		}
	}
	// Exclude an intent between the last comparison and publication, even
	// for a scheduled backup running in another process. Never publish an
	// older snapshot after permanent deletion has already reported success.
	if err = ctx.Err(); err != nil {
		return out, err
	}
	var existing []os.DirEntry
	var listErr error
	err = live.Tx(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
		if err := erasure.CheckPublication(ctx, tx, opt.Database, v, ledger); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if p := opt.migration; p != nil {
			if err := p.checkBoundary(ctx, tx); err != nil {
				return err
			}
		} else if member == nil || member.set.service == nil {
			if err := store.CheckNoSplitAttempt(ctx, tx, true); err != nil {
				return err
			}
		}
		if opt.Keep > 0 {
			// Publication is serialized across processes. Capture just the names
			// here so even a delayed pass cannot prune a later publication.
			// Defer inspection and any listing error until after the audit.
			existing, listErr = os.ReadDir(opt.Out)
		}
		if err := os.Link(archive, filepath.Join(opt.Out, name)); err != nil {
			return fileError(err)
		}
		return nil
	})
	if err != nil {
		return out, member.report(ctx, live, opt.Clock, err)
	}
	out = verified
	if err := syncDir(opt.Out); err != nil {
		return out, fileError(err)
	}
	if p := opt.migration; p != nil {
		// Migration evidence is separate from ordinary freshness and retention.
		opt.Progress.say("Migration archive linked; confirmation pending.")
		if err := p.confirm(ctx, out); err != nil {
			return Record{}, err
		}
		return out, nil
	}
	opt.Progress.say("Verified archive published: " + name)
	if member != nil && member.set.closed(member.target) {
		return out, nil // the file of a suspended tenant takes no entry
	}
	aud := member.writer(live, opt.Clock)
	// The ledger verified, so an alert about it is out of date. The archive is
	// published already; failing to close the alert does not undo that.
	if err := aud.CloseAlert(context.WithoutCancel(ctx), live.SQL(), erasure.AlertObjectType, erasure.AlertObjectID, erasure.ConditionInvalid); err != nil {
		opt.Progress.say("The alert about the record of deleted certificate keys could not be closed. VERNIMP checks the record again at the next start.")
	}
	event := out.event(opt.Actor, m.InstanceID)
	if member != nil && member.set.update != nil {
		event.Action = updateArchiveAction
	}
	err = aud.Append(ctx, event)
	if err != nil {
		return out, wrap("backup_audit_failed", "the verified archive exists, but its success could not be recorded in the live audit log", err)
	}
	opt.Progress.say("Backup recorded in the live audit log.")
	if opt.Keep > 0 {
		result := retentionResult{actor: event.Actor, instance: m.InstanceID, folder: retentionFolder(opt.Out), name: name}
		if listErr != nil {
			return out, result.stopped(ctx, aud, folderUnreadable, 0, wrap("backup_retention_failed", "the backup succeeded, but the backups folder could not be listed", listErr))
		}
		pass := retention{dir: opt.Out, instance: m.InstanceID, existing: existing, published: out, verified: checked}
		n, err := pass.prune(ctx, opt.Keep)
		if errors.Is(err, errPublicationLost) {
			if err == errPublicationLost && pass.superseded(ctx, live.SQL(), v, snapshot) {
				opt.Progress.say("A later verified backup replaced this archive. Retention stopped.")
				return out, nil
			}
			return out, result.stopped(ctx, aud, archiveUnverified, n, wrap("backup_retention_failed", "retention stopped because "+name+" could no longer be verified. Keep earlier backups and check the backups folder", err))
		}
		if err != nil {
			return out, result.stopped(ctx, aud, deleteFailed, n, wrap("backup_retention_failed", "the backup succeeded, but the retention pass did not finish", err))
		}
		opt.Progress.say(fmt.Sprintf("Retention removed %d older archive(s).", n))
		// Backup and cleanup are done. A later cleanup closes an older alert.
		if err := result.finished(context.WithoutCancel(ctx), live.SQL(), aud); err != nil {
			opt.Progress.say("The end of this cleanup could not be recorded. An older alert about the cleanup stays open until a later one succeeds.")
		}
	}
	return out, nil
}

func (r Record) event(actor, instance string) audit.Event {
	if actor == "" {
		actor = "cli"
	}
	return audit.Event{Actor: actor, Action: createdAction, ObjectType: "instance", ObjectID: instance,
		Detail: map[string]any{"name": r.Name, "size_bytes": r.SizeBytes, "created_at": r.CreatedAt, "head_seq": r.ChainHead.Seq, "head_hash": r.ChainHead.Hash, "head_rows": r.ChainHead.Rows, "authenticated": true}}
}

func readAnchor(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxAnchor+1))
	if err != nil {
		return nil, err
	}
	i := bytes.LastIndexByte(b, '\n')
	if i < 0 || len(b) > maxAnchor {
		return nil, errors.New("no complete audit anchor or anchor too large")
	}
	return b[:i+1], nil
}

func validateAnchor(ctx context.Context, db *store.DB, b []byte) error {
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return errors.New("no complete anchor")
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	// Same last/next-to-last recovery semantics as app.checkAnchor. Old lines
	// can legitimately disagree after an explicitly accepted chain repair.
	for i := len(lines) - 1; i >= 0 && i >= len(lines)-2; i-- {
		f := strings.Fields(lines[i])
		if len(f) < 2 {
			continue
		}
		seq, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || seq < 0 {
			continue
		}
		var got string
		if err := db.SQL().QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq=?`, seq).Scan(&got); err != nil {
			return err
		}
		if got != f[1] {
			return audit.ErrChainBroken
		}
		return nil
	}
	return errors.New("no readable audit anchor")
}

func describe(ctx context.Context, clk clock.Clock, path string, anchor []byte, m Manifest) (Manifest, error) {
	db, err := store.OpenSnapshot(ctx, path)
	if err != nil {
		return m, wrap("backup_snapshot_invalid", "the archived SQLite database could not be opened read-only", err)
	}
	defer db.Close()
	m.SchemaVersion, err = store.SchemaVersion(ctx, db.SQL())
	if err != nil {
		return m, wrap("backup_schema_invalid", "the backup database has no readable schema version", err)
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return m, err
	}
	if m.SchemaVersion < 1 || m.SchemaVersion > latest {
		return m, schemaError(m.SchemaVersion, latest)
	}
	if err := verifySchema(ctx, db.SQL(), m.SchemaVersion, m.FormatVersion != legacyFormat); err != nil {
		return m, err
	}
	var check string
	if err := db.SQL().QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&check); err != nil || check != "ok" {
		return m, wrap("backup_snapshot_invalid", "the archived SQLite database did not pass its integrity check", err)
	}
	m.InstanceID, _, err = store.GetInstance(ctx, db.SQL())
	if err != nil || !instancePattern.MatchString(m.InstanceID) {
		return m, wrap("backup_instance_invalid", "the snapshot does not have a valid instance id; initialize the source first", err)
	}
	m.ChainHead, err = audit.New(db, clk).Head(ctx)
	if err != nil {
		return m, wrap("backup_audit_invalid", "the audit chain in the snapshot does not verify", err)
	}
	if err := validateAnchor(ctx, db, anchor); err != nil {
		return m, wrap("backup_anchor_invalid", "the source audit anchor does not match the snapshot's audit chain", err)
	}
	return m, nil
}

func verify(ctx context.Context, clk clock.Clock, from, dst string, v *vault.Vault, allowLegacy bool) (Manifest, *sidecars, error) {
	m, files, err := unpack(ctx, from, dst, v, allowLegacy)
	if err != nil {
		var coded cause.Causer
		if errors.As(err, &coded) {
			return m, nil, err
		}
		var file *os.PathError
		if errors.As(err, &file) {
			return m, nil, fileError(err)
		}
		return m, nil, wrap("backup_archive_invalid", errArchive.Error(), err)
	}
	latest, err := store.LatestSchemaVersion()
	if err != nil {
		return m, nil, err
	}
	if m.SchemaVersion > latest {
		return m, nil, schemaError(m.SchemaVersion, latest)
	}
	observed, err := describe(ctx, clk, dst, files.anchor, m)
	if err != nil {
		return m, nil, err
	}
	if observed.ChainHead != m.ChainHead {
		return m, nil, wrap("backup_audit_invalid", "the audit chain does not end at the manifest's recorded head", audit.ErrChainBroken)
	}
	if observed.SchemaVersion != m.SchemaVersion || observed.InstanceID != m.InstanceID {
		return m, nil, wrap("backup_archive_invalid", "the backup manifest does not identify the enclosed SQLite database", errArchive)
	}
	return m, files, nil
}

func schemaError(version, latest int) error {
	return wrap("backup_schema_unsupported", fmt.Sprintf("database schema %d is not supported by this binary (supports through %d)", version, latest), nil)
}

var errPublicationLost = errors.New("the published backup could no longer be verified")

type retention struct {
	dir, instance string
	existing      []os.DirEntry
	published     Record
	verified      *sidecars
}

// A later pass may already have retired our name. Only accept a new,
// authenticated archive in this folder with a matching live success record.
// Audit order alone is insufficient: the first publisher may log last.
func (r retention) superseded(ctx context.Context, q store.Querier, v *vault.Vault, scratchDB string) bool {
	if _, err := os.Lstat(filepath.Join(r.dir, r.published.Name)); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	rows, err := q.QueryContext(ctx, `SELECT json_extract(detail,'$.name'), json_extract(detail,'$.size_bytes'), json_extract(detail,'$.head_hash')
		FROM audit_log WHERE action='backup.created' AND object_type='instance' AND object_id=? AND seq>?
		AND outcome='ok' AND json_extract(detail,'$.authenticated')=1 ORDER BY seq DESC`, r.instance, r.published.ChainHead.Seq)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var name, head string
		var size int64
		if rows.Scan(&name, &size, &head) != nil {
			return false
		}
		if name == r.published.Name || ArchiveBasename(name, r.instance) == "" || slices.ContainsFunc(r.existing, func(e os.DirEntry) bool { return e.Name() == name }) {
			continue
		}
		path := filepath.Join(r.dir, name)
		m, st, ok := candidate(path, r.instance)
		if !ok || st.Size() != size || m.ChainHead.Hash != head {
			continue
		}
		// Release the read transaction and reuse our private extraction
		// space rather than requiring room for another database.
		if rows.Close() != nil || os.Remove(scratchDB) != nil {
			return false
		}
		manifest, files, err := unpack(ctx, path, scratchDB, v, false)
		if err != nil || !os.SameFile(st, files.archiveInfo) || manifest.InstanceID != r.instance || manifest.ChainHead.Hash != head {
			return false
		}
		after, err := os.Lstat(path)
		return err == nil && os.SameFile(st, after) && after.Size() == size && after.ModTime().Equal(st.ModTime())
	}
	return false
}

func (r retention) prune(ctx context.Context, keep int) (int, error) {
	type archive struct {
		path string
		m    Manifest
		info os.FileInfo
	}
	var all []archive
	for _, e := range r.existing {
		if e.Name() == r.published.Name {
			continue
		}
		path := filepath.Join(r.dir, e.Name())
		if m, st, ok := candidate(path, r.instance); ok {
			all = append(all, archive{path, m, st})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if cmp := all[i].m.CreatedAt.Compare(all[j].m.CreatedAt); cmp != 0 {
			return cmp > 0
		}
		return all[i].path > all[j].path
	})
	// Reserve a current slot for this publication, even on a timestamp tie.
	// Repeated clock corrections share one bounded later-dated history.
	survivor := filepath.Join(r.dir, r.published.Name)
	verified := r.verified.archiveInfo
	if checkCombinedFile(ctx, survivor, verified, r.verified.archiveSHA256) != nil {
		return 0, errPublicationLost
	}
	current, future := keep-1, keep
	var n int
	var errs []error
	var lost bool
	for _, a := range all {
		if a.m.CreatedAt.After(r.published.CreatedAt) {
			if future > 0 {
				future--
				continue
			}
		} else if current > 0 {
			current--
			continue
		}
		if st, err := os.Lstat(a.path); err != nil || !os.SameFile(a.info, st) {
			continue
		}
		if st, err := os.Lstat(survivor); err != nil || !os.SameFile(st, verified) || st.Size() != verified.Size() || !st.ModTime().Equal(verified.ModTime()) {
			lost = true
			break
		}
		if err := os.Remove(a.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		} else if err == nil {
			n++
		}
	}
	if n > 0 {
		errs = append(errs, syncDir(r.dir))
	}
	err := errors.Join(errs...)
	if lost {
		if err != nil {
			return n, errors.Join(errPublicationLost, err)
		}
		return n, errPublicationLost
	}
	return n, err
}

func syncDir(path string) error {
	// Windows FlushFileBuffers does not support directory handles. Payloads
	// have already been flushed, and no unquarantined database is published.
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
