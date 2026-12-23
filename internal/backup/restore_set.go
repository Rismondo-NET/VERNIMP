package backup

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// setSuffix is the ending of the file that lists the parts of one backup.
const setSuffix = ".vset"

// RestoreSetOptions describes an offline restore of a whole installation with
// separate tenants into Dir, an empty private folder.
type RestoreSetOptions struct {
	From     string // the backup folder, or one list in it
	Dir      string
	Key      *vault.Vault
	Clock    clock.Clock
	Progress Step
	Inspect  func(context.Context, *store.DB) error // of the platform
}

// RestoredSet is what lies in Dir afterwards. Each database went through the
// same checks and holds as the restore of a single one.
type RestoredSet struct {
	Manifest // of the platform
	ID       string
	Start    []byte // the start records, as the service gave them to the backup
	Tenants  []RestoredTenant
}

// RestoredTenant has a Problem when its part could not be used. Nothing of it
// is in Dir then.
type RestoredTenant struct {
	store.Tenant
	Problem string
}

// RestoreSet verifies a set and builds its databases. Without the platform's
// part nothing can be restored. A tenant whose part is missing, damaged or not
// the listed one is left out with the reason.
func RestoreSet(ctx context.Context, opt RestoreSetOptions) (out RestoredSet, err error) {
	if opt.Key == nil || opt.Clock == nil || opt.Dir == "" || opt.From == "" {
		return out, store.ErrConflict
	}
	root, sets, from, err := chooseSet(ctx, opt.From, opt.Key)
	if err != nil {
		return out, err
	}
	list := sets[0]
	out.ID = list.ID
	s := backupSet{service: &InstallationOptions{}, installation: opt.Key, id: list.ID, instance: list.Platform, opt: CreateOptions{Out: root, Clock: opt.Clock}}
	unusable := func(err error) error { return platformUnusable(ctx, root, sets, err) }
	base := RestoreOptions{vault: opt.Key, set: true, Clock: opt.Clock, Progress: opt.Progress}
	platformPath := filepath.Join(opt.Dir, "platform.db")
	own := base
	own.Database, own.From, own.Inspect = platformPath, from, opt.Inspect
	if out.Manifest, err = Restore(ctx, own); err != nil {
		return out, cmp.Or(storageError(err, opt.Dir), err)
	}
	platform, err := store.OpenExisting(ctx, platformPath)
	if err != nil {
		return out, cmp.Or(storageError(err, opt.Dir), fileError(err))
	}
	defer func() { err = errors.Join(err, platform.Close()) }()
	s.platform = platform
	if out.InstanceID != list.Platform {
		return out, unusable(errArchive)
	}
	rows, err := s.closeRestored(ctx, list)
	if err != nil {
		return out, cmp.Or(storageError(err, opt.Dir), unusable(err))
	}
	if out.Start, err = s.readStart(ctx, platform.SQL()); err != nil {
		return out, unusable(err)
	}
	for _, row := range rows {
		if !cellpath.ValidID(row.ID) {
			return out, unusable(errArchive)
		}
		if !row.Default {
			if err := os.MkdirAll(filepath.Join(opt.Dir, "tenants", row.ID, strconv.Itoa(row.Generation)), 0o700); err != nil {
				return out, cmp.Or(storageError(err, opt.Dir), err)
			}
		}
		path, err := cellpath.CellPath(filepath.Join(opt.Dir, "vernimp.db"), row)
		if err != nil {
			return out, unusable(err)
		}
		tenant := RestoredTenant{Tenant: row}
		if from, err := list.part(ctx, root, row.ID); errors.Is(err, errIncomplete) {
			tenant.Problem = "was not in this backup"
			if list.state(row.ID) == "omitted" {
				tenant.Problem = LeftOut
			}
		} else if errors.Is(err, os.ErrNotExist) {
			tenant.Problem = "its archive is missing"
		} else if errors.Is(err, errArchive) {
			tenant.Problem = "its archive is damaged or not the one of this backup"
		} else if err != nil {
			return out, cmp.Or(ctx.Err(), storageError(err, from), err)
		} else if err := restoreMember(ctx, base, platform, row.ID, from, path); err != nil {
			if stop := cmp.Or(ctx.Err(), storageError(err, opt.Dir)); stop != nil {
				return out, stop
			}
			tenant.Problem = "its archive failed the checks"
			for _, suffix := range []string{"", ".audit-anchor", ".erasures", ".lock"} {
				if err := os.Remove(path + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
					return out, fileError(err)
				}
			}
		}
		out.Tenants = append(out.Tenants, tenant)
	}
	return out, walMode(ctx, platform)
}

func restoreMember(ctx context.Context, opt RestoreOptions, platform *store.DB, id, from, to string) error {
	ring, err := (&keystore.Keystore{Vault: opt.vault, Clock: opt.Clock}).LoadTenantVault(ctx, platform, id)
	if err != nil {
		return err
	}
	defer ring.Zero()
	opt.vault, opt.Database, opt.From = ring, to, from
	if _, err = RestoreTenant(ctx, opt, platform, id); err != nil {
		return err
	}
	db, err := store.OpenExisting(ctx, to)
	if err != nil {
		return err
	}
	err = db.Tx(ctx, func(tx *sql.Tx) error { return store.CheckCellSecrets(ctx, tx, ring) })
	return errors.Join(err, walMode(ctx, db), db.Close())
}

// walMode returns a snapshot to the mode in which the service keeps it.
func walMode(ctx context.Context, db *store.DB) error {
	var mode string
	if err := db.SQL().QueryRowContext(ctx, `PRAGMA journal_mode=WAL`).Scan(&mode); err != nil || mode != "wal" {
		return errors.Join(errArchive, err)
	}
	return nil
}

// closeRestored compares the list with the snapshot that was taken while this
// set was made, and ends the set there. The restored server never resumes it.
func (s *backupSet) closeRestored(ctx context.Context, list setManifest) ([]store.Tenant, error) {
	q := s.platform.SQL()
	pending, err := store.PendingBackupSets(ctx, q)
	if err != nil || len(pending) != 1 || pending[0].ID != s.id {
		return nil, errArchive
	}
	members, err := store.ListBackupSetMembers(ctx, q, s.id)
	if err != nil || len(members) != len(list.Members) {
		return nil, errArchive
	}
	for i, m := range members {
		want := list.Members[i]
		if m.Target != want.Target || m.Target != platformTarget && (m.State != want.State || m.Archive != want.Archive ||
			m.State == "success" && hex.EncodeToString(m.SHA256[:]) != want.SHA256) {
			return nil, errArchive
		}
	}
	all, err := store.ListTenants(ctx, q)
	if err != nil {
		return nil, err
	}
	rows := slices.DeleteFunc(all, func(t store.Tenant) bool { return t.State == "deleted" })
	if len(rows) != len(members)-1 || slices.ContainsFunc(rows, func(t store.Tenant) bool {
		return !slices.ContainsFunc(members, func(m store.BackupSetMember) bool { return m.Target == t.ID })
	}) {
		return nil, errArchive
	}
	return rows, s.platform.Tx(ctx, func(tx *sql.Tx) error {
		for i := range rows {
			if rows[i].State != "deleting" {
				continue
			}
			if err := s.keepTenant(ctx, tx, rows[i]); err != nil {
				return err
			}
			rows[i].State = "suspended"
		}
		return store.AbandonBackupSet(ctx, tx, s.id, "this server was restored from it", s.opt.Clock.Now())
	})
}

const (
	deletionCancelled = "tenant.deletion_cancelled"
	restoreActor      = "system:restore"
)

// keepTenant takes a deletion back that waited when the backup was made. Its
// date may have passed, and a person may have taken it back since. A restore
// never erases a tenant.
func (s *backupSet) keepTenant(ctx context.Context, tx *sql.Tx, t store.Tenant) error {
	change, err := store.GetTenantTransition(ctx, tx, t.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	detail := map[string]any{"name": t.Name}
	if change.Kind == store.TenantDeleting {
		detail["due"] = change.Due.UTC().Format(time.RFC3339)
		if err := store.EndTenantTransition(ctx, tx, t.ID, store.TenantDeleting); err != nil {
			return err
		}
	}
	if err := store.ChangeTenantState(ctx, tx, t.ID, "deleting", "suspended", s.opt.Clock.Now()); err != nil {
		return err
	}
	return audit.New(s.platform, s.opt.Clock).AppendTx(ctx, tx, audit.Event{Actor: restoreActor, Action: deletionCancelled, ObjectType: "tenant", ObjectID: t.ID, Detail: detail})
}

// EndedDeletion is a deletion that the last restore took back.
type EndedDeletion struct {
	TenantID string `json:"tenantId"`
	Name     string `json:"name"`
	Due      string `json:"due,omitempty"` // the date it had
}

func EndedDeletions(ctx context.Context, q store.Querier) ([]EndedDeletion, error) {
	rows, err := q.QueryContext(ctx, `SELECT object_id,json_extract(detail,'$.name'),coalesce(json_extract(detail,'$.due'),'') FROM audit_log
		WHERE actor=? AND action=? AND seq>(SELECT max(seq) FROM audit_log WHERE action='backup.restored') ORDER BY seq`, restoreActor, deletionCancelled)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EndedDeletion{}
	for rows.Next() {
		var d EndedDeletion
		if err := rows.Scan(&d.TenantID, &d.Name, &d.Due); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// LeftOut is the Problem of a tenant that an earlier restore left out for good.
const LeftOut = "it was left out by an earlier restore"

func (m setManifest) state(target string) string {
	if i := slices.IndexFunc(m.Members, func(m setMember) bool { return m.Target == target }); i >= 0 {
		return m.Members[i].State
	}
	return ""
}

// part returns the archive of a database after comparing it with the list.
func (m setManifest) part(ctx context.Context, root, target string) (string, error) {
	i := slices.IndexFunc(m.Members, func(m setMember) bool { return m.Target == target && m.State == "success" })
	if i < 0 {
		return "", errIncomplete
	}
	item := store.BackupSetMember{SetID: m.ID, Target: target, Archive: m.Members[i].Archive}
	if n, err := hex.Decode(item.SHA256[:], []byte(m.Members[i].SHA256)); err != nil || n != len(item.SHA256) {
		return "", errArchive
	}
	path := filepath.Join(memberDir(root, target), item.Archive)
	_, err := memberFile(ctx, root, item)
	return path, err
}

// platform is part for the archive without which a set restores nothing. The
// start records belong to it: their digest is inside.
func (m setManifest) platform(ctx context.Context, root string) (string, error) {
	path, err := m.part(ctx, root, platformTarget)
	if err != nil {
		return path, err
	}
	_, err = os.Lstat(filepath.Join(root, startName(m.ID)))
	return path, err
}

// intact says that every archive of the list is there and unchanged.
func (m setManifest) intact(ctx context.Context, root string) bool {
	if _, err := m.platform(ctx, root); err != nil {
		return false
	}
	return !slices.ContainsFunc(m.Members, func(item setMember) bool {
		_, err := m.part(ctx, root, item.Target)
		return err != nil && item.State != "omitted"
	})
}

// chooseSet is the one choice of a set, for the first look at a folder and for
// the restore: the newest complete one, or the one that was named.
func chooseSet(ctx context.Context, from string, key *vault.Vault) (root string, sets []setManifest, platform string, err error) {
	if root, sets, err = findSets(from, key); err != nil {
		return "", nil, "", err
	}
	if platform, err = sets[0].platform(ctx, root); err != nil {
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errArchive) && !errors.Is(err, errIncomplete) {
			return "", nil, "", cmp.Or(ctx.Err(), storageError(err, platform), err)
		}
		return "", nil, "", platformUnusable(ctx, root, sets, err)
	}
	return root, sets, platform, nil
}

// platformUnusable names the older set to use instead. Only the person at the
// console decides to go back further.
func platformUnusable(ctx context.Context, root string, sets []setManifest, err error) error {
	text := "the platform's part of the backup of " + sets[0].time().UTC().Format("2006-01-02 15:04") + " UTC is missing or damaged, so nothing can be restored from it."
	if i := slices.IndexFunc(sets[1:], func(m setManifest) bool { return m.intact(ctx, root) }); i >= 0 {
		older := sets[i+1]
		text += " The next older intact backup is of " + older.time().UTC().Format("2006-01-02 15:04") + " UTC. To restore it, name its list instead of the folder: " + filepath.Join(root, older.ID+setSuffix)
	} else if len(sets) > 1 {
		text += " None of the older backups in the folder is intact."
	}
	return wrap("restore_platform_unusable", text, err)
}

// storageError tells a failure of this server's storage from one of an archive
// and names the place. It returns nil for anything else.
func storageError(err error, place string) error {
	var file *os.PathError
	var link *os.LinkError
	var call *os.SyscallError
	var number syscall.Errno
	var database interface {
		error
		Code() int
	}
	switch {
	case errors.As(err, &file):
		place = file.Path
	case errors.As(err, &link):
		place = link.New
	case errors.As(err, &call), errors.As(err, &number):
	case errors.As(err, &database) && slices.Contains([]int{5, 6, 7, 8, 10, 13, 14}, database.Code()&0xff):
		// busy, locked, no memory, read-only, input or output, full, not opened
	default:
		return nil
	}
	return wrap("restore_storage_failed", place+" could not be read or written ("+fileFailureKind(err)+"). The archives are not the cause as far as this run can tell. "+
		"Correct this and run the command again. If one archive in the backup folder can never be read again, move it away: the restore then names its tenant as missing", err)
}

func (m setManifest) time() time.Time {
	for _, item := range m.Members {
		if item.Target == platformTarget {
			return store.T(item.Finished)
		}
	}
	return time.Time{}
}

// platformArchive is the archive that says what a backup claims to be. For
// separate tenants, from is the folder of their sets or one list in it.
func platformArchive(ctx context.Context, from string) (path string, set bool, err error) {
	if st, err := os.Stat(from); err != nil || !st.IsDir() && !strings.HasSuffix(from, setSuffix) {
		return from, false, nil
	}
	_, _, path, err = chooseSet(ctx, from, nil)
	return path, true, err
}

// readList returns the list of a set. Without a key it is only read.
func readList(root, id string, key *vault.Vault) (m setManifest, err error) {
	raw, err := readSetManifest(root, id)
	if err != nil {
		return m, err
	}
	if json.Unmarshal(raw[:len(raw)-sha256.Size], &m) != nil || m.ID != id || m.Version != 1 {
		return m, errArchive
	}
	if key != nil {
		if canonical, err := m.encode(key); err != nil || !hmac.Equal(raw, canonical) {
			return m, errArchive
		}
	}
	return m, nil
}

// findSets returns the folder and its complete sets, the newest first. A list
// that was named itself is the only one, and may be incomplete. Without a key
// the lists are only read, not verified.
func findSets(from string, key *vault.Vault) (string, []setManifest, error) {
	st, err := os.Stat(from)
	if err != nil {
		return "", nil, fileError(err)
	}
	root, names := from, []string{}
	if st.IsDir() {
		entries, err := os.ReadDir(from)
		if err != nil {
			return "", nil, fileError(err)
		}
		for _, e := range entries {
			names = append(names, e.Name())
		}
	} else {
		root, names = filepath.Dir(from), []string{filepath.Base(from)}
	}
	var sets []setManifest
	lists := 0
	for _, name := range names {
		id, ok := strings.CutSuffix(name, setSuffix)
		if !ok || !setIDPattern.MatchString(id) || strings.HasPrefix(id, updateSetPrefix) {
			continue
		}
		lists++
		if m, err := readList(root, id, key); err == nil && (m.Complete || !st.IsDir()) {
			sets = append(sets, m)
		}
	}
	if lists == 0 {
		return "", nil, wrap("backup_set_missing", fmt.Sprintf("%s holds no backup of a server with separate tenants. Name the folder that holds the set_….vset files", from), nil)
	}
	if len(sets) == 0 {
		return "", nil, wrap("backup_archive_authentication_failed", "the key does not belong to this backup, or no complete backup is in the folder", errArchive)
	}
	slices.SortFunc(sets, func(a, b setManifest) int { return cmp.Or(b.time().Compare(a.time()), cmp.Compare(a.ID, b.ID)) })
	return root, sets, nil
}
