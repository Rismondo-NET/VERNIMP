package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func memberDir(root, target string) string {
	if target == platformTarget {
		return filepath.Join(root, platformTarget)
	}
	return filepath.Join(root, "tenant-"+digest([]byte(target)))
}

func ensureDir(dir string) error {
	if err := os.Mkdir(dir, 0700); err == nil {
		return syncDir(filepath.Dir(dir))
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() {
		return errArchive
	}
	return nil
}

type missingSetKey uint32

func (k missingSetKey) Error() string {
	return fmt.Sprintf("installation key version %d is unavailable for backup verification", uint32(k))
}

// Vault.MAC uses that handle's current version. Never try unrelated keys or
// fall back to the live version if the requested verifier has been retired.
func (s *backupSet) verifier(version uint32) (*vault.Vault, error) {
	if version == 0 {
		return nil, errArchive
	}
	if s.installation.CurrentVersion() == version {
		return s.installation, nil
	}
	v := s.opt.retained[version]
	if v == nil || v.CurrentVersion() != version {
		return nil, missingSetKey(version)
	}
	return v, nil
}

// Journal the verified, synced archive before linking. The digest covers the
// trailer too; a valid older archive is not a substitute on restart.
type preparedArchive struct {
	KeyVersion uint32 `json:"keyVersion"`
	Record     Record
	SHA256     [32]byte
	Actor      string
	Tag        []byte
}

// Bind readback evidence to this exact set and tenant. A member row or a
// journal digest alone must never authorize signing an on-disk replacement.
func (s *backupSet) tag(target string, a preparedArchive) ([]byte, error) {
	a.Tag = nil
	raw, err := json.Marshal([]any{s.instance, s.id, s.plan, target, a})
	if err != nil {
		return nil, err
	}
	v, err := s.verifier(a.KeyVersion)
	if err != nil {
		return nil, err
	}
	return v.MAC("backup set publication v1", raw)
}

func (s *backupSet) prepared(ctx context.Context, target string) (preparedArchive, error) {
	var a preparedArchive
	raw, err := store.LastBackupIntent(ctx, s.platform.SQL(), s.id, "publish", target)
	if err != nil {
		return a, err
	}
	return s.checkPublication(target, raw)
}

func (s *backupSet) checkPublication(target, raw string) (preparedArchive, error) {
	var a preparedArchive
	if json.Unmarshal([]byte(raw), &a) != nil || !a.Record.Authenticated {
		return a, errArchive
	}
	tag, err := s.tag(target, a)
	if err != nil {
		return a, err
	}
	if !hmac.Equal(a.Tag, tag) {
		return a, errArchive
	}
	return a, nil
}

func (p *publication) prepare(ctx context.Context, path string, r Record) error {
	s := p.set
	hash, err := fileDigest(ctx, path)
	if err != nil {
		return err
	}
	a := preparedArchive{KeyVersion: s.installation.CurrentVersion(), Record: r, Actor: s.opt.Actor}
	if _, err = hex.Decode(a.SHA256[:], []byte(hash)); err != nil {
		return err
	}
	a.Tag, err = s.tag(p.target, a)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	p.prepared = true
	return store.BackupIntent(ctx, s.platform.SQL(), s.id, "publish", p.target, string(raw), s.opt.Clock.Now())
}

func memberFile(ctx context.Context, root string, m store.BackupSetMember) (os.FileInfo, error) {
	if !archiveName.MatchString(m.Archive) || m.SHA256 == [32]byte{} {
		return nil, errArchive
	}
	dir := memberDir(root, m.Target)
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errArchive
	}
	path := filepath.Join(dir, m.Archive)
	st, err = os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxDatabase+maxAnchor+erasure.MaxSize+maxManifest+(1<<20) {
		return nil, errArchive
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, errArchive
	}
	h := sha256.New()
	n, err := io.Copy(h, contextReader{ctx, io.LimitReader(f, st.Size()+1)})
	if err != nil {
		return nil, err
	}
	if n != st.Size() || !bytes.Equal(h.Sum(nil), m.SHA256[:]) {
		return nil, errArchive
	}
	return st, nil
}

func (s *backupSet) recover(ctx context.Context, m store.BackupSetMember) (bool, error) {
	a, err := s.prepared(ctx, m.Target)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	m.Archive, m.SHA256 = a.Record.Name, a.SHA256
	st, err := memberFile(ctx, s.opt.Out, m)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if st.Size() != a.Record.SizeBytes {
		return false, errArchive
	}
	if err = syncDir(memberDir(s.opt.Out, m.Target)); err != nil {
		return false, err
	}
	db := s.platform
	if s.closed(m.Target) {
		db = nil
	} else if m.Target != platformTarget {
		cell, err := s.cell(ctx, m.Target)
		if err != nil {
			return false, err
		}
		db = cell.db
	} else {
		s.record = a.Record
	}
	// Finish a missing success audit exactly once even after a crash between
	// link, the source audit commit and the platform result commit.
	err = s.confirm(ctx, db, a, m.Archive)
	if err != nil {
		return false, err
	}
	m.State, m.Finished = "success", s.opt.Clock.Now()
	return true, s.platform.Tx(ctx, func(tx *sql.Tx) error {
		if m.Target != platformTarget {
			if err := s.writer(s.platform).RecordTenantHead(ctx, tx, m.Target, s.id, a.Record.ChainHead); err != nil {
				return err
			}
		}
		return store.FinishBackupMember(ctx, tx, m)
	})
}

// confirm records the archive in the journal of its source, unless the source
// is the closed file of a suspended tenant. The platform keeps the result.
func (s *backupSet) confirm(ctx context.Context, db *store.DB, a preparedArchive, name string) error {
	if db == nil {
		return nil
	}
	return db.Tx(ctx, func(tx *sql.Tx) error {
		id, _, err := store.GetInstance(ctx, tx)
		if err != nil || ArchiveBasename(name, id) == "" {
			return store.ErrConflict
		}
		event := a.Record.event(a.Actor, id)
		if s.update != nil {
			event.Action = updateArchiveAction
		}
		var exists bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action=? AND object_type='instance' AND object_id=? AND json_extract(detail,'$.name')=?)`, event.Action, id, name).Scan(&exists)
		if err != nil || exists {
			return err
		}
		return s.writer(db).AppendTx(ctx, tx, event)
	})
}

const maxSetManifest = 1 << 20
const setDomain = "backup set manifest v1"

type setManifest struct {
	Version    int         `json:"version"`
	KeyVersion uint32      `json:"keyVersion"`
	ID         string      `json:"id"`
	Platform   string      `json:"platform"`
	Complete   bool        `json:"complete"`
	Members    []setMember `json:"members"`
}
type setMember struct {
	Target   string `json:"target"`
	State    string `json:"state"`
	Finished int64  `json:"finishedMs"`
	Archive  string `json:"archive,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

func makeManifest(id, instance string, members []store.BackupSetMember) (setManifest, error) {
	manifest := setManifest{Version: 1, ID: id, Platform: instance, Complete: true}
	platform := false
	for _, m := range members {
		if m.SetID != id {
			return setManifest{}, errArchive
		}
		platform = platform || m.Target == platformTarget
		item := setMember{Target: m.Target, State: m.State, Finished: store.Ms(m.Finished)}
		switch m.State {
		case "success":
			if !archiveName.MatchString(m.Archive) || m.SHA256 == [32]byte{} {
				return setManifest{}, errArchive
			}
			item.Archive, item.SHA256 = m.Archive, hex.EncodeToString(m.SHA256[:])
		case "failed":
			manifest.Complete = false
		case "omitted": // for good, so nothing is missing that could be there
		default:
			return setManifest{}, errArchive
		}
		manifest.Members = append(manifest.Members, item)
	}
	if !platform || !setIDPattern.MatchString(id) || !instancePattern.MatchString(instance) {
		return setManifest{}, errArchive
	}
	return manifest, nil
}

func (m setManifest) encode(v *vault.Vault) ([]byte, error) {
	m.KeyVersion = v.CurrentVersion()
	body, err := json.Marshal(m)
	if err != nil || len(body) > maxSetManifest-sha256.Size {
		return nil, errArchive
	}
	tag, err := v.MAC(setDomain, body)
	if err != nil {
		return nil, err
	}
	return append(body, tag...), nil
}

func readSetManifest(root, id string) ([]byte, error) {
	if !setIDPattern.MatchString(id) {
		return nil, errArchive
	}
	path := filepath.Join(root, id+".vset")
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() <= sha256.Size || st.Size() > maxSetManifest {
		return nil, errArchive
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, errArchive
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSetManifest+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) != st.Size() {
		return nil, errArchive
	}
	return raw, nil
}

// Only the key selector is read from bounded, untrusted JSON. Compare the
// complete authenticated encoding against the trusted roster, including it.
func (m setManifest) check(root string, s *backupSet) error {
	raw, err := readSetManifest(root, m.ID)
	if err != nil {
		return err
	}
	var header struct {
		KeyVersion uint32 `json:"keyVersion"`
	}
	if json.Unmarshal(raw[:len(raw)-sha256.Size], &header) != nil {
		return errArchive
	}
	v, err := s.verifier(header.KeyVersion)
	if err != nil {
		return err
	}
	want, err := m.encode(v)
	if err != nil {
		return err
	}
	if !hmac.Equal(raw, want) {
		return errArchive
	}
	return nil
}

// verifySet checks a retained set without creating or repairing anything.
// The caller supplies the expected installation and the persisted roster.
func (s *backupSet) verifySet(ctx context.Context, members []store.BackupSetMember) error {
	m, err := makeManifest(s.id, s.instance, members)
	if err != nil {
		return err
	}
	root := s.opt.Out
	if err = m.check(root, s); err != nil {
		return err
	}
	if err = s.checkStart(ctx, s.platform.SQL()); err != nil {
		return err
	}
	reader := *s
	reader.plan, err = store.LastBackupIntent(ctx, s.platform.SQL(), s.id, "plan", s.instance)
	if err != nil {
		return err
	}
	for _, item := range members {
		if item.State == "success" {
			if _, err = memberFile(ctx, root, item); err != nil {
				return err
			}
			if _, err := reader.checkedRecord(ctx, item); err != nil {
				return err
			}
		}
	}
	if !m.Complete {
		return errIncomplete
	}
	return nil
}

func (s *backupSet) publishManifest(ctx context.Context, members []store.BackupSetMember) (setManifest, error) {
	m, err := makeManifest(s.id, s.instance, members)
	if err != nil {
		return m, err
	}
	for _, item := range members {
		if item.State == "success" {
			if err := s.confirmed(ctx, item); err != nil {
				return m, err
			}
		}
	}
	var linkErr error
	_, err = os.Lstat(filepath.Join(s.opt.Out, s.id+".vset"))
	if errors.Is(err, os.ErrNotExist) {
		raw, err := m.encode(s.installation)
		if err != nil {
			return m, err
		}
		linkErr = publishFile(filepath.Join(s.opt.Out, s.id+".vset"), raw, ctx.Err)
	} else if err != nil {
		return m, err
	}
	if checkErr := s.verifySet(ctx, members); checkErr != nil && !errors.Is(checkErr, errIncomplete) {
		return m, errors.Join(linkErr, checkErr)
	}
	return m, syncDir(s.opt.Out)
}

// Pruning never rewrites history. A manifest attests to the publication time,
// not continuing availability. Only delete a member whose bytes and signed
// roster still agree, and only behind a newer, independently checked survivor.
func (s *backupSet) prune(ctx context.Context) error {
	tenants, err := store.ListTenants(ctx, s.platform.SQL())
	if err != nil {
		return err
	}
	var errs []error
	if s.service != nil {
		errs = append(errs, s.pruneSets(ctx))
	}
	newest, err := s.newestComplete(ctx)
	if err != nil {
		return err
	}
	for _, t := range tenants {
		if t.BackupRetentionDays == 0 {
			continue
		}
		errs = append(errs, s.pruneTenant(ctx, t, newest))
	}
	return errors.Join(errs...)
}

// pruneTenant removes archives that are older than the tenant's retention. The
// newest good one stays whatever its age, except that of a deleted tenant:
// nobody continues it, and its data must not stay longer than agreed. An
// archive of an abandoned set has no manifest, so it is never the one that stays.
// The archives of the newest complete set stay too: a restore needs all of them.
func (s *backupSet) pruneTenant(ctx context.Context, t store.Tenant, newest string) error {
	history, err := store.SuccessfulBackups(ctx, s.platform.SQL(), t.ID)
	if err != nil {
		return err
	}
	now := s.opt.Clock.Now()
	dir := memberDir(s.opt.Out, t.ID)
	deleted := t.State == "deleted"
	var survivor os.FileInfo
	var survivorPath string
	var errs []error
	for _, item := range history {
		// An update member is neither a deletion candidate nor a survivor
		// that could justify deleting the last ordinary backup.
		if strings.HasPrefix(item.SetID, updateSetPrefix) {
			continue
		}
		if item.Abandoned && survivor == nil && !deleted {
			continue
		}
		if item.SetID == newest && survivor != nil && !deleted {
			continue
		}
		if (survivor != nil || deleted) && int64(now.Sub(item.Finished)/(24*time.Hour)) < int64(t.BackupRetentionDays) {
			continue
		}
		st, err := memberFile(ctx, s.opt.Out, item)
		if errors.Is(err, os.ErrNotExist) || item.Abandoned && errors.Is(err, errArchive) {
			continue // gone, or no longer the file that the abandoned set wrote
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !item.Abandoned {
			members, err := store.ListBackupSetMembers(ctx, s.platform.SQL(), item.SetID)
			if err != nil {
				return err
			}
			m, err := makeManifest(item.SetID, s.instance, members)
			if err != nil {
				return err
			}
			if err = m.check(s.opt.Out, s); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if survivor == nil && !deleted {
			survivorPath = filepath.Join(dir, item.Archive)
			survivor = st
			continue
		}
		if survivor != nil && os.SameFile(survivor, st) {
			continue
		}
		if err = s.platform.Tx(ctx, func(tx *sql.Tx) error {
			current, err := store.GetTenant(ctx, tx, t.ID)
			if err != nil || current.BackupRetentionDays != t.BackupRetentionDays || current.State != t.State {
				return store.ErrConflict
			}
			if item.Abandoned {
				// Once, also if an earlier pass stopped before the removal.
				if _, err = store.LastBackupIntent(ctx, tx, item.SetID, "prune", t.ID); errors.Is(err, store.ErrNotFound) {
					err = s.writer(s.platform).AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "backup.abandoned_archive_expired", ObjectType: "system", ObjectID: backupID,
						Detail: map[string]any{"setId": item.SetID, "tenantId": t.ID, "name": item.Archive}})
				}
				if err != nil {
					return err
				}
			}
			return store.BackupIntent(ctx, tx, item.SetID, "prune", t.ID, item.Archive, now)
		}); err != nil {
			return err
		}
		if survivor != nil {
			kept, err := os.Lstat(survivorPath)
			if err != nil || !os.SameFile(survivor, kept) || kept.Size() != survivor.Size() || !kept.ModTime().Equal(survivor.ModTime()) {
				return errArchive
			}
		}
		path := filepath.Join(dir, item.Archive)
		current, err := os.Lstat(path)
		if err != nil || !os.SameFile(st, current) {
			return errArchive
		}
		if err = os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err = syncDir(dir); err != nil {
			return err
		}
	}
	return errors.Join(errs...)
}
