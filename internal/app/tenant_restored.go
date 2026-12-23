package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cellpath"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// restoredSet is the only record that lets a database on hold start. The
// installer's restore writes it, authenticated with the installation key and
// bound to these start records, and nothing else does. It names the one entry
// of each database's verified audit log that this restore wrote. Any other hold
// keeps the database closed, and a tenant that was not restored stays closed
// whatever lies in its folder.
type restoredSet struct {
	Storage [32]byte
	Set     string
	Heads   map[string]audit.Head // of the entry, by "platform" or tenant ID
	Missing map[string]string     `json:",omitempty"` // reason by tenant ID
}

const (
	restoredPurpose = "supervised tenant restore v1"
	restoredName    = "restored.json"
	restoredStage   = ".restored.pending"
	platformHold    = "platform"
)

// readRestored returns nil when this installation was never restored.
func (p *progressFile) readRestored(storage [32]byte) (*restoredSet, error) {
	body, found, err := p.load(restoredName, restoredPurpose, maxStopRecord)
	if err != nil || !found {
		return nil, err
	}
	var v restoredSet
	if json.Unmarshal(body, &v) != nil {
		return nil, tenancy.ErrUnavailable
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(canonical, body) || v.Storage != storage || v.Set == "" {
		return nil, tenancy.ErrUnavailable
	}
	return &v, nil
}

func (s splitRuntimeStore) restored(key *vault.Vault) (*restoredSet, error) {
	file, err := openProgress(s.Records, key)
	if err != nil {
		return nil, err
	}
	return file.readRestored(s.binding())
}

// blocks reports a hold that this restore did not set.
func (r *restoredSet) blocks(ctx context.Context, q store.Querier, database string) (bool, error) {
	held, err := backup.Quarantined(ctx, q)
	if err != nil || !held || r == nil {
		return held, err
	}
	last, err := restoreEntry(ctx, q)
	return err != nil || last == audit.Head{} || last != r.Heads[database], err
}

func (item stoppedDatabase) hold() string {
	if item.Role.TenantID == "" {
		return platformHold
	}
	return item.Role.TenantID
}

func (r *restoredSet) missing(id string) error {
	if r != nil && r.Missing[id] != "" {
		return notRestored(r.Missing[id])
	}
	return nil
}

func (r *restoredSet) leftOut() []string {
	if r == nil {
		return nil
	}
	return slices.Collect(maps.Keys(r.Missing))
}

func notRestored(reason string) tenantFault {
	return tenantFault("The tenant is closed: it was not restored, because " + reason + ". Restore again on a new server from a backup that holds an intact archive of it.")
}

func restoreEntry(ctx context.Context, q store.Querier) (h audit.Head, err error) {
	err = q.QueryRowContext(ctx, `SELECT seq,hash FROM main.audit_log WHERE action='backup.restored' AND object_type='instance' ORDER BY seq DESC LIMIT 1`).Scan(&h.Seq, &h.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return h, err
}

// InstallationRestore describes an offline restore of an installation with
// separate tenants into two empty private folders. The caller puts the content
// of both in place.
type InstallationRestore struct {
	backup.RestoreSetOptions // Dir receives the databases, Key comes from KEKFile
	KEKFile                  string
	Config                   Config
	Records                  string       // receives the start records, below their full paths
	Layout                   TenantLaunch // the folders of this server
	Authority                string       // the folder of the supervisor
}

func (r InstallationRestore) stage(root string) string {
	return filepath.Join(r.Records, strings.TrimPrefix(root, filepath.VolumeName(root)))
}

// RestoreInstallation restores the databases and everything outside them that
// the service needs to start them: the records of the conversion and of the
// stops, as the backup kept them, and the record that lets the restored
// databases start on hold. The supervisor finds the claim of an interrupted
// run, so the start verifies everything as after a crash.
func RestoreInstallation(ctx context.Context, r InstallationRestore) (backup.RestoredSet, error) {
	key, err := vault.Load(r.KEKFile, 1)
	if err != nil {
		return backup.RestoredSet{}, errors.New("the key file could not be read")
	}
	defer key.Zero()
	r.Key = key
	set, err := backup.RestoreSet(ctx, r.RestoreSetOptions)
	if err != nil {
		return set, err
	}
	dirs := []string{r.Authority, filepath.Join(r.Layout.Attempt, "backup")}
	for _, root := range r.Layout.roots() {
		dirs = append(dirs, root)
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(r.stage(dir), 0o700); err != nil {
			return set, err
		}
	}
	launch, err := r.start(ctx, set)
	if err != nil {
		return set, err
	}
	claim, err := json.Marshal(launch)
	if err != nil {
		return set, err
	}
	authority := r.stage(r.Authority)
	return set, errors.Join(writeStartRecord(filepath.Join(authority, "in-use.json"), append(claim, '\n')),
		writeStartRecord(filepath.Join(authority, "supervisor.lock"), nil))
}

func (r InstallationRestore) start(ctx context.Context, set backup.RestoredSet) (l TenantLaunch, err error) {
	bad := errors.New("the start records of the backup do not verify")
	cfg, key, databases, stage := r.Config, r.Key, r.Dir, r.stage
	var records startRecords
	if json.Unmarshal(set.Start, &records) != nil || !records.Launch.validFor(cfg, set.ServerVersion) || records.Launch.Installation != set.InstanceID {
		return l, bad
	}
	l = records.Launch
	for name, root := range l.roots() {
		if r.Layout.roots()[name] != root {
			return l, errors.New("the backed up server kept its start records in other folders. Restore on a server with the same layout")
		}
	}
	for _, item := range records.Files {
		root, ok := l.roots()[item.Root]
		below := filepath.FromSlash(item.Path)
		if !ok || !filepath.IsLocal(below) {
			return l, bad
		}
		path := filepath.Join(stage(root), below)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return l, err
		}
		if err := writeStartRecord(path, item.Data); err != nil {
			return l, err
		}
	}
	// The folder of the conversion holds one of the locks of every start.
	if err := os.Mkdir(filepath.Join(databases, splitStageDir), 0o700); err != nil {
		return l, err
	}
	binding := l.storage(cfg).binding()
	file, err := openProgress(stage(l.Records), key)
	if err != nil {
		return l, bad
	}
	known, found, err := file.read(binding, l.Previous)
	if err != nil || !found {
		return l, bad
	}
	// The heads stay what every database must contain. The exact bytes of a
	// suspended tenant do not: its hold is a new entry.
	for i := range known.Files {
		f := &known.Files[i]
		f.Main, f.Anchor = [32]byte{}, [32]byte{}
	}
	hold := restoredSet{Storage: binding, Set: set.ID, Heads: make(map[string]audit.Head), Missing: make(map[string]string)}
	entry := func(path, name string) error {
		db, err := store.OpenReadOnly(ctx, path)
		if err != nil {
			return err
		}
		h, err := restoreEntry(ctx, db.SQL())
		if err == nil && h == (audit.Head{}) {
			err = bad
		}
		hold.Heads[name] = h
		return errors.Join(err, db.Close())
	}
	paths := splitStop{splitRuntimeStore: splitRuntimeStore{Origin: splitRestartPaths{Original: filepath.Join(databases, filepath.Base(cfg.Database))}}}
	if err := entry(paths.platformPath(), platformHold); err != nil {
		return l, err
	}
	for _, t := range set.Tenants {
		if t.Problem != "" {
			hold.Missing[t.ID] = strings.TrimSuffix(t.Problem, ".")
			continue
		}
		path, err := cellpath.CellPath(paths.Origin.Original, t.Tenant)
		if err != nil {
			return l, err
		}
		if err := entry(path, t.ID); err != nil {
			return l, err
		}
	}
	body, err := json.Marshal(hold)
	if err != nil || !file.save(restoredStage, restoredName, restoredPurpose, body) || !file.write(ctx, known) {
		return l, errors.Join(bad, err)
	}
	return l, nil
}

func writeStartRecord(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}
