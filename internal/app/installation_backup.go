package app

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

const (
	backupEvery = 24 * time.Hour
	// backupRetry is also the wait after a start: the first minutes belong to
	// the checks of the tenants and to the work that waited.
	backupRetry = time.Hour
	backupStart = 10 * time.Minute
)

// startRecords is everything outside the databases that a start of this
// installation reads: how it was converted and which stops it had. The key
// of the first tenant is in it, sealed with the installation key. The exact
// image of an idle moment is left out: it does not describe the databases of
// the backup.
type startRecords struct {
	Launch TenantLaunch
	Files  []startRecord
}

type startRecord struct {
	Root string // attempt, state, records, external or first
	Path string // below it, with forward slashes
	Data []byte
}

func (l TenantLaunch) roots() map[string]string {
	roots := map[string]string{"attempt": l.Attempt, "state": l.State, "records": l.Records, "external": l.External}
	if l.First != "" {
		roots["first"] = l.First
	}
	return roots
}

func (l TenantLaunch) startRecords() ([]byte, error) {
	out := startRecords{Launch: l}
	for name, root := range l.roots() {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			base := d.Name()
			if strings.HasPrefix(base, ".") || strings.HasPrefix(base, "live-") || strings.HasSuffix(base, ".vbackup") {
				return nil
			}
			if !d.Type().IsRegular() {
				return tenancy.ErrUnavailable
			}
			below, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(path)
			out.Files = append(out.Files, startRecord{Root: name, Path: filepath.ToSlash(below), Data: raw})
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return json.Marshal(out)
}

// backupInstallation makes one complete set of the running installation. No
// tenant changes its state meanwhile. A tenant that a fault keeps closed has no
// verified database, so the set names it as missing. One that the restore of
// this server left out for good does not count.
func (a *App) backupInstallation(ctx context.Context, actor string) (record backup.Record, err error) {
	pair := a.initialPair
	if pair == nil || pair.live == nil || a.chainAlert.Load() {
		return record, tenancy.ErrUnavailable
	}
	if !a.backingUp.TryLock() {
		return record, cause.With(errors.New("another backup is running. Refresh the page in a few minutes"), "backup_set_running", nil)
	}
	defer a.backingUp.Unlock()
	p := a.Platform
	rows, err := store.ListTenants(ctx, p.DB.SQL())
	if err != nil {
		return record, err
	}
	var ids []string
	for _, row := range liveTenants(rows) {
		ids = append(ids, row.ID)
	}
	unlock, err := a.lockTenants(ctx, ids...)
	if err != nil {
		return record, err
	}
	defer unlock()
	if rows, err = store.ListTenants(ctx, p.DB.SQL()); err != nil {
		return record, err
	}
	cells := make(map[string]backup.InstallationCell)
	for _, row := range liveTenants(rows) {
		if child := a.child(withID(row.ID)); child != nil {
			if child.chainAlert.Load() || !child.admission.enter() {
				continue
			}
			defer child.admission.leave()
			cells[row.ID] = backup.InstallationCell{DB: child.DB, Audit: child.Audit, Generation: row.Generation}
			continue
		}
		path, err := a.tenantPath(row)
		if err != nil || !closedState(row.State) || a.tenantRefusal(row.ID) != "" || !noStoppedSidecars(path) {
			continue
		}
		db, err := store.OpenSnapshot(ctx, path)
		if err != nil {
			continue
		}
		defer db.Close()
		cells[row.ID] = backup.InstallationCell{DB: db, Generation: row.Generation}
	}
	return backup.CreateInstallation(ctx, backup.InstallationOptions{Platform: p.DB, Audit: p.Audit, Installation: p.Vault, Cells: cells, Omitted: pair.restored.leftOut(),
		Out: a.backupFolder(), ServerVersion: pair.version, Actor: actor, Clock: p.Keys.Clock,
		StartRecords: func(ctx context.Context) ([]byte, error) {
			// Taken before the databases, so each of them contains these heads.
			if !pair.live.record(ctx, a) {
				return nil, tenancy.ErrUnavailable
			}
			return pair.live.launch.startRecords()
		}})
}

func (a *App) backupFolder() string { return filepath.Join(filepath.Dir(a.splitBase), "backups") }

// dailyBackup replaces the timer of an ordinary server, which cannot read the
// databases of separate tenants.
func (a *App) dailyBackup(ctx context.Context) {
	now := a.now()
	if a.nextBackup.IsZero() {
		a.nextBackup = now.Add(backupStart)
	}
	if now.Before(a.nextBackup) {
		return
	}
	last, err := backup.LastComplete(ctx, a.Platform.DB.SQL())
	if err != nil {
		return
	}
	if since := now.Sub(last); since >= 0 && since < backupEvery {
		return
	}
	a.nextBackup = now.Add(backupRetry)
	if _, err := a.backupInstallation(ctx, "system"); cause.Of(err).Code == "backup_retention_failed" {
		a.Log.Error("the daily backup is complete, but older backups could not be removed. Check free disk space and the backups folder")
	} else if err != nil && ctx.Err() == nil {
		reason := "the installation is not ready for a backup"
		if strings.HasPrefix(cause.Of(err).Code, "backup_") {
			reason = err.Error()
		}
		a.Log.Error("the daily backup failed; VERNIMP tries it again in an hour", "reason", reason)
	}
}
