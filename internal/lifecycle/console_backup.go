package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// ConsoleBackup belongs to the single daemon holding the instance lock. The
// caller never controls paths, credentials, pruning or the release version.
type ConsoleBackup struct {
	options    backup.CreateOptions
	auditAlert func() bool
	// create replaces the archive of one database on a server with separate
	// tenants, where the running service makes the set.
	create   func(context.Context, string) (backup.Record, error)
	mu       sync.Mutex
	revision string
	next     time.Time
	loaded   bool
	last     *backup.ManualResult
}

func NewConsoleBackup(database, key string, keyVersion uint32, version string, auditAlert func() bool) *ConsoleBackup {
	if database == "" || key == "" || version == "" || auditAlert == nil {
		return nil
	}
	return &ConsoleBackup{revision: store.NewID("backup"), auditAlert: auditAlert, options: backup.CreateOptions{
		Database: database, KEKFile: key, KEKVersion: keyVersion, ServerVersion: version,
		Out: filepath.Join(filepath.Dir(database), "backups"),
	}}
}

// NewInstallationBackup is the same button for a server with separate tenants.
func NewInstallationBackup(folder string, auditAlert func() bool, create func(context.Context, string) (backup.Record, error)) *ConsoleBackup {
	return &ConsoleBackup{revision: store.NewID("backup"), auditAlert: auditAlert, create: create, options: backup.CreateOptions{Out: folder}}
}

// ConsoleBackupStatus keeps admission separate from the last console result.
type ConsoleBackupStatus struct {
	State      string               `json:"state"`
	Revision   string               `json:"revision,omitempty"`
	LastResult *backup.ManualResult `json:"lastResult,omitempty"`
}

func (a Acting) ConsoleBackupStatus(ctx context.Context) (ConsoleBackupStatus, error) {
	if a.allow(authz.Manage) != nil || approval.IsMCP(ctx) {
		return ConsoleBackupStatus{}, authz.ErrRole
	}
	return a.s.backupAdmission(ctx), nil
}

func (s *Service) backupAdmission(ctx context.Context) ConsoleBackupStatus {
	b := s.ConsoleBackup
	if b == nil {
		return ConsoleBackupStatus{State: "unavailable"}
	}
	block := s.backupBlock(ctx, b)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.revision == "" {
		return ConsoleBackupStatus{State: "running"}
	}
	// Only this gate starts console attempts. Read the audit history once
	// after restart or completion, not on every dashboard refresh.
	if !b.loaded {
		last, err := backup.ReadManualResult(ctx, s.DB.SQL())
		if err != nil {
			return ConsoleBackupStatus{State: "unavailable"}
		}
		b.last, b.loaded = last, true
		if last != nil && last.Outcome != "failed" && last.RecordedAt.Add(time.Minute).After(b.next) {
			b.next = last.RecordedAt.Add(time.Minute)
		}
	}
	view := ConsoleBackupStatus{State: block, LastResult: b.last}
	if block != "" {
		return view
	}
	if s.Clock.Now().Before(b.next) {
		view.State = "recent"
		if b.last != nil && b.last.Outcome == "unconfirmed" {
			view.State = "unconfirmed"
		}
		return view
	}
	view.State, view.Revision = "ready", b.revision
	return view
}

func (s *Service) backupBlock(ctx context.Context, b *ConsoleBackup) string {
	if err := s.checkUpdateHold(); err != nil {
		return "update"
	}
	if u := s.Updates; u != nil && u.Dir != "" {
		status, err := updates.ReadStatus(u.Dir)
		if err == nil {
			switch status.State {
			case updates.Ready, updates.Current, updates.Available, updates.Prepared, updates.Complete, updates.Failed:
			default: // Recovery, installation, preparation or an unrecognised state.
				return "update"
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return "update"
		}
	}
	held, err := backup.Quarantined(ctx, s.DB.SQL())
	if err != nil {
		return "unavailable"
	}
	if held {
		return "restore"
	}
	if b.auditAlert() {
		return "audit"
	}
	if st, err := os.Lstat(b.options.Out); !errors.Is(err, os.ErrNotExist) && (err != nil || !st.IsDir()) {
		return "storage"
	}
	return ""
}

// CreateBackup stays inside the HTTP update-drain gate until Create has
// finished. A lost response must be reconciled by reading status. A revision
// can start only one attempt and cannot survive a restart.
func (a Acting) CreateBackup(ctx context.Context, revision string) (backup.Record, error) {
	var empty backup.Record
	if a.allow(authz.Manage) != nil || approval.IsMCP(ctx) {
		return empty, authz.ErrRole
	}
	if revision == "" {
		return empty, invalid("read backup status first and supply its revision")
	}
	s := a.s
	b := s.ConsoleBackup
	if admission := s.backupAdmission(ctx); admission.Revision != revision {
		return empty, conflictf("backup status changed. Refresh it before starting a new backup")
	}
	// Reserve the exact status seen by this browser. Concurrent reads can
	// report "running" while the snapshot is in progress.
	b.mu.Lock()
	if b.revision != revision {
		b.mu.Unlock()
		return empty, conflictf("another backup was requested. Refresh backup status")
	}
	b.revision = ""
	b.mu.Unlock()
	var record backup.Record
	defer func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.revision = store.NewID("backup")
		b.loaded = false
		if record.Name != "" {
			b.next = s.Clock.Now().Add(time.Minute)
		}
	}()
	id, _, err := store.GetInstance(ctx, s.DB.SQL())
	if err != nil || id == "" {
		return empty, conflictf("the server could not identify this installation. Check the service on the host")
	}
	event := audit.Event{Actor: a.who.ID, Action: "backup.requested", ObjectType: "instance", ObjectID: id}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		// Only a platform administrator reaches the button of an installation,
		// and the platform database holds no role for them.
		if b.create == nil {
			if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
				return err
			}
		}
		return s.Audit.AppendTx(ctx, tx, event)
	})
	if errors.Is(err, authz.ErrRole) {
		return empty, authz.ErrRole
	}
	if err != nil {
		return empty, conflictf("the server could not record the request. Check the audit log and free disk space")
	}
	opt := b.options
	opt.Actor, opt.Clock = a.who.ID, s.Clock
	// Complete even if the browser disconnects. Still bound the I/O, and
	// never hand off work to a goroutine outside the update drain.
	create, limit := func(run context.Context, _ string) (backup.Record, error) { return backup.Create(run, opt) }, 5*time.Minute
	if b.create != nil {
		create, limit = b.create, 30*time.Minute
	}
	run, cancel := clock.WithTimeout(context.WithoutCancel(ctx), limit)
	defer cancel()
	record, err = create(run, a.who.ID)
	if cause.Of(err).Code == "backup_retention_failed" {
		err = nil // the backup itself is complete
		record.Warning = "Older backups could not be removed. Check free disk space and the backups folder on the server."
	}
	if err == nil {
		return record, nil
	}
	event.Action, event.Outcome = "backup.failed", audit.OutcomeFailed
	message := "the backup could not be verified. Check free space and the service account’s access to the backup folder"
	switch cause.Of(err).Code {
	case "backup_set_incomplete", "backup_set_running":
		message = err.Error()
	case "backup_key_unavailable", "backup_key_unverified":
		message = "the server could not verify its installation key. Ask the host administrator to check the service credential"
	case "restore_issuing_ca_key_unavailable":
		message = "the stored key of an internal CA does not open or does not match its certificate, so this backup could not be restored. It was not saved. Keep the earlier backups and check the internal CAs"
	case "backup_anchor_invalid", "backup_audit_invalid":
		message = "the audit log or its anchor could not be verified. Review the audit log on the server before continuing"
	}
	if record.Name != "" {
		event.Action = "backup.unconfirmed"
		message = "the audit log does not confirm the backup. Check the server’s backups folder before starting another backup"
		if name := backup.ArchiveBasename(record.Name, id); name != "" {
			event.Detail = map[string]any{"name": name}
			message = "the audit log does not confirm the backup. Check " + name + " in the server’s backups folder before starting another backup"
		}
	}
	if err := s.Audit.Append(context.WithoutCancel(ctx), event); err != nil {
		return empty, conflictf("the backup result could not be recorded. Check the backup folder and audit log on the server before trying again")
	}
	return empty, conflictf("%s", message)
}
