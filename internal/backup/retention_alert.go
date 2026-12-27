package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The scheduled backup is a process of its own. It records in the live audit
// log how its retention pass ended, beside the backup itself. The server reads
// that and keeps one alert for each folder, so that its channels hear of it.
const (
	retentionStopped  = "backup.retention_stopped"
	retentionFinished = "backup.retention_finished" // only after a stopped pass
)

// Why a pass stopped.
const (
	archiveUnverified = "archive_unverified"
	folderUnreadable  = "folder_unreadable"
	deleteFailed      = "delete_failed"
)

type retentionResult struct{ actor, instance, folder, name string }

func (r retentionResult) event(action string) audit.Event {
	return audit.Event{Actor: r.actor, Action: action, ObjectType: "instance", ObjectID: r.instance,
		Detail: map[string]any{"name": r.name, "folder": r.folder}}
}

// stopped returns why, joined with a failure to record it. A cancelled pass
// says nothing about the archives, so it leaves the alert as it is.
func (r retentionResult) stopped(ctx context.Context, aud *audit.Writer, reason string, deleted int, why error) error {
	if ctx.Err() != nil {
		return why
	}
	e := r.event(retentionStopped)
	e.Outcome, e.Detail["reason"], e.Detail["deleted"] = audit.OutcomeFailed, reason, deleted
	return errors.Join(why, aud.Append(ctx, e))
}

func (r retentionResult) finished(ctx context.Context, q store.Querier, aud *audit.Writer) error {
	var open bool
	if err := q.QueryRowContext(ctx, `SELECT coalesce((SELECT action=?1 FROM audit_log WHERE action IN (?1,?2) AND object_type='instance' AND object_id=?3
		AND json_extract(detail,'$.folder')=?4 ORDER BY seq DESC LIMIT 1),0)`, retentionStopped, retentionFinished, r.instance, r.folder).Scan(&open); err != nil || !open {
		return err
	}
	return aud.Append(context.WithoutCancel(ctx), r.event(retentionFinished))
}

// retentionFolder is one name for a folder, however the command spelled it.
func retentionFolder(out string) string {
	if abs, err := filepath.Abs(out); err == nil {
		out = abs
	}
	if real, err := filepath.EvalSymlinks(out); err == nil {
		out = real
	}
	return out
}

func retentionAlert(folder string) string {
	sum := sha256.Sum256([]byte(folder))
	return cause.BackupRetention + ":" + hex.EncodeToString(sum[:8])
}

// retentionMessage describes one pass that is over, and what holds until a
// later one succeeds. A negative count is unknown.
func retentionMessage(name, folder, reason string, deleted int) string {
	what, check := "could not delete every older backup.", "Check the storage and the permissions of the folder."
	switch reason {
	case archiveUnverified:
		what = "stopped because this file could no longer be verified."
		check = "Compare the file with History. Check the storage and whether another program changes files in this folder."
	case folderUnreadable:
		what = "stopped because the folder could not be listed."
	}
	switch {
	case deleted == 0:
		what += " It deleted no backup."
	case deleted > 0:
		what += fmt.Sprintf(" Older backups deleted before that: %d.", deleted)
	}
	return fmt.Sprintf("The cleanup after backup %s in %s %s Backups fill this storage until a later cleanup succeeds. %s", name, folder, what, check)
}

// RetentionWatch turns those records into alerts. It reads the history once
// after a start and then only what is new. One caller at a time.
type RetentionWatch struct {
	seq      int64
	messages map[string]string // by the condition of the alert
}

// Check only writes when an alert must open, change or close. A manual backup
// deletes nothing and records nothing here, so it changes no alert.
func (w *RetentionWatch) Check(ctx context.Context, db *store.DB, aud *audit.Writer) error {
	if err := w.read(ctx, db.SQL()); err != nil {
		return err
	}
	shown, err := openRetentionAlerts(ctx, db.SQL())
	if err != nil {
		return err
	}
	var errs []error
	for _, condition := range slices.Sorted(maps.Keys(w.messages)) {
		if msg := w.messages[condition]; shown[condition] != msg {
			errs = append(errs, aud.RaiseAlert(ctx, db.SQL(), "system", backupID, condition, msg))
		}
	}
	for condition := range shown {
		if w.messages[condition] == "" {
			errs = append(errs, aud.CloseAlert(ctx, db.SQL(), "system", backupID, condition))
		}
	}
	return errors.Join(errs...)
}

func openRetentionAlerts(ctx context.Context, q store.Querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT condition,message FROM alerts WHERE object_type='system' AND object_id=? AND state='open'`, backupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var condition, message string
		if err := rows.Scan(&condition, &message); err != nil {
			return nil, err
		}
		if strings.HasPrefix(condition, cause.BackupRetention+":") {
			out[condition] = message
		}
	}
	return out, rows.Err()
}

func (w *RetentionWatch) read(ctx context.Context, q store.Querier) error {
	// What a restored history says of the folders of the former server does
	// not count here. The next pass of this server finds out for itself.
	var head, restored int64
	if err := q.QueryRowContext(ctx, `SELECT coalesce((SELECT max(seq) FROM audit_log),0),
		coalesce((SELECT max(seq) FROM audit_log WHERE action='backup.restored'),0)`).Scan(&head, &restored); err != nil || head == w.seq {
		return err
	}
	rows, err := q.QueryContext(ctx, `SELECT action, json_extract(detail,'$.name'), json_extract(detail,'$.folder'), coalesce(json_extract(detail,'$.reason'),''), coalesce(json_extract(detail,'$.deleted'),0)
		FROM audit_log WHERE seq>? AND seq<=? AND action IN (?,?) AND object_type='instance' AND object_id=(SELECT instance_id FROM instance WHERE id=1) ORDER BY seq`,
		max(w.seq, restored), head, retentionStopped, retentionFinished)
	if err != nil {
		return err
	}
	defer rows.Close()
	messages := maps.Clone(w.messages)
	if messages == nil {
		messages = map[string]string{}
	}
	for rows.Next() {
		var action, name, folder, reason string
		var deleted int
		if err := rows.Scan(&action, &name, &folder, &reason, &deleted); err != nil {
			return err
		}
		if action == retentionFinished {
			delete(messages, retentionAlert(folder))
		} else {
			messages[retentionAlert(folder)] = retentionMessage(name, folder, reason, deleted)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	w.seq, w.messages = head, messages
	return nil
}
