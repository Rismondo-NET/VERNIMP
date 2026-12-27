package backup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
)

func TestRetentionAlertSaysHowThePassEnded(t *testing.T) {
	const until = " Backups fill this storage until a later cleanup succeeds. "
	for _, tc := range []struct {
		reason  string
		deleted int
		want    string
	}{
		{archiveUnverified, 0, "stopped because this file could no longer be verified. It deleted no backup." + until + "Compare the file"},
		{archiveUnverified, 2, "stopped because this file could no longer be verified. Older backups deleted before that: 2." + until + "Compare the file"},
		{folderUnreadable, 0, "stopped because the folder could not be listed. It deleted no backup." + until + "Check the storage"},
		{deleteFailed, 1, "could not delete every older backup. Older backups deleted before that: 1." + until + "Check the storage"},
		{deleteFailed, -1, "could not delete every older backup." + until + "Check the storage"},
	} {
		got := retentionMessage("a.vbackup", "/backups", tc.reason, tc.deleted)
		if !strings.HasPrefix(got, "The cleanup after backup a.vbackup in /backups "+tc.want) {
			t.Errorf("%s, %d deleted: %s", tc.reason, tc.deleted, got)
		}
	}
}

func TestRetentionWatchFollowsTheHistory(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	aud := audit.New(f.db, f.clk)
	link := filepath.Join(t.TempDir(), "link")
	folder := t.TempDir()
	must(t, os.Symlink(folder, link))
	result := func(out string) retentionResult {
		return retentionResult{actor: "cli", instance: f.id, folder: retentionFolder(out), name: "a.vbackup"}
	}
	open := func(w *RetentionWatch, want int) {
		t.Helper()
		must(t, w.Check(f.ctx, f.db, aud))
		shown, err := openRetentionAlerts(f.ctx, f.db.SQL())
		must(t, err)
		if len(shown) != want {
			t.Fatalf("%d open alerts, want %d: %v", len(shown), want, shown)
		}
	}
	events := func() (n int) {
		must(t, f.db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action IN (?,?)`, retentionStopped, retentionFinished).Scan(&n))
		return n
	}

	var w RetentionWatch
	must(t, result(folder).finished(f.ctx, f.db.SQL(), aud))
	if open(&w, 0); events() != 0 {
		t.Fatal("an ordinary pass wrote to the history")
	}

	// A pass that was cancelled found nothing out.
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := result(folder).stopped(cancelled, aud, archiveUnverified, 0, errPublicationLost); err != errPublicationLost || events() != 0 {
		t.Fatal("a cancelled pass was recorded", err)
	}

	if err := result(folder).stopped(f.ctx, aud, archiveUnverified, 0, errPublicationLost); err == nil {
		t.Fatal("lost the reason")
	}
	open(&w, 1)
	seq := w.seq
	open(&w, 1)
	open(&RetentionWatch{}, 1) // the server started again
	var seen int
	must(t, f.db.SQL().QueryRow(`SELECT occurrences FROM alerts WHERE condition=?`, retentionAlert(retentionFolder(folder))).Scan(&seen))
	if seen != 1 || w.seq < seq {
		t.Fatalf("one stopped pass counted %d times", seen)
	}

	// The same folder under another name, while the server was off.
	must(t, result(link).finished(f.ctx, f.db.SQL(), aud))
	open(&RetentionWatch{}, 0)
	open(&w, 0)

	// The history of another server says nothing about the folders of this one.
	_ = result(folder).stopped(f.ctx, aud, deleteFailed, 1, errPublicationLost)
	open(&w, 1)
	must(t, aud.Append(f.ctx, audit.Event{Actor: restoreActor, Action: "backup.restored", ObjectType: "instance", ObjectID: f.id}))
	open(&RetentionWatch{}, 0)
}

// Each way for the scheduled pass to stop is recorded, not only a lost archive.
func TestEveryStoppedPassIsRecorded(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	f.make(t, 0)
	f.clk.Advance(time.Hour)
	opt := CreateOptions{Database: f.dbPath, Out: f.out, KEKFile: f.keyPath, Keep: 1, Clock: f.clk, ServerVersion: "test"}
	opt.Progress = func(line string) {
		if line == "Backup recorded in the live audit log." {
			must(t, os.Chmod(f.out, 0o500))
		}
	}
	_, err := Create(f.ctx, opt)
	must(t, os.Chmod(f.out, 0o700))
	if cause.Of(err).Code != "backup_retention_failed" {
		t.Fatal(err)
	}
	var reason, folder string
	var deleted int
	must(t, f.db.SQL().QueryRow(`SELECT json_extract(detail,'$.reason'),json_extract(detail,'$.folder'),json_extract(detail,'$.deleted') FROM audit_log WHERE action=? AND outcome='failed'`, retentionStopped).Scan(&reason, &folder, &deleted))
	if reason != deleteFailed || deleted != 0 || folder != retentionFolder(f.out) {
		t.Fatalf("recorded %s, %d deleted in %s", reason, deleted, folder)
	}
}

// Backup and cleanup are done before their end is recorded. A problem there,
// or a cancellation that comes that late, does not make them a failure.
func TestAFinishedCleanupStaysASuccess(t *testing.T) {
	limitBackup(t)
	for _, tc := range []struct {
		name       string
		broken     bool
		wantClosed bool
	}{{"canceled late", false, true}, {"not recorded", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "")
			f.make(t, 0)
			f.clk.Advance(time.Hour)
			aud := audit.New(f.db, f.clk)
			earlier := retentionResult{actor: "cli", instance: f.id, folder: retentionFolder(f.out), name: "a.vbackup"}
			_ = earlier.stopped(f.ctx, aud, deleteFailed, 0, nil)
			ctx, cancel := context.WithCancel(f.ctx)
			defer cancel()
			opt := CreateOptions{Database: f.dbPath, Out: f.out, KEKFile: f.keyPath, Keep: 1, Clock: f.clk, ServerVersion: "test"}
			opt.Progress = func(line string) {
				if line != "Retention removed 1 older archive(s)." {
					return
				}
				if tc.broken {
					_, err := f.db.SQL().Exec(`CREATE TRIGGER no_record BEFORE INSERT ON audit_log WHEN NEW.action='` + retentionFinished + `' BEGIN SELECT RAISE(ABORT,'busy'); END`)
					must(t, err)
					return
				}
				cancel()
			}
			record, err := Create(ctx, opt)
			if err != nil || record.Name == "" {
				t.Fatalf("the backup failed: %q %v", record.Name, err)
			}
			var closed bool
			must(t, f.db.SQL().QueryRow(`SELECT EXISTS(SELECT 1 FROM audit_log WHERE action=?)`, retentionFinished).Scan(&closed))
			if closed != tc.wantClosed {
				t.Fatalf("recorded=%v, want %v", closed, tc.wantClosed)
			}
		})
	}
}
