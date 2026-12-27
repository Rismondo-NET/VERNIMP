package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func openAlert(t *testing.T, a *App, objectType, condition string) string {
	t.Helper()
	alerts, err := store.ListAlertsByState(t.Context(), a.DB.SQL(), "open")
	splitCheck(t, err)
	for _, al := range alerts {
		if al.ObjectType == objectType && al.Condition == condition {
			return al.Message
		}
	}
	return ""
}

// The running service backs up every database, also the closed one of a
// suspended tenant, and a failed set never takes the place of a complete one.
func TestInstallationBackup(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	defer func() { _ = a.release() }()
	ctx, out := t.Context(), a.backupFolder()

	record, err := a.backupInstallation(ctx, "system")
	splitCheck(t, err)
	if record.Name == "" {
		t.Fatal("no record of the platform's archive")
	}
	last, err := backup.LastComplete(ctx, a.DB.SQL())
	splitCheck(t, err)
	state, err := backup.ReadInstallation(ctx, a.DB.SQL())
	splitCheck(t, err)
	if last.IsZero() || !state.LastCopy.Equal(last) {
		t.Fatalf("complete set of %s, recorded copy %s", last, state.LastCopy)
	}
	if found, _ := filepath.Glob(filepath.Join(out, "tenant-*", "*.vbackup")); len(found) != 2 {
		t.Fatalf("%d tenant archives, want 2", len(found))
	}
	if found, _ := filepath.Glob(filepath.Join(out, "set_*.start")); len(found) != 1 {
		t.Fatal("no start records")
	}

	// A tenant without a verified database is named, and its set does not count.
	c.site.clk.Advance(time.Hour)
	var added *App
	for _, child := range a.cells() {
		if !child.Default {
			added = child
		}
	}
	row, err := store.GetTenant(ctx, a.DB.SQL(), c.added)
	splitCheck(t, err)
	added.admission.fence()
	if _, err = a.backupInstallation(ctx, "system"); err == nil || !strings.Contains(err.Error(), row.Name) {
		t.Fatalf("the failed tenant is not named: %v", err)
	}
	if got := openAlert(t, a, "system", "backup_set_incomplete"); !strings.Contains(got, row.Name) {
		t.Fatalf("alert %q does not name the tenant", got)
	}
	if again, err := backup.LastComplete(ctx, a.DB.SQL()); err != nil || !again.Equal(last) {
		t.Fatal("an incomplete set replaced the last complete one")
	}
	added.admission.reopen()

	// The daily run makes the next one and closes the alert.
	a.dailyBackup(ctx)
	c.site.clk.Advance(backupStart)
	a.dailyBackup(ctx)
	if again, _ := backup.LastComplete(ctx, a.DB.SQL()); !again.Equal(last) {
		t.Fatal("a second backup on the same day")
	}
	c.site.clk.Advance(backupEvery)
	a.dailyBackup(ctx)
	if again, _ := backup.LastComplete(ctx, a.DB.SQL()); !again.After(last) || openAlert(t, a, "system", "backup_set_incomplete") != "" {
		t.Fatal("the daily backup did not run or left its alert")
	}
	if entries, err := os.ReadDir(out); err != nil {
		t.Fatal(err)
	} else {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				t.Fatalf("%s is left over", e.Name())
			}
		}
	}
}

// stepClock ends the run at one of its steps.
type stepClock struct {
	clock.Clock
	left   int
	cancel func()
}

func (c *stepClock) Now() time.Time {
	if c.left--; c.left == 0 {
		c.cancel()
	}
	return c.Clock.Now()
}

// An error or an end of the process at any step keeps the last complete
// backup, and the next run finishes or replaces what was begun.
func TestInstallationBackupInterrupted(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	defer func() { _ = a.release() }()
	ctx := t.Context()
	_, err = a.backupInstallation(ctx, "system")
	splitCheck(t, err)
	inner := a.Platform.Keys.Clock
	// interrupted reports whether the run got as far as the step.
	interrupted := func(n int, crash bool) (reached bool, err error) {
		scope, cancel := context.WithCancel(ctx)
		defer cancel()
		step := &stepClock{Clock: inner, left: n, cancel: cancel}
		if crash {
			step.cancel = func() { panic(step) }
		}
		a.Platform.Keys.Clock = step
		defer func() {
			a.Platform.Keys.Clock = inner
			if r := recover(); r != nil && r != any(step) {
				panic(r)
			} else if r != nil {
				reached, err = true, context.Canceled
			}
		}()
		_, err = a.backupInstallation(scope, "system")
		return step.left <= 0, err
	}
	steps := 0
	for _, crash := range []bool{false, true} {
		for n := 1; ; n++ {
			c.site.clk.Advance(time.Minute)
			last, err := backup.LastComplete(ctx, a.DB.SQL())
			splitCheck(t, err)
			reached, err := interrupted(n, crash)
			if !reached {
				splitCheck(t, err)
				break
			}
			steps++
			if now, e := backup.LastComplete(ctx, a.DB.SQL()); e != nil || now.Before(last) {
				t.Fatalf("step %d: the last complete backup went from %s to %s (%v)", n, last, now, e)
			}
			if _, err := a.backupInstallation(ctx, "system"); err != nil {
				t.Fatalf("after an interruption at step %d (crash %t): %v", n, crash, err)
			}
		}
	}
	if steps < 20 {
		t.Fatalf("only %d steps", steps)
	}
	found, err := filepath.Glob(filepath.Join(a.backupFolder(), "*.vset"))
	splitCheck(t, err)
	if starts, _ := filepath.Glob(filepath.Join(a.backupFolder(), "*.start")); len(found) != 14 || len(starts) != 14 {
		t.Fatalf("%d lists and %d start records are left, want the newest 14 of each", len(found), len(starts))
	}
}

// Failures that go on for a long time add nothing to the disk but the last
// useful backup, and never cost a database its last usable archive.
func TestInstallationBackupKeepsFew(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	defer func() { _ = a.release() }()
	ctx, out := t.Context(), a.backupFolder()
	original, added := a.child(withID(c.original)), a.child(withID(c.added))
	names, err := store.TenantTitles(ctx, a.DB.SQL())
	splitCheck(t, err)
	folder := func(id string) string { return fmt.Sprintf("tenant-%x", sha256.Sum256([]byte(id))) }
	files := func(pattern ...string) []string {
		t.Helper()
		found, err := filepath.Glob(filepath.Join(append([]string{out}, pattern...)...))
		splitCheck(t, err)
		return found
	}
	left := func(when string, sets, ofOriginal, ofAdded int) {
		t.Helper()
		for what, want := range map[string]int{"*.vset": sets, "*.start": sets, "platform/*.vbackup": sets, folder(c.original) + "/*.vbackup": ofOriginal, folder(c.added) + "/*.vbackup": ofAdded} {
			if found := files(what); len(found) != want {
				t.Fatalf("%s: %d files %s, want %d", when, len(found), what, want)
			}
		}
	}
	fail := func(times int, missing ...string) {
		t.Helper()
		for range times {
			c.site.clk.Advance(time.Hour)
			_, err := a.backupInstallation(ctx, "system")
			if err == nil {
				t.Fatal("the backup is complete")
			}
			for _, id := range missing {
				if !strings.Contains(err.Error(), names[id]) {
					t.Fatalf("%s is not named: %v", names[id], err)
				}
			}
		}
	}
	for range 2 {
		c.site.clk.Advance(time.Hour)
		_, err := a.backupInstallation(ctx, "system")
		splitCheck(t, err)
	}
	left("complete", 2, 2, 2)
	added.admission.fence()
	fail(16, c.added)
	left("a long row of failures", 3, 3, 2)

	// The only archives of one tenant are in an incomplete set now.
	for _, path := range files(folder(c.added), "*.vbackup") {
		splitCheck(t, os.Remove(path))
	}
	added.admission.reopen()
	original.admission.fence()
	fail(1, c.original)
	original.admission.reopen()
	added.admission.fence()
	fail(4, c.added)
	left("the last archive of a tenant is in an incomplete set", 4, 3, 1)

	// Without any tenant the platform is still kept, and all are named.
	original.admission.fence()
	fail(2, c.original, c.added)
	original.admission.reopen()
	added.admission.reopen()
	c.site.clk.Advance(time.Hour)
	_, err = a.backupInstallation(ctx, "system")
	splitCheck(t, err)
	left("complete again", 3, 3, 1)
}

// A cleanup that fails keeps one alert of the installation until a later
// cleanup of the same folder succeeds. No tenant gets it.
func TestInstallationBackupReportsAStoppedCleanup(t *testing.T) {
	t.Parallel()
	c := newCrashSite(t)
	a, err := c.open(t)
	splitCheck(t, err)
	defer func() { _ = a.release() }()
	ctx, out := t.Context(), a.backupFolder()
	backUp := func() (backup.Record, error) {
		c.site.clk.Advance(time.Hour)
		return a.backupInstallation(ctx, "system")
	}
	// An incomplete backup is the next to go. A folder in the place of one of
	// its files stops that.
	added := a.child(withID(c.added))
	added.admission.fence()
	if _, err := backUp(); err == nil {
		t.Fatal("the backup is complete")
	}
	added.admission.reopen()
	old, err := filepath.Glob(filepath.Join(out, "platform", "*.vbackup"))
	splitCheck(t, err)
	splitCheck(t, os.Remove(old[0]))
	splitCheck(t, os.Mkdir(old[0], 0o700))
	shown := func() (list []store.Alert) {
		t.Helper()
		all, err := store.ListAlertsByState(ctx, a.DB.SQL(), "open")
		splitCheck(t, err)
		for _, al := range all {
			if strings.HasPrefix(al.Condition, "backup_retention:") {
				list = append(list, al)
			}
		}
		return list
	}
	for n := 1; n <= 2; n++ {
		record, err := backUp()
		if err == nil || record.Name == "" {
			t.Fatalf("the cleanup did not fail after a complete backup: %q %v", record.Name, err)
		}
		if got := shown(); len(got) != 1 || got[0].Occurrences != n || got[0].ObjectID != "backup" || !strings.Contains(got[0].Message, record.Name+" in "+out) {
			t.Fatalf("after %d stopped cleanups: %+v", n, got)
		}
	}
	for _, id := range []string{c.original, c.added} {
		alerts, err := store.ListAlertsByState(ctx, a.child(withID(id)).DB.SQL(), "open")
		splitCheck(t, err)
		for _, al := range alerts {
			if strings.HasPrefix(al.Condition, "backup_retention") {
				t.Fatalf("tenant %s has the alert of the installation: %+v", id, al)
			}
		}
	}
	splitCheck(t, os.Remove(old[0]))
	// An alert that cannot be closed does not make a good backup a failed one.
	_, err = a.DB.SQL().Exec(`CREATE TRIGGER keep_alert BEFORE UPDATE OF state ON alerts WHEN OLD.condition LIKE 'backup_retention:%' BEGIN SELECT RAISE(ABORT,'busy'); END`)
	splitCheck(t, err)
	_, err = backUp()
	splitCheck(t, err)
	if got := shown(); len(got) != 1 {
		t.Fatalf("the alert was closed: %+v", got)
	}
	_, err = a.DB.SQL().Exec(`DROP TRIGGER keep_alert`)
	splitCheck(t, err)
	_, err = backUp()
	splitCheck(t, err)
	if got := shown(); len(got) != 0 {
		t.Fatalf("the alert is still open after a successful cleanup: %+v", got)
	}
}
