package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
)

// A storage job rewrites each new archive with the same bytes. Nothing is
// deleted then, and the running server says so until a cleanup succeeds.
func TestAStoppedBackupCleanupKeepsOneAlertForEachFolder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newInitializedSite(t)
	a, _ := start(t, s)
	daily, other := filepath.Join(s.dir, "backups"), filepath.Join(s.dir, "other")

	run := func(out string, keep int, rewritten bool) string {
		t.Helper()
		s.clk.Advance(time.Hour)
		opt := backup.CreateOptions{Database: s.cfg.Database, Out: out, Keep: keep, Clock: s.clk, ServerVersion: "test", KEKFile: s.cfg.KEKFile}
		var file string
		opt.Progress = func(line string) {
			if name, ok := strings.CutPrefix(line, "Verified archive published: "); ok {
				file = filepath.Join(out, name)
			}
			if !rewritten || line != "Backup recorded in the live audit log." {
				return
			}
			data, err := os.ReadFile(file)
			if err == nil {
				err = os.WriteFile(file+".new", data, 0o600)
			}
			if err == nil {
				err = os.Rename(file+".new", file)
			}
			if err != nil {
				t.Error(err)
			}
		}
		rec, err := (&lifecycle.Service{}).As(lifecycle.Actor{ID: "cli", Role: authz.Admin}).BackUp(ctx, opt)
		if rewritten != (cause.Of(err).Code == "backup_retention_failed") || !rewritten && err != nil {
			t.Fatal(err)
		}
		return rec.Name
	}
	type alert struct {
		condition, message, state string
		seen                      int
	}
	read := func() (out []alert) {
		t.Helper()
		rows, err := a.DB.SQL().QueryContext(ctx, `SELECT condition,message,state,occurrences FROM alerts WHERE condition LIKE 'backup\_retention%' ESCAPE '\' ORDER BY opened_ms,id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var x alert
			if err := rows.Scan(&x.condition, &x.message, &x.state, &x.seen); err != nil {
				t.Fatal(err)
			}
			out = append(out, x)
		}
		return out
	}
	archives := func(want int) {
		t.Helper()
		if files, err := os.ReadDir(daily); err != nil || len(files) != want {
			t.Fatalf("%d archives, want %d: %v", len(files), want, err)
		}
	}
	// settle waits for the scheduler of the server.
	settle := func(what string, done func([]alert) bool) []alert {
		t.Helper()
		eventually(t, what, func() bool { s.clk.Advance(3 * time.Second); return done(read()) })
		return read()
	}

	run(daily, 1, false)
	for i := 1; i <= 3; i++ {
		name := run(daily, 1, true)
		archives(i + 1)
		got := settle("the stopped cleanup is reported", func(x []alert) bool {
			return len(x) == 1 && x[0].state == "open" && strings.Contains(x[0].message, name)
		})
		for _, want := range []string{daily, "It deleted no backup.", "fill this storage until a later cleanup succeeds", "Compare the file with History"} {
			if !strings.Contains(got[0].message, want) {
				t.Errorf("the alert does not say %q: %s", want, got[0].message)
			}
		}
		if got[0].seen != i {
			t.Errorf("seen %d times after %d stopped cleanups", got[0].seen, i)
		}
	}

	// A manual backup deletes nothing, so it settles nothing either. The alert
	// about the other folder shows that the server has read past it.
	before := read()[0]
	run(daily, 0, false)
	run(other, 1, true)
	got := settle("the other folder has its own alert", func(x []alert) bool { return len(x) == 2 })
	if got[0] != before {
		t.Errorf("the manual backup changed the alert: %+v, was %+v", got[0], before)
	}
	archives(5)

	run(daily, 1, false)
	archives(1)
	got = settle("the finished cleanup closes the alert", func(x []alert) bool { return x[0].state == "closed" })
	if got[1].state != "open" {
		t.Error("a cleanup of one folder closed the alert of another")
	}

	// The channels of this server are told, which the other process cannot do.
	var told int
	if err := a.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM notification_alert_state WHERE condition=?`, got[1].condition).Scan(&told); err != nil || told != 1 {
		t.Errorf("the notifications do not know the open alert: %d, %v", told, err)
	}
}
