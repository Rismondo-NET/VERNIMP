package app

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

const (
	interruptedRestoreMarker = "interrupted-restore-test-child"
	interruptedRestoreExit   = 75
)

// stopBetween ends the process at the check between the two publications.
type stopBetween struct {
	context.Context
	database string
}

func (c stopBetween) Err() error {
	if exists(c.database+".audit-anchor") && !exists(c.database) {
		os.Exit(interruptedRestoreExit)
	}
	return c.Context.Err()
}

// interruptedRestoreChild ends in the middle of a restore. Nothing that is
// deferred runs, as in a power cut.
func interruptedRestoreChild(t *testing.T, step, archive, key, database string) {
	opt := backup.RestoreOptions{Database: database, From: archive, KEKFile: key, Clock: clock.Real()}
	ctx := t.Context()
	switch step {
	case "staged":
		opt.Own = func(f *os.File) error {
			if filepath.Base(f.Name()) == "audit-anchor" {
				os.Exit(interruptedRestoreExit)
			}
			return nil
		}
	case "anchor published":
		ctx = stopBetween{ctx, database}
	case "database published":
		opt.Progress = func(line string) {
			if strings.Contains(line, "are in place") {
				os.Exit(interruptedRestoreExit)
			}
		}
	}
	_, err := backup.Restore(ctx, opt)
	t.Fatalf("the restore was not stopped at %q: %v", step, err)
}

// A power cut can end a restore at every step. The service then starts, or
// says what to do, and the same restore command works again. Neither the
// second name of a file nor a copy of the database stays behind.
func TestAnInterruptedRestoreCanBeFinished(t *testing.T) {
	if n := len(os.Args); n > 5 && os.Args[n-5] == interruptedRestoreMarker {
		interruptedRestoreChild(t, os.Args[n-4], os.Args[n-3], os.Args[n-2], os.Args[n-1])
		return
	}
	t.Parallel()
	s := newInitializedSite(t)
	out := t.TempDir()
	record, err := backup.Create(t.Context(), backup.CreateOptions{Database: s.cfg.Database, KEKFile: s.cfg.KEKFile, Clock: s.clk, Out: out, ServerVersion: "test"})
	splitCheck(t, err)
	archive := filepath.Join(out, record.Name)
	exe, err := os.Executable()
	splitCheck(t, err)

	for _, step := range []string{"staged", "anchor published", "database published"} {
		for _, first := range []string{"start", "init", "restore"} {
			t.Run(step+", then "+first, func(t *testing.T) {
				t.Parallel()
				at := *s
				at.t = t
				at.cfg.Database = filepath.Join(t.TempDir(), "vernimp.db")
				output, err := exec.CommandContext(t.Context(), exe, "-test.run=^TestAnInterruptedRestoreCanBeFinished$", "--",
					interruptedRestoreMarker, step, archive, at.cfg.KEKFile, at.cfg.Database).CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != interruptedRestoreExit {
					t.Fatalf("the restore was not interrupted: %v\n%s", err, output)
				}
				published := step == "database published"
				start := func() error {
					a, err := New(t.Context(), at.cfg, Options{Clock: at.clk, LoopbackForTests: true})
					if err != nil {
						return err
					}
					open, err := a.chainAlertOpen(t.Context())
					if open {
						t.Error("the audit anchor does not fit the restored database")
					}
					return errors.Join(err, a.Close())
				}
				restore := func() error {
					_, err := backup.Restore(t.Context(), backup.RestoreOptions{Database: at.cfg.Database, From: archive, KEKFile: at.cfg.KEKFile, Clock: at.clk})
					return err
				}
				begin := map[string]func() error{"start": start, "restore": restore, "init": func() error { _, err := at.init(nil); return err }}[first]
				err = begin()
				switch {
				case first == "restore" && published:
					if err == nil || !strings.Contains(err.Error(), "Start the service") {
						t.Fatalf("a finished restore says %v", err)
					}
				case first == "restore" || published:
					splitCheck(t, err)
				default:
					if err == nil || !strings.Contains(err.Error(), "same restore command again") {
						t.Errorf("without a database it says %v", err)
					}
					if exists(at.cfg.Database) {
						t.Error("an empty database was made")
					}
					splitCheck(t, restore())
				}
				splitCheck(t, start())
				if left, err := filepath.Glob(filepath.Join(filepath.Dir(at.cfg.Database), ".vernimp-restore-*")); err != nil || len(left) != 0 {
					t.Errorf("left behind: %q, %v", left, err)
				}
				splitCheck(t, checkDatabaseNames(at.cfg.Database))
				if _, err := readOwnFile(at.cfg.Database+".audit-anchor", 1<<20); err != nil {
					t.Error(err)
				}
			})
		}
	}
}
