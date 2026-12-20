package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func recordSplitAttempt(t *testing.T, f fixture) {
	t.Helper()
	id, approval := store.NewID("split"), store.NewID("apv")
	_, err := f.db.SQL().ExecContext(f.ctx, `INSERT INTO approvals
		(id,kind,state,created_by,created_ms,expires_ms,used_ms,used_by)
		VALUES(?,'single_use','used','fixture',1,3,2,?)`, approval, id)
	must(t, err)
	_, err = f.db.SQL().ExecContext(f.ctx, `INSERT INTO split_attempts
		(attempt_id,installation_id,approval_id,order_body,order_tag,phase,phase_tag,admitted_ms,changed_ms,revision)
		VALUES(?,?,?,zeroblob(1),zeroblob(32),'admitted',zeroblob(32),2,2,0)`, id, f.id, approval)
	must(t, err)
}

func TestRestoreSplitAttempt(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, clean := f.pack(t)
	recordSplitAttempt(t, f)
	_, blocked := f.pack(t)
	for _, mode := range []string{"restore", "update", "live", "resume"} {
		t.Run(mode, func(t *testing.T) {
			opt := RestoreOptions{Database: filepath.Join(t.TempDir(), "target.db"), From: blocked, KEKFile: f.keyPath, Clock: f.clk}
			var got error
			switch mode {
			case "restore":
				_, got = Restore(f.ctx, opt)
			case "update":
				_, got = RestoreUpdate(f.ctx, opt, f.id, "test")
			case "live":
				// The updater already holds a persistent instance lock.
				must(t, os.WriteFile(opt.Database+".lock", nil, 0600))
				opt.From, opt.RollbackDatabase = clean, f.dbPath
				_, got = RestoreUpdate(f.ctx, opt, f.id, "test")
			case "resume":
				opt.Database, opt.RollbackDatabase = f.dbPath, opt.Database
				got = ResumeUpdateErasures(f.ctx, opt)
			}
			if !errors.Is(got, store.ErrConflict) {
				t.Fatal("expected a refusal for the recorded conversion")
			}
			if mode != "resume" {
				for _, suffix := range []string{"", ".audit-anchor", ".lock", "-wal", "-shm"} {
					if mode == "live" && suffix == ".lock" {
						continue
					}
					if _, err := os.Lstat(opt.Database + suffix); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("restore touched destination before refusal")
					}
				}
			}
		})
	}
}

func TestSplitBackupPublication(t *testing.T) {
	limitBackup(t)
	for _, step := range []string{"before", "SQLite snapshot taken.", "Archive authentication, checksums, snapshot and audit chain verified."} {
		t.Run(step, func(t *testing.T) {
			f := newFixture(t, "")
			_, keep := f.pack(t)
			before, err := f.aud.Head(f.ctx)
			must(t, err)
			called := 0
			record := func() { called++; recordSplitAttempt(t, f) }
			if step == "before" {
				record()
			}
			f.clk.Advance(time.Second)
			rec, err := Create(f.ctx, CreateOptions{Database: f.dbPath, Out: f.out, KEKFile: f.keyPath,
				Keep: 1, Clock: f.clk, ServerVersion: "test", Progress: func(msg string) {
					if msg == step {
						record()
					}
					if step == "before" && strings.HasPrefix(msg, "SQLite snapshot") {
						t.Fatal("read an ineligible snapshot")
					}
				}})
			if called != 1 || !errors.Is(err, store.ErrConflict) || rec != (Record{}) {
				t.Fatal("expected blocked publication")
			}
			after, err := f.aud.Head(f.ctx)
			must(t, err)
			files, err := os.ReadDir(f.out)
			must(t, err)
			if before != after || len(files) != 1 || files[0].Name() != filepath.Base(keep) {
				t.Fatal("changed history or retention")
			}
		})
	}
}

func TestSplitBackupSetRegister(t *testing.T) {
	limitBackup(t)
	for _, target := range []string{"platform", "cell"} {
		t.Run(target, func(t *testing.T) {
			l := newSplit(t, "amber")
			f := l.fixture
			if target == "cell" {
				f = l.tenants["amber"]
			}
			recordSplitAttempt(t, f)
			l.run(t, store.ErrConflict)
			sets, err := store.ListBackupSets(l.ctx, l.db.SQL())
			must(t, err)
			if len(sets) != 0 {
				t.Fatal("recorded a roster before checking the register")
			}
		})
	}
}

func TestRollbackWithMissingInstance(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, clean := f.pack(t)
	opt := RestoreOptions{Database: filepath.Join(t.TempDir(), "stage.db"), From: clean, KEKFile: f.keyPath, Clock: f.clk, RollbackDatabase: f.dbPath}
	_, err := RestoreUpdate(f.ctx, opt, f.id, "test")
	must(t, err)
	recordSplitAttempt(t, f)
	_, err = f.db.SQL().ExecContext(f.ctx, "DELETE FROM instance")
	must(t, err)
	if !errors.Is(ResumeUpdateErasures(f.ctx, opt), store.ErrConflict) {
		t.Error("resumed over a conversion without instance metadata")
	}
	opt.Database = filepath.Join(t.TempDir(), "new.db")
	if _, err := RestoreUpdate(f.ctx, opt, f.id, "test"); !errors.Is(err, store.ErrConflict) {
		t.Error("restored over a conversion without instance metadata")
	}
}
