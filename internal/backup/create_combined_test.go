package backup

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func migrationOptions(t *testing.T, f fixture) CreateCombinedOptions {
	t.Helper()
	head, err := f.aud.Head(f.ctx)
	must(t, err)
	out := filepath.Join(t.TempDir(), "migration")
	must(t, os.Mkdir(out, 0700))
	return CreateCombinedOptions{Source: f.db, Installation: f.vault, InstanceID: f.id, ChainHead: head,
		Out: out, ServerVersion: "0.1.37", Clock: f.clk}
}

func rejectCreation(t *testing.T, ctx context.Context, opt CreateCombinedOptions) {
	t.Helper()
	r, sum, err := CreateCombined(ctx, opt)
	if err == nil || r != (Record{}) || sum != "" {
		t.Fatal("returned creation evidence without confirmation")
	}
	if ctx.Err() != nil {
		if !errors.Is(err, ctx.Err()) {
			t.Fatal("lost cancellation")
		}
	} else if err.Error() != "the combined migration backup was not confirmed; inspect the original attempt before proceeding" {
		t.Fatal("unexpected diagnostic")
	}
}

// The archive holds exactly the inventory that was confirmed, or none is made.
func TestCreateCombinedRefusesOtherInventory(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt := migrationOptions(t, f)
	opt.Admin, opt.Projection = store.NewID("usr"), strings.Repeat("0", 64)
	rejectCreation(t, f.ctx, opt)
	after, err := f.aud.Head(f.ctx)
	must(t, err)
	if after != opt.ChainHead || archiveCount(t, opt.Out) != 0 {
		t.Fatal("published despite another inventory")
	}
}

func TestCreateCombinedStreamAndRehearsal(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	prior, _, _ := f.make(t, 0)
	ordinary := setFiles(t, f.out)
	f.clk.Advance(time.Hour)
	key, _ := fixtureKey(t, f)
	destroy(t, f, &keystore.Keystore{Vault: f.vault, Clock: f.clk}, key)
	opt := migrationOptions(t, f)
	r, sum, err := CreateCombined(f.ctx, opt)
	must(t, err)
	path := filepath.Join(opt.Out, r.Name)
	raw, err := os.ReadFile(path)
	must(t, err)
	if !r.Authenticated || ArchiveBasename(r.Name, f.id) == "" || r.SizeBytes != int64(len(raw)) || r.ChainHead != opt.ChainHead ||
		!r.CreatedAt.Equal(f.clk.Now()) || sum != digest(raw) || archiveCount(t, opt.Out) != 1 {
		t.Fatal("unexpected record or whole-stream digest")
	}
	// The existing encoder, without any migration metadata or extra trailer,
	// must reproduce the authenticated archive byte for byte.
	snapshot := filepath.Join(t.TempDir(), databaseName)
	m, files, err := verify(f.ctx, f.clk, path, snapshot, f.vault, false)
	must(t, err)
	if m.FormatVersion != 3 || !bytes.Equal(raw, writeTestArchive(t, f, m, snapshot, files, f.vault)) {
		t.Fatal("migration changed the archive format")
	}
	rows, err := f.aud.Rows(f.ctx, opt.ChainHead.Seq, 3)
	must(t, err)
	if len(rows) != 2 || rows[0].PrevHash != opt.ChainHead.Hash || rows[1].PrevHash != rows[0].Hash {
		t.Fatal("publication does not extend the pinned snapshot")
	}
	for i, action := range []string{combinedIntent, combinedCreated} {
		row := rows[i]
		if row.Action != action || row.Actor != "system:migration" || row.ObjectID != f.id || row.Detail["archive_sha256"] != sum ||
			row.Detail["name"] != r.Name || row.Detail["server_version"] != opt.ServerVersion || row.Detail["head_hash"] != r.ChainHead.Hash ||
			strings.Contains(store.JSONString(row.Detail), opt.Out) {
			t.Fatal("missing or unsafe publication binding")
		}
	}
	must(t, f.aud.CheckAnchor(f.ctx, opt.ChainHead.Seq, opt.ChainHead.Hash))
	last, err := LastVerifiedAt(f.ctx, f.db.SQL())
	must(t, err)
	if !last.Equal(prior.CreatedAt) || !maps.Equal(ordinary, setFiles(t, f.out)) {
		t.Fatal("migration changed ordinary retention or freshness")
	}
	before := setFiles(t, opt.Out)
	rejectCreation(t, f.ctx, opt)
	must(t, f.db.Close())
	must(t, os.Rename(f.dbPath, f.dbPath+".away"))
	must(t, os.Rename(f.keyPath, f.keyPath+".away"))
	must(t, os.Rename(f.dbPath+erasure.Suffix, f.dbPath+erasure.Suffix+".away"))
	proof := RehearseCombinedOptions{From: path, Installation: f.vault, Clock: f.clk, InstanceID: opt.InstanceID,
		ServerVersion: opt.ServerVersion, ChainHead: opt.ChainHead, ArchiveSHA256: sum}
	must(t, RehearseCombined(f.ctx, proof))
	if !maps.Equal(before, setFiles(t, opt.Out)) {
		t.Fatal("re-entry or rehearsal touched published archive")
	}
}

func TestCreateCombinedRefusesInvalidBindings(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	other := newFixture(t, "")
	defer other.vault.Zero()
	opt := migrationOptions(t, f)
	for name, change := range map[string]func(*CreateCombinedOptions){
		"no source":              func(o *CreateCombinedOptions) { o.Source = nil },
		"no installation":        func(o *CreateCombinedOptions) { o.Installation = nil },
		"different installation": func(o *CreateCombinedOptions) { o.Installation = other.vault },
		"no instance":            func(o *CreateCombinedOptions) { o.InstanceID = "" },
		"other instance":         func(o *CreateCombinedOptions) { o.InstanceID = other.id },
		"no version":             func(o *CreateCombinedOptions) { o.ServerVersion = " " },
		"no clock":               func(o *CreateCombinedOptions) { o.Clock = nil },
		"no head":                func(o *CreateCombinedOptions) { o.ChainHead = audit.Head{} },
		"other head":             func(o *CreateCombinedOptions) { o.ChainHead.Hash = digest([]byte("different")) },
		"wrong rows":             func(o *CreateCombinedOptions) { o.ChainHead.Rows++ },
		"relative":               func(o *CreateCombinedOptions) { o.Out = "relative" },
		"missing":                func(o *CreateCombinedOptions) { o.Out = filepath.Join(opt.Out, "absent") },
		"file":                   func(o *CreateCombinedOptions) { o.Out = f.dbPath },
	} {
		t.Run(name, func(t *testing.T) {
			bad := opt
			change(&bad)
			rejectCreation(t, t.Context(), bad)
		})
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	rejectCreation(t, ctx, opt)
	entries, err := os.ReadDir(opt.Out)
	must(t, err)
	h, err := f.aud.Head(f.ctx)
	must(t, err)
	if len(entries) != 0 || h != opt.ChainHead {
		t.Fatal("invalid attempt published an archive or changed the audit head")
	}
	must(t, os.WriteFile(filepath.Join(opt.Out, "existing"), []byte("preserve"), 0600))
	before := setFiles(t, opt.Out)
	rejectCreation(t, f.ctx, opt)
	if !maps.Equal(before, setFiles(t, opt.Out)) {
		t.Fatal("used a non-empty migration folder")
	}
	must(t, store.SetDatabaseRole(f.ctx, f.db.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
	opt = migrationOptions(t, f)
	rejectCreation(t, f.ctx, opt)
	if archiveCount(t, opt.Out) != 0 {
		t.Fatal("published a platform as combined")
	}
}

func migrationFile(t *testing.T, out string, linked bool) string {
	t.Helper()
	pattern := filepath.Join(out, ".vernimp-backup-*", "*.vbackup")
	if linked {
		pattern = filepath.Join(out, "*.vbackup")
	}
	matches, err := filepath.Glob(pattern)
	must(t, err)
	if len(matches) != 1 {
		t.Fatal("expected a single migration archive")
	}
	return matches[0]
}

func TestCreateCombinedRejectsAuthenticSubstitution(t *testing.T) {
	limitBackup(t)
	for _, boundary := range []string{"Authenticated archive written", "Archive authentication,", "Migration archive linked"} {
		t.Run(boundary, func(t *testing.T) {
			f := newFixture(t, "")
			defer f.vault.Zero()
			opt := migrationOptions(t, f)
			var original string
			published := boundary == "Migration archive linked"
			opt.Progress = func(msg string) {
				if !strings.HasPrefix(msg, boundary) {
					return
				}
				if original != "" {
					t.Fatal("unexpected second attempt")
				}
				path := migrationFile(t, opt.Out, published)
				snapshot := filepath.Join(t.TempDir(), databaseName)
				m, files, err := unpack(f.ctx, path, snapshot, f.vault, false)
				must(t, err)
				original = files.archiveSHA256
				m.CreatedAt = m.CreatedAt.Add(time.Second)
				raw := writeTestArchive(t, f, m, snapshot, files, f.vault)
				if original == digest(raw) || int64(len(raw)) != files.archiveInfo.Size() {
					t.Fatal("expected distinct equal-size authenticated archives")
				}
				must(t, os.WriteFile(path, raw, 0600)) // same identity and length
			}
			rejectCreation(t, f.ctx, opt)
			if original == "" {
				t.Fatal("substitution boundary not exercised")
			}
			rows, err := f.aud.Rows(f.ctx, opt.ChainHead.Seq, 3)
			must(t, err)
			if published {
				if len(rows) != 1 || rows[0].Action != combinedIntent || rows[0].Detail["archive_sha256"] != original || archiveCount(t, opt.Out) != 1 {
					t.Fatal("accepted changed publication or lost original intent")
				}
			} else if len(rows) != 0 || archiveCount(t, opt.Out) != 0 {
				t.Fatal("published changed staging file")
			}
		})
	}
}

func TestCreateCombinedPublicationCollision(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt := migrationOptions(t, f)
	var target string
	opt.Progress = func(msg string) {
		if strings.HasPrefix(msg, "Archive authentication,") {
			target = filepath.Join(opt.Out, filepath.Base(migrationFile(t, opt.Out, false)))
			must(t, os.WriteFile(target, []byte("preserve"), 0600))
		}
	}
	rejectCreation(t, f.ctx, opt)
	data, err := os.ReadFile(target)
	must(t, err)
	rows, err := f.aud.Rows(f.ctx, opt.ChainHead.Seq, 3)
	must(t, err)
	if string(data) != "preserve" || archiveCount(t, opt.Out) != 1 || len(rows) != 1 || rows[0].Action != combinedIntent {
		t.Fatal("overwrote a conflicting file or confirmed a failed link")
	}
}

func TestCreateCombinedUncertainPublication(t *testing.T) {
	limitBackup(t)
	for _, mode := range []string{"cancel", "removed", "replaced", "intervening audit", "outcome failed", "outcome absent"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, "")
			defer f.vault.Zero()
			opt := migrationOptions(t, f)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls int
			var before map[string]string
			opt.Progress = func(msg string) {
				if !strings.HasPrefix(msg, "Migration archive linked") {
					return
				}
				calls++
				path := migrationFile(t, opt.Out, true)
				switch mode {
				case "cancel":
					cancel()
				case "removed", "replaced":
					must(t, os.Rename(path, path+".aside"))
					if mode == "replaced" {
						data, err := os.ReadFile(path + ".aside")
						must(t, err)
						must(t, os.WriteFile(path, data, 0600))
					}
				case "intervening audit":
					must(t, f.aud.Append(f.ctx, audit.Event{Actor: "system", Action: "fixture.changed"}))
				case "outcome absent":
					_, err := f.db.SQL().ExecContext(f.ctx, `CREATE TRIGGER no_confirmation BEFORE INSERT ON audit_log
						WHEN NEW.action='migration.backup_created' BEGIN SELECT RAISE(IGNORE); END`)
					must(t, err)
				case "outcome failed":
					_, err := f.db.SQL().ExecContext(f.ctx, `CREATE TRIGGER block_confirmation BEFORE INSERT ON audit_log
						WHEN NEW.action='migration.backup_created' BEGIN SELECT RAISE(ABORT, 'private fixture error'); END`)
					must(t, err)
				}
				before = setFiles(t, opt.Out)
				// Only the helper's own private work directory should disappear.
				for file := range before {
					if strings.Contains(filepath.Base(file), ".vernimp-backup-") || filepath.Dir(file) != opt.Out && file != opt.Out {
						delete(before, file)
					}
				}
			}
			rejectCreation(t, ctx, opt)
			rows, err := f.aud.Rows(f.ctx, opt.ChainHead.Seq, 3)
			must(t, err)
			if calls != 1 || len(rows) == 0 || rows[0].Action != combinedIntent {
				t.Fatal("lost intent or repeated publication")
			}
			for _, row := range rows {
				if row.Action == combinedCreated {
					t.Fatal("reported an uncertain result as success")
				}
			}
			opt.Progress = func(string) { t.Fatal("retried an unresolved backup") }
			rejectCreation(t, f.ctx, opt)
			if !maps.Equal(before, setFiles(t, opt.Out)) {
				t.Fatal("changed existing evidence")
			}
		})
	}
}
