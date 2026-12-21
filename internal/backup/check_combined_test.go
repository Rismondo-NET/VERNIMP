package backup

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func completedCombined(t *testing.T, f fixture) CheckCombinedOptions {
	t.Helper()
	create := migrationOptions(t, f)
	r, sum, err := CreateCombined(f.ctx, create)
	must(t, err)
	return CheckCombinedOptions{InstanceID: create.InstanceID, ServerVersion: create.ServerVersion,
		Out: create.Out, ChainHead: create.ChainHead, Record: r, ArchiveSHA256: sum}
}

func combinedReadTx(t *testing.T, path string) *sql.Tx {
	t.Helper()
	db, err := store.OpenReadOnly(t.Context(), path)
	must(t, err)
	t.Cleanup(func() { must(t, db.Close()) })
	tx, err := db.SQL().BeginTx(t.Context(), nil)
	must(t, err)
	t.Cleanup(func() { _ = tx.Rollback() })
	return tx
}

func rejectCheckCombined(t *testing.T, tx *sql.Tx, opt CheckCombinedOptions) {
	t.Helper()
	err := CheckCombined(t.Context(), tx, opt)
	if err == nil || err.Error() != "the completed combined migration backup could not be confirmed" {
		t.Fatal("expected refusal without disclosing evidence")
	}
}

func TestCheckCombinedReadOnly(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	must(t, f.aud.Append(f.ctx, audit.Event{Actor: "system", Action: "fixture.before"}))
	opt := completedCombined(t, f)
	tx := combinedReadTx(t, f.dbPath)
	must(t, VerifyCurrentSchema(f.ctx, tx))
	before, err := f.aud.Head(f.ctx)
	must(t, err)
	files := setFiles(t, opt.Out)
	for range 2 {
		must(t, CheckCombined(f.ctx, tx, opt))
	}
	after, err := f.aud.Head(f.ctx)
	must(t, err)
	var readOnly, changes int
	must(t, tx.QueryRowContext(f.ctx, `PRAGMA query_only`).Scan(&readOnly))
	must(t, tx.QueryRowContext(f.ctx, `SELECT total_changes()`).Scan(&changes))
	if readOnly != 1 || changes != 0 || before != after || !maps.Equal(files, setFiles(t, opt.Out)) {
		t.Fatal("check changed the transaction, source or publication")
	}
	// Model a stale caller snapshot without switching transactions behind its
	// back. A fresh transaction must see and reject the additional event.
	must(t, f.aud.Append(f.ctx, audit.Event{Actor: "system", Action: "fixture.after"}))
	must(t, CheckCombined(f.ctx, tx, opt))
	must(t, tx.Rollback())
	rejectCheckCombined(t, tx, opt)
	rejectCheckCombined(t, combinedReadTx(t, f.dbPath), opt)
}

func TestCheckCombinedRequiresIndependentEvidence(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt := completedCombined(t, f)
	rejectCheckCombined(t, nil, opt)
	writable, err := f.db.SQL().BeginTx(f.ctx, nil)
	must(t, err)
	rejectCheckCombined(t, writable, opt)
	must(t, writable.Rollback())
	tx := combinedReadTx(t, f.dbPath)
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := CheckCombined(ctx, tx, opt); !errors.Is(err, context.Canceled) {
		t.Fatal("lost cancellation")
	}
	before := setFiles(t, opt.Out)
	for name, change := range map[string]func(*CheckCombinedOptions){
		"instance":   func(o *CheckCombinedOptions) { o.InstanceID = store.NewID("inst") },
		"version":    func(o *CheckCombinedOptions) { o.ServerVersion = "other" },
		"no version": func(o *CheckCombinedOptions) { o.ServerVersion = "" },
		"no head":    func(o *CheckCombinedOptions) { o.ChainHead = audit.Head{} },
		"other anchor": func(o *CheckCombinedOptions) {
			o.ChainHead.Hash = digest([]byte("other"))
			o.Record.ChainHead = o.ChainHead
		},
		"wrong count":     func(o *CheckCombinedOptions) { o.ChainHead.Rows++; o.Record.ChainHead = o.ChainHead },
		"relative":        func(o *CheckCombinedOptions) { o.Out = "." },
		"missing":         func(o *CheckCombinedOptions) { o.Out = filepath.Join(o.Out, "missing") },
		"no record":       func(o *CheckCombinedOptions) { o.Record = Record{} },
		"record head":     func(o *CheckCombinedOptions) { o.Record.ChainHead.Seq++ },
		"name":            func(o *CheckCombinedOptions) { o.Record.Name = "../" + o.Record.Name },
		"size":            func(o *CheckCombinedOptions) { o.Record.SizeBytes++ },
		"time":            func(o *CheckCombinedOptions) { o.Record.CreatedAt = o.Record.CreatedAt.Add(time.Nanosecond) },
		"unauthenticated": func(o *CheckCombinedOptions) { o.Record.Authenticated = false },
		"no digest":       func(o *CheckCombinedOptions) { o.ArchiveSHA256 = "" },
		"wrong digest":    func(o *CheckCombinedOptions) { o.ArchiveSHA256 = digest([]byte("other")) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := opt
			change(&bad)
			rejectCheckCombined(t, tx, bad)
		})
	}
	must(t, CheckCombined(f.ctx, tx, opt))
	if !maps.Equal(before, setFiles(t, opt.Out)) {
		t.Fatal("failed checks changed the archive directory")
	}
}

func TestCheckCombinedExactAuditTail(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	// Branch from a synthetic pre-creation snapshot. Each alternative tail is
	// appended normally, never by editing or deleting historical audit rows.
	base := filepath.Join(t.TempDir(), "before.db")
	_, err := f.db.SQL().ExecContext(f.ctx, `VACUUM INTO ?`, base)
	must(t, err)
	raw, err := os.ReadFile(base)
	must(t, err)
	opt := completedCombined(t, f)
	files := setFiles(t, opt.Out)
	foreign := audit.Event{Actor: "system", Action: "fixture.foreign"}
	for name, mutate := range map[string]func([]audit.Event) []audit.Event{
		"exact":          func(e []audit.Event) []audit.Event { return e },
		"missing both":   func(e []audit.Event) []audit.Event { return nil },
		"intent only":    func(e []audit.Event) []audit.Event { return e[:1] },
		"outcome only":   func(e []audit.Event) []audit.Event { return e[1:] },
		"reversed":       func(e []audit.Event) []audit.Event { return []audit.Event{e[1], e[0]} },
		"duplicate":      func(e []audit.Event) []audit.Event { return []audit.Event{e[0], e[0]} },
		"before":         func(e []audit.Event) []audit.Event { return append([]audit.Event{foreign}, e...) },
		"between":        func(e []audit.Event) []audit.Event { return []audit.Event{e[0], foreign, e[1]} },
		"after":          func(e []audit.Event) []audit.Event { return append(e, foreign) },
		"extra matching": func(e []audit.Event) []audit.Event { return append(e, e[1]) },
		"actor":          func(e []audit.Event) []audit.Event { e[0].Actor = "system"; return e },
		"action":         func(e []audit.Event) []audit.Event { e[1].Action = createdAction; return e },
		"object":         func(e []audit.Event) []audit.Event { e[1].ObjectType = "system"; return e },
		"instance":       func(e []audit.Event) []audit.Event { e[0].ObjectID = store.NewID("inst"); return e },
		"outcome":        func(e []audit.Event) []audit.Event { e[1].Outcome = audit.OutcomeFailed; return e },
		"digest":         func(e []audit.Event) []audit.Event { e[0].Detail["archive_sha256"] = digest(nil); return e },
		"version":        func(e []audit.Event) []audit.Event { e[1].Detail["server_version"] = "other"; return e },
		"name":           func(e []audit.Event) []audit.Event { e[1].Detail["name"] = "other"; return e },
		"size":           func(e []audit.Event) []audit.Event { e[0].Detail["size_bytes"] = opt.Record.SizeBytes + 1; return e },
		"created": func(e []audit.Event) []audit.Event {
			e[1].Detail["created_at"] = opt.Record.CreatedAt.Add(time.Nanosecond)
			return e
		},
		"authentication": func(e []audit.Event) []audit.Event { e[0].Detail["authenticated"] = 1; return e },
		"head hash":      func(e []audit.Event) []audit.Event { e[1].Detail["head_hash"] = digest(nil); return e },
		"head seq":       func(e []audit.Event) []audit.Event { e[0].Detail["head_seq"] = opt.ChainHead.Seq + 1; return e },
		"head rows":      func(e []audit.Event) []audit.Event { delete(e[1].Detail, "head_rows"); return e },
		"extra":          func(e []audit.Event) []audit.Event { e[0].Detail["other"] = true; return e },
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "source.db")
			must(t, os.WriteFile(path, raw, 0600))
			db, err := store.OpenExisting(t.Context(), path)
			must(t, err)
			writer := audit.New(db, f.clk)
			for _, event := range mutate([]audit.Event{opt.event(combinedIntent), opt.event(combinedCreated)}) {
				must(t, writer.Append(t.Context(), event))
			}
			must(t, db.Close())
			tx := combinedReadTx(t, path)
			must(t, audit.CheckSnapshot(t.Context(), tx, opt.ChainHead.Seq, opt.ChainHead.Hash))
			if name == "exact" {
				must(t, CheckCombined(t.Context(), tx, opt))
			} else {
				rejectCheckCombined(t, tx, opt)
			}
		})
	}
	if !maps.Equal(files, setFiles(t, opt.Out)) {
		t.Fatal("audit checks touched the archive")
	}
}

func TestCheckCombinedRejectsSourceDrift(t *testing.T) {
	limitBackup(t)
	for _, mode := range []string{"role", "quarantine"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t, "")
			defer f.vault.Zero()
			opt := completedCombined(t, f)
			before, err := f.aud.Head(f.ctx)
			must(t, err)
			if mode == "role" {
				must(t, store.SetDatabaseRole(f.ctx, f.db.SQL(), store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}))
			} else {
				_, err := store.RaiseAlert(f.ctx, f.db.SQL(), "system", restoreID, ConditionRestored, "synthetic restore", f.clk.Now())
				must(t, err)
			}
			rejectCheckCombined(t, combinedReadTx(t, f.dbPath), opt)
			after, err := f.aud.Head(f.ctx)
			must(t, err)
			if before != after {
				t.Fatal("expected unchanged backup evidence")
			}
		})
	}
}

func TestCheckCombinedRequiresUnchangedArchive(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt := completedCombined(t, f)
	tx := combinedReadTx(t, f.dbPath)
	path := filepath.Join(opt.Out, opt.Record.Name)
	raw, err := os.ReadFile(path)
	must(t, err)
	must(t, os.Rename(path, path+".aside"))
	for _, mode := range []string{"missing", "truncated", "changed trailer"} {
		switch mode {
		case "truncated":
			must(t, os.WriteFile(path, raw[:len(raw)-1], 0600))
		case "changed trailer":
			raw[len(raw)-1] ^= 1
			must(t, os.WriteFile(path, raw, 0600))
		}
		before := setFiles(t, opt.Out)
		rejectCheckCombined(t, tx, opt)
		if !maps.Equal(before, setFiles(t, opt.Out)) {
			t.Fatal("changed an unconfirmed publication")
		}
	}
}
