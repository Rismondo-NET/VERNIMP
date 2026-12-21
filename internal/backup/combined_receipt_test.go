package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func receiptAttempt(t *testing.T, f fixture) (CombinedReceiptOptions, Record, string) {
	t.Helper()
	admin := store.NewID("usr")
	must(t, store.CreateUser(f.ctx, f.db.SQL(), store.User{ID: admin, Username: "fixture", Role: "admin", Created: f.clk.Now()}))
	create := migrationOptions(t, f)
	opt := CombinedReceiptOptions{Out: create.Out, Installation: f.vault, Clock: f.clk,
		Expected: CombinedReceiptBinding{AttemptID: store.NewID("split"), InstanceID: f.id, ServerVersion: create.ServerVersion,
			ChainHead: create.ChainHead, TenantID: store.NewID("tenant"), TenantName: "Synthetic tenant", AdminID: admin}}
	r, sum, err := CreateCombined(f.ctx, create)
	must(t, err)
	return opt, r, sum
}

// receiptCases publishes once per table. Freeze the source *after* both audit
// events, not the earlier database inside the archive. Each case gets its own
// files, reader, clock and vault; only the original creation evidence is reused.
func receiptCases(t *testing.T) func(*testing.T) (*sql.Tx, CombinedReceiptOptions, Record, string) {
	t.Helper()
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, r, sum := receiptAttempt(t, f)
	snapshot := filepath.Join(t.TempDir(), "published.db")
	_, err := f.db.SQL().ExecContext(f.ctx, `VACUUM INTO ?`, snapshot)
	must(t, err)
	must(t, f.db.Close())
	source, err := os.ReadFile(snapshot)
	must(t, err)
	archive, err := os.ReadFile(filepath.Join(opt.Out, r.Name))
	must(t, err)
	if digest(archive) != sum {
		t.Fatal("publication changed before fixture copy")
	}
	now, keyPath, expected := f.clk.Now(), f.keyPath, opt.Expected
	return func(t *testing.T) (*sql.Tx, CombinedReceiptOptions, Record, string) {
		t.Helper()
		root := t.TempDir()
		path, out := filepath.Join(root, "source.db"), filepath.Join(root, "migration")
		must(t, os.WriteFile(path, source, 0600))
		must(t, os.Mkdir(out, 0700))
		must(t, os.WriteFile(filepath.Join(out, r.Name), archive, 0600))
		v, err := vault.Load(keyPath, 1)
		must(t, err)
		t.Cleanup(v.Zero)
		local := CombinedReceiptOptions{Out: out, Installation: v, Clock: clock.NewFake(now), Expected: expected}
		return combinedReadTx(t, path), local, r, sum
	}
}

func refuseReceipt(t *testing.T, err error) {
	t.Helper()
	if err != errCombinedReceipt {
		t.Fatal("expected a fixed receipt refusal")
	}
}

func TestCombinedReceiptRestart(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, r, sum := receiptAttempt(t, f)
	tx := combinedReadTx(t, f.dbPath)
	before, err := f.aud.Head(f.ctx)
	must(t, err)
	files := setFiles(t, opt.Out)
	refuseReceipt(t, CheckCombinedReceipt(f.ctx, tx, opt))
	must(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
	file := filepath.Join(opt.Out, combinedReceiptFile)
	st, err := os.Lstat(file)
	must(t, err)
	body, err := opt.read(file, combinedReceiptPurpose, nil)
	must(t, err)
	var saved combinedReceipt
	must(t, json.Unmarshal(body, &saved))
	encodedPath, err := json.Marshal(opt.Out)
	must(t, err)
	if saved.Binding != opt.Expected || saved.Record != r || saved.ArchiveSHA256 != sum || bytes.Contains(body, encodedPath) {
		t.Fatal("lost binding or creation evidence")
	}
	must(t, tx.Rollback())
	// Restart with a new source view. No Record or digest is passed on check.
	tx = combinedReadTx(t, f.dbPath)
	must(t, CheckCombinedReceipt(f.ctx, tx, opt))
	must(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
	if got, err := os.Lstat(file); err != nil || !os.SameFile(st, got) {
		t.Fatal("replaced a completed receipt")
	}
	after := setFiles(t, opt.Out)
	delete(after, file)
	head, err := f.aud.Head(f.ctx)
	must(t, err)
	var changes int
	must(t, tx.QueryRowContext(f.ctx, `SELECT total_changes()`).Scan(&changes))
	if changes != 0 || before != head || !maps.Equal(files, after) {
		t.Fatal("receipt modified the source or archive, or left staging data")
	}
	must(t, tx.Rollback())
	must(t, f.aud.Append(f.ctx, audit.Event{Actor: "system", Action: "fixture.later"}))
	fresh := combinedReadTx(t, f.dbPath)
	kept := setFiles(t, opt.Out)
	refuseReceipt(t, CheckCombinedReceipt(f.ctx, fresh, opt))
	refuseReceipt(t, RecordCombinedReceipt(f.ctx, fresh, opt, r, sum))
	if !maps.Equal(kept, setFiles(t, opt.Out)) {
		t.Fatal("changed evidence after source drift")
	}
}

func TestCombinedReceiptBindings(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	other := newFixture(t, "")
	defer other.vault.Zero()
	opt, r, sum := receiptAttempt(t, f)
	tx := combinedReadTx(t, f.dbPath)
	must(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
	before := setFiles(t, opt.Out)
	for name, change := range map[string]func(*CombinedReceiptOptions){
		"attempt":       func(o *CombinedReceiptOptions) { o.Expected.AttemptID = store.NewID("split") },
		"instance":      func(o *CombinedReceiptOptions) { o.Expected.InstanceID = other.id },
		"version":       func(o *CombinedReceiptOptions) { o.Expected.ServerVersion = "0.1.36" },
		"head":          func(o *CombinedReceiptOptions) { o.Expected.ChainHead.Hash = digest(nil) },
		"rows":          func(o *CombinedReceiptOptions) { o.Expected.ChainHead.Rows++ },
		"tenant":        func(o *CombinedReceiptOptions) { o.Expected.TenantID = store.NewID("tenant") },
		"name":          func(o *CombinedReceiptOptions) { o.Expected.TenantName += " other" },
		"administrator": func(o *CombinedReceiptOptions) { o.Expected.AdminID = store.NewID("usr") },
		"wrong vault":   func(o *CombinedReceiptOptions) { o.Installation = other.vault },
		"no vault":      func(o *CombinedReceiptOptions) { o.Installation = nil },
		"no clock":      func(o *CombinedReceiptOptions) { o.Clock = nil },
	} {
		t.Run(name, func(t *testing.T) {
			bad := opt
			change(&bad)
			refuseReceipt(t, CheckCombinedReceipt(t.Context(), tx, bad))
			refuseReceipt(t, RecordCombinedReceipt(t.Context(), tx, bad, r, sum))
		})
	}
	refuseReceipt(t, RecordCombinedReceipt(f.ctx, tx, opt, r, digest(nil)))
	if !maps.Equal(before, setFiles(t, opt.Out)) {
		t.Fatal("conflicting attempt modified the publication")
	}
	moved := opt
	moved.Out = filepath.Join(t.TempDir(), "moved")
	must(t, os.Rename(opt.Out, moved.Out))
	refuseReceipt(t, CheckCombinedReceipt(f.ctx, tx, moved))
}

func TestCombinedReceiptRefusesUnprovenCreation(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, r, sum := receiptAttempt(t, f)
	before := setFiles(t, opt.Out)
	tx := combinedReadTx(t, f.dbPath)
	refuseReceipt(t, RecordCombinedReceipt(f.ctx, nil, opt, r, sum))
	writable, err := f.db.SQL().BeginTx(f.ctx, nil)
	must(t, err)
	refuseReceipt(t, RecordCombinedReceipt(f.ctx, writable, opt, r, sum))
	must(t, writable.Rollback())
	for _, change := range []func(*CombinedReceiptBinding){
		func(b *CombinedReceiptBinding) { b.AttemptID = "" },
		func(b *CombinedReceiptBinding) { b.AttemptID = "../" + b.AttemptID },
		func(b *CombinedReceiptBinding) { b.TenantID = b.InstanceID },
		func(b *CombinedReceiptBinding) { b.TenantName = " " },
		func(b *CombinedReceiptBinding) { b.AdminID = "system" },
		func(b *CombinedReceiptBinding) { b.ServerVersion = "other" },
		func(b *CombinedReceiptBinding) { b.ChainHead.Hash = digest(nil) },
		func(b *CombinedReceiptBinding) { b.TenantName = strings.Repeat("t", maxCombinedReceipt) },
	} {
		bad := opt
		change(&bad.Expected)
		refuseReceipt(t, RecordCombinedReceipt(f.ctx, tx, bad, r, sum))
	}
	refuseReceipt(t, RecordCombinedReceipt(f.ctx, tx, opt, Record{}, sum))
	refuseReceipt(t, RecordCombinedReceipt(f.ctx, tx, opt, r, digest(nil)))
	// The archive and source pass CheckCombined. Rehearsal still has to
	// authenticate the archive with the actual installation vault.
	other := newFixture(t, "")
	defer other.vault.Zero()
	bad := opt
	bad.Installation = other.vault
	refuseReceipt(t, RecordCombinedReceipt(f.ctx, tx, bad, r, sum))
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	if !errors.Is(RecordCombinedReceipt(cancelled, tx, opt, r, sum), context.Canceled) || !errors.Is(CheckCombinedReceipt(cancelled, tx, opt), context.Canceled) {
		t.Fatal("lost cancellation")
	}
	if !maps.Equal(before, setFiles(t, opt.Out)) {
		t.Fatal("failed proof left completed or temporary evidence")
	}
}

func TestCombinedReceiptRejectsSubstitution(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt, r, sum := receiptAttempt(t, f)
	tx := combinedReadTx(t, f.dbPath)
	must(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
	path := filepath.Join(opt.Out, combinedReceiptFile)
	good, err := os.ReadFile(path)
	must(t, err)
	body := good[:len(good)-sha256.Size]
	sign := func(b []byte, purpose string) []byte {
		tag, err := f.vault.MAC(purpose, b)
		must(t, err)
		return append(bytes.Clone(b), tag...)
	}
	changed := func(edit func(*combinedReceipt)) []byte {
		var saved combinedReceipt
		must(t, json.Unmarshal(body, &saved))
		edit(&saved)
		b, err := json.Marshal(saved)
		must(t, err)
		return sign(b, combinedReceiptPurpose)
	}
	badTag := bytes.Clone(good)
	badTag[len(badTag)-1] ^= 1
	for name, raw := range map[string][]byte{
		"tag": badTag, "oversize": make([]byte, maxCombinedReceipt+1), "truncated": good[:len(good)-1],
		"draft": sign(body, combinedDraftPurpose), "foreign purpose": sign(body, setDomain),
		"unknown":     sign(append([]byte(`{"other":true,`), body[1:]...), combinedReceiptPurpose),
		"duplicate":   sign(append([]byte(`{"KeyVersion":1,`), body[1:]...), combinedReceiptPurpose),
		"trailing":    sign(append(bytes.Clone(body), ' '), combinedReceiptPurpose),
		"format":      changed(func(v *combinedReceipt) { v.Format = "other" }),
		"key version": changed(func(v *combinedReceipt) { v.KeyVersion++ }),
		"admin":       changed(func(v *combinedReceipt) { v.Binding.AdminID = store.NewID("usr") }),
		"record":      changed(func(v *combinedReceipt) { v.Record.SizeBytes++ }),
		"digest":      changed(func(v *combinedReceipt) { v.ArchiveSHA256 = digest(nil) }),
	} {
		t.Run(name, func(t *testing.T) {
			must(t, os.WriteFile(path, raw, 0600))
			refuseReceipt(t, CheckCombinedReceipt(t.Context(), tx, opt))
			refuseReceipt(t, RecordCombinedReceipt(t.Context(), tx, opt, r, sum))
			kept, err := os.ReadFile(path)
			must(t, err)
			if !bytes.Equal(raw, kept) {
				t.Fatal("overwrote disputed evidence")
			}
		})
	}
	must(t, os.WriteFile(path, good, 0600))
	archive := filepath.Join(opt.Out, r.Name)
	must(t, os.Rename(archive, archive+".away"))
	refuseReceipt(t, CheckCombinedReceipt(f.ctx, tx, opt))
	refuseReceipt(t, RecordCombinedReceipt(f.ctx, tx, opt, r, sum))
}

// The existing isolated restore reads the injected clock. Intervene there,
// after the draft was read but before a completion MAC may be published.
type combinedReceiptClock struct {
	clock.Clock
	once func()
}

func (c *combinedReceiptClock) Now() time.Time {
	if run := c.once; run != nil {
		c.once = nil
		run()
	}
	return c.Clock.Now()
}

func TestCombinedReceiptPublicationBoundaries(t *testing.T) {
	limitBackup(t)
	newCase := receiptCases(t)
	for _, mode := range []string{"draft changed", "archive changed", "collision", "cancel", "restart rehearsal"} {
		t.Run(mode, func(t *testing.T) {
			tx, opt, r, sum := newCase(t)
			final := filepath.Join(opt.Out, combinedReceiptFile)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "restart rehearsal" {
				must(t, RecordCombinedReceipt(ctx, tx, opt, r, sum))
			}
			files := setFiles(t, opt.Out)
			hook := &combinedReceiptClock{Clock: opt.Clock, once: func() {
				switch mode {
				case "draft changed":
					matches, err := filepath.Glob(filepath.Join(opt.Out, ".combined-receipt-*", "draft"))
					must(t, err)
					if len(matches) != 1 {
						t.Fatal("expected one pending receipt")
					}
					must(t, os.WriteFile(matches[0], []byte("changed"), 0600))
				case "archive changed":
					archive := filepath.Join(opt.Out, r.Name)
					raw, err := os.ReadFile(archive)
					must(t, err)
					raw[len(raw)-1] ^= 1
					must(t, os.WriteFile(archive, raw, 0600))
					files[archive] = digest(raw)
				case "collision":
					must(t, os.WriteFile(final, []byte("preserve"), 0600))
					files[final] = digest([]byte("preserve"))
				default:
					cancel()
				}
			}}
			opt.Clock = hook
			var err error
			if mode == "restart rehearsal" {
				err = CheckCombinedReceipt(ctx, tx, opt)
			} else {
				err = RecordCombinedReceipt(ctx, tx, opt, r, sum)
			}
			if mode == "cancel" || mode == "restart rehearsal" {
				if !errors.Is(err, context.Canceled) {
					t.Fatal("lost rehearsal cancellation")
				}
			} else {
				refuseReceipt(t, err)
			}
			if hook.once != nil || !maps.Equal(files, setFiles(t, opt.Out)) {
				t.Fatal("skipped rehearsal, overwrote a collision or left a receipt")
			}
		})
	}
}
