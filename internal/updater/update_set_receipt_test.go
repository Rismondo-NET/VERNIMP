package updater

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func receiptVault(t *testing.T) *vault.Vault {
	t.Helper()
	var raw [vault.KeySize]byte
	defer clear(raw[:])
	_, err := rand.Read(raw[:])
	must(t, err)
	v, err := vault.New(1, raw[:])
	must(t, err)
	t.Cleanup(v.Zero)
	return v
}

// Unlike the legacy per-file fixture these are real roles. No tenant key
// files exist, and the source tree is offline before the receipt is written.
func receiptLab(t *testing.T) (updateSetProof, backup.UpdateSet) {
	t.Helper()
	ctx := t.Context()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	p := updateSetProof{t: transaction{ID: store.NewID("update"), Instance: store.NewID("inst"), Version: "0.1.37", Action: actionBackup},
		dir: t.TempDir(), cells: map[string]updateCellIdentity{}, installation: receiptVault(t), clk: clk}
	source := filepath.Join(t.TempDir(), "original")
	must(t, os.Mkdir(source, 0700))
	member := func(instance string, v *vault.Vault) *store.DB {
		path := filepath.Join(source, instance+".db")
		dbfixture.Seed(t, path)
		db, err := store.Open(ctx, path)
		must(t, err)
		t.Cleanup(func() { _ = db.Close() })
		must(t, (&keystore.Keystore{Vault: v, Clock: clk}).CheckKEK(ctx, db))
		must(t, store.CreateInstance(ctx, db.SQL(), instance, clk.Now()))
		aud := audit.New(db, clk)
		must(t, aud.Append(ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: instance}))
		head, err := aud.Head(ctx)
		must(t, err)
		must(t, os.WriteFile(path+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, clk.Now().Unix()), 0600))
		return db
	}
	platform := member(p.t.Instance, p.installation)
	combined := store.DatabaseRole{Role: "combined"}
	preparing := store.DatabaseRole{Role: "platform", Preparing: true}
	must(t, store.SetDatabaseRole(ctx, platform.SQL(), combined, preparing))
	must(t, store.SetDatabaseRole(ctx, platform.SQL(), preparing, store.DatabaseRole{Role: "platform"}))
	schema, err := store.SchemaVersion(ctx, platform.SQL())
	must(t, err)
	ks := keystore.Keystore{Vault: p.installation, Clock: clk}
	cells := map[string]backup.UpdateCell{}
	for _, generation := range []int{2, 3} {
		id, instance := store.NewID("tenant"), store.NewID("inst")
		must(t, store.CreateTenant(ctx, platform.SQL(), store.Tenant{ID: id, Name: id, Default: generation == 2, Created: clk.Now(), SchemaVersion: schema}))
		must(t, ks.CreateTenantKey(ctx, platform, id))
		v, err := ks.LoadTenantVault(ctx, platform, id)
		must(t, err)
		db := member(instance, v)
		v.Zero()
		must(t, store.SetDatabaseRole(ctx, db.SQL(), combined, store.DatabaseRole{Role: "tenant", TenantID: id, PlatformInstanceID: p.t.Instance}))
		if generation == 3 {
			must(t, store.ChangeTenantState(ctx, platform.SQL(), id, "active", "suspended", clk.Now()))
		}
		must(t, platform.Tx(ctx, func(tx *sql.Tx) error { return store.PublishTenantGeneration(ctx, tx, id, 1, generation, schema) }))
		cells[id] = backup.UpdateCell{DB: db, InstanceID: instance, Generation: generation}
		p.cells[id] = updateCellIdentity{instance: instance, generation: generation}
	}
	set, err := backup.CreateUpdateSet(ctx, backup.UpdateSetOptions{RequestID: p.t.ID, InstanceID: p.t.Instance, ServerVersion: p.t.Version,
		Out: p.dir, Installation: p.installation, Platform: platform, Cells: cells, Clock: clk})
	must(t, err)
	for _, c := range cells {
		must(t, c.DB.Close())
	}
	must(t, platform.Close())
	must(t, os.Rename(source, source+".away"))
	return p, set
}

func receiptFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, rel := range tree(t, dir) {
		if strings.HasSuffix(rel, "/") {
			files[rel] = ""
			continue
		}
		digest, _, err := fileDigest(filepath.Join(dir, rel))
		must(t, err)
		files[rel] = digest
	}
	return files
}

func TestUpdateSetReceiptOffline(t *testing.T) {
	limitRollback(t)
	p, set := receiptLab(t)
	ctx := t.Context()
	before := receiptFiles(t, p.dir)
	must(t, p.record(ctx, set))
	file := filepath.Join(p.dir, updateSetReceiptFile)
	got, err := p.read(file, updateSetReceiptPurpose, nil)
	must(t, err)
	if got.ID != set.ID || got.ManifestSHA256 != set.ManifestSHA256 || got.PlatformPublication == "" ||
		got.PlatformPublication != set.PlatformPublication || !slices.Equal(got.Members, set.Members) {
		t.Fatal("receipt lost original evidence")
	}
	st, err := os.Lstat(file)
	must(t, err)
	must(t, p.record(ctx, set))
	if again, err := os.Lstat(file); err != nil || !os.SameFile(st, again) {
		t.Fatal("receipt replaced on retry")
	}
	set.Members[0].Record.Name = "wrong"
	set.PlatformPublication = "wrong"
	must(t, p.check(ctx))
	if err := p.record(ctx, set); !errors.Is(err, errSetReceipt) {
		t.Fatal("conflicting retry accepted")
	}
	after := receiptFiles(t, p.dir)
	delete(after, updateSetReceiptFile)
	if !maps.Equal(before, after) || slices.Contains(capabilities(), CapabilityDatabaseSets) {
		t.Fatal("changed archives or claimed live support")
	}
	for _, m := range got.Members {
		if m.Generation == 3 {
			archive := filepath.Join(p.dir, m.Directory, m.Record.Name)
			must(t, os.Rename(archive, archive+".away"))
			if !errors.Is(p.check(ctx), errSetArchive) || !errors.Is(p.record(ctx, got), errSetArchive) {
				t.Fatal("missing suspended member accepted")
			}
			must(t, os.Rename(archive+".away", archive))
		}
	}
	must(t, p.check(ctx))
}

func TestUpdateSetReceiptBindings(t *testing.T) {
	limitRollback(t)
	p, set := receiptLab(t)
	ctx := t.Context()
	before := receiptFiles(t, p.dir)
	wrong := p
	wrong.t.ID = store.NewID("update")
	if !errors.Is(wrong.record(ctx, set), errSetArchive) {
		t.Fatal("recorded another request's set")
	}
	wrong = p
	wrong.t.Version = "0.1.38"
	if !errors.Is(wrong.record(ctx, set), errSetArchive) || !maps.Equal(before, receiptFiles(t, p.dir)) {
		t.Fatal("recorded another version's set or left staging files")
	}
	must(t, p.record(ctx, set))
	inspect := p
	inspect.t.Action, inspect.t.Archive = actionInspect, updateSetReceiptFile
	must(t, inspect.check(ctx))
	if !errors.Is(inspect.record(ctx, set), errSetReceipt) {
		t.Fatal("inspection allowed to record")
	}
	other := receiptVault(t)
	var suspended string
	for id, c := range p.cells {
		if c.generation == 3 {
			suspended = id
		}
	}
	for name, change := range map[string]func(*updateSetProof){
		"combined inspect": func(q *updateSetProof) { q.t.Action = actionInspect },
		"legacy restore":   func(q *updateSetProof) { q.t.Action, q.t.Archive = actionRestore, setReceiptFile },
		"unknown action":   func(q *updateSetProof) { q.t.Action = "other" },
		"request":          func(q *updateSetProof) { q.t.ID = store.NewID("update") },
		"installation":     func(q *updateSetProof) { q.t.Instance = store.NewID("inst") },
		"server":           func(q *updateSetProof) { q.t.Version = "0.1.38" },
		"key":              func(q *updateSetProof) { q.installation = other },
		"no key":           func(q *updateSetProof) { q.installation = nil },
		"no clock":         func(q *updateSetProof) { q.clk = nil },
		"missing":          func(q *updateSetProof) { delete(q.cells, suspended) },
		"extra":            func(q *updateSetProof) { q.cells[store.NewID("tenant")] = q.cells[suspended] },
		"tenant": func(q *updateSetProof) {
			q.cells[store.NewID("tenant")] = q.cells[suspended]
			delete(q.cells, suspended)
		},
		"generation": func(q *updateSetProof) { c := q.cells[suspended]; c.generation++; q.cells[suspended] = c },
		"cell": func(q *updateSetProof) {
			c := q.cells[suspended]
			c.instance = store.NewID("inst")
			q.cells[suspended] = c
		},
	} {
		q := p
		q.cells = maps.Clone(p.cells)
		change(&q)
		if !errors.Is(q.check(ctx), errSetReceipt) || !errors.Is(q.record(ctx, set), errSetReceipt) {
			t.Fatalf("accepted other %s", name)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if !errors.Is(p.check(cancelled), context.Canceled) || !errors.Is(p.record(cancelled, set), context.Canceled) {
		t.Fatal("lost cancellation")
	}
	must(t, p.check(ctx))
}

func TestUpdateSetReceiptDraftReadback(t *testing.T) {
	limitRollback(t)
	p, set := receiptLab(t)
	ctx := t.Context()
	before := receiptFiles(t, p.dir)
	for _, target := range []string{"draft", "ready"} {
		seen := false
		stop := onMoves(p.dir, func(path string) error {
			if filepath.Base(path) == target {
				seen = true
				return os.WriteFile(path, []byte("wrong"), 0600)
			}
			return nil
		})
		err := p.record(ctx, set)
		stop()
		if !seen || !errors.Is(err, errSetReceipt) || !maps.Equal(before, receiptFiles(t, p.dir)) {
			t.Fatalf("did not reject changed %s on disk", target)
		}
	}
	for _, proof := range []string{"", set.PlatformPublication[:len(set.PlatformPublication)-1], strings.Repeat("x", maxSetFile)} {
		bad := set
		bad.PlatformPublication = proof
		if p.record(ctx, bad) == nil || !maps.Equal(before, receiptFiles(t, p.dir)) {
			t.Fatal("completed receipt without a valid original self-intent")
		}
	}
	old := p
	old.clk = clock.NewFake(p.clk.Now().Add(-time.Hour))
	if !errors.Is(old.record(ctx, set), errSetArchive) || !maps.Equal(before, receiptFiles(t, p.dir)) {
		t.Fatal("failed rehearsal published a receipt")
	}
	must(t, p.record(ctx, set))
	if !errors.Is(old.check(ctx), errSetArchive) {
		t.Fatal("check did not repeat rehearsal")
	}
}

func TestUpdateSetReceiptRejectsSubstitution(t *testing.T) {
	limitRollback(t)
	p, set := receiptLab(t)
	ctx := t.Context()
	file := filepath.Join(p.dir, updateSetReceiptFile)
	if !errors.Is(p.check(ctx), errSetReceipt) {
		t.Fatal("accepted missing receipt")
	}
	must(t, p.record(ctx, set))
	good, err := os.ReadFile(file)
	must(t, err)
	body := good[:len(good)-sha256.Size]
	sign := func(data []byte, purpose string) []byte {
		tag, err := p.installation.MAC(purpose, data)
		must(t, err)
		return append(bytes.Clone(data), tag...)
	}
	changed := func(edit func(*updateSetReceipt)) []byte {
		var r updateSetReceipt
		must(t, json.Unmarshal(body, &r))
		edit(&r)
		data, err := json.Marshal(r)
		must(t, err)
		return sign(data, updateSetReceiptPurpose)
	}
	manifest, err := os.ReadFile(filepath.Join(p.dir, set.ID+".vset"))
	must(t, err)
	legacy := newSetLab(t)
	old, err := os.ReadFile(filepath.Join(legacy.dir, setReceiptFile))
	must(t, err)
	altered := bytes.Clone(good)
	altered[len(altered)-1] ^= 1
	for name, raw := range map[string][]byte{
		"tag": altered, "truncated": good[:len(good)-1], "oversize": make([]byte, maxSetFile+1),
		"legacy": old, "manifest": manifest, "draft": sign(body, updateSetDraftPurpose), "legacy purpose": sign(body, setReceiptPurpose),
		"extra":          sign(append([]byte(`{"unknown":0,`), body[1:]...), updateSetReceiptPurpose),
		"duplicate":      sign(append([]byte(`{"KeyVersion":1,`), body[1:]...), updateSetReceiptPurpose),
		"trailing":       sign(append(bytes.Clone(body), ' '), updateSetReceiptPurpose),
		"format":         changed(func(r *updateSetReceipt) { r.Format = "other" }),
		"version":        changed(func(r *updateSetReceipt) { r.KeyVersion++ }),
		"self-intent":    changed(func(r *updateSetReceipt) { r.Set.PlatformPublication += " " }),
		"no self-intent": changed(func(r *updateSetReceipt) { r.Set.PlatformPublication = "" }),
		"manifest hash":  changed(func(r *updateSetReceipt) { r.Set.ManifestSHA256 = strings.Repeat("0", 64) }),
		"set":            changed(func(r *updateSetReceipt) { r.Set.ID = "wrong" }),
		"member":         changed(func(r *updateSetReceipt) { r.Set.Members[1] = r.Set.Members[2] }),
		"path":           changed(func(r *updateSetReceipt) { r.Set.Members[1].Directory = ".." }),
		"record":         changed(func(r *updateSetReceipt) { r.Set.Members[1].Record.ChainHead.Seq++ }),
	} {
		must(t, os.WriteFile(file, raw, 0600))
		if p.check(ctx) == nil || p.record(ctx, set) == nil {
			t.Fatalf("accepted %s", name)
		}
		kept, err := os.ReadFile(file)
		must(t, err)
		if !bytes.Equal(kept, raw) {
			t.Fatalf("replaced %s", name)
		}
	}
	must(t, os.WriteFile(file, good, 0600))
	for _, conflict := range []string{setReceiptFile, setPlanFile, "before.vbackup"} {
		path := filepath.Join(p.dir, conflict)
		must(t, os.WriteFile(path, old, 0600))
		if !errors.Is(p.check(ctx), errSetReceipt) || !errors.Is(p.record(ctx, set), errSetReceipt) {
			t.Fatal("mixed transaction layouts accepted")
		}
		must(t, os.Remove(path))
	}
	must(t, os.Rename(file, file+".away"))
	must(t, os.Mkdir(file, 0700))
	if !errors.Is(p.check(ctx), errSetReceipt) || !errors.Is(p.record(ctx, set), errSetReceipt) {
		t.Fatal("non-regular receipt accepted")
	}
}

func TestUpdateSetReceiptDoesNotClobber(t *testing.T) {
	limitRollback(t)
	p, set := receiptLab(t)
	file := filepath.Join(p.dir, updateSetReceiptFile)
	stop := onMoves(p.dir, func(path string) error {
		if filepath.Base(path) == "ready" {
			return os.WriteFile(file, []byte("other"), 0600)
		}
		return nil
	})
	defer stop()
	if !errors.Is(p.record(t.Context(), set), errSetReceipt) {
		t.Fatal("accepted competing receipt")
	}
	kept, err := os.ReadFile(file)
	must(t, err)
	if string(kept) != "other" {
		t.Fatal("overwrote competing receipt")
	}
	if _, err := os.Stat(filepath.Join(p.dir, setReceiptFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("wrote legacy receipt")
	}
}
