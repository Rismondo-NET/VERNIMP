package backup

import (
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

func combinedEvidence(t *testing.T, f fixture) RehearseCombinedOptions {
	t.Helper()
	// Pin the head before Create adds the publication event. No manifest
	// fields are used to choose the expected identity or boundary.
	head, err := f.aud.Head(f.ctx)
	must(t, err)
	rec, path, _ := f.make(t, 0)
	if !rec.Authenticated || rec.ChainHead != head {
		t.Fatal("unexpected creation evidence")
	}
	hash, err := fileDigest(f.ctx, path)
	must(t, err)
	return RehearseCombinedOptions{From: path, InstanceID: f.id, ServerVersion: "test", ArchiveSHA256: hash,
		ChainHead: head, Installation: f.vault, Clock: f.clk}
}

func refuseCombined(t *testing.T, opt RehearseCombinedOptions) {
	t.Helper()
	err := RehearseCombined(t.Context(), opt)
	if err == nil || err.Error() != "the isolated combined restore rehearsal did not complete" {
		t.Fatal("accepted an unproven archive or returned a non-public diagnostic")
	}
}

func TestRehearseCombinedOffline(t *testing.T) {
	// Confine staging for both success and failure; no parallel environment changes.
	f := newFixture(t, "")
	defer f.vault.Zero()
	key, _ := fixtureKey(t, f)
	destroy(t, f, &keystore.Keystore{Vault: f.vault, Clock: f.clk}, key)
	opt := combinedEvidence(t, f)
	later, err := f.aud.Head(f.ctx)
	must(t, err)
	must(t, f.db.Close())
	for _, path := range []string{f.dbPath, f.keyPath, f.dbPath + ".audit-anchor", f.dbPath + erasure.Suffix} {
		must(t, os.Rename(path, path+".away"))
	}
	moved := filepath.Join(t.TempDir(), "saved.vbackup")
	must(t, os.Rename(opt.From, moved))
	opt.From = moved
	before := setFiles(t, filepath.Dir(f.dbPath))
	archives := setFiles(t, filepath.Dir(moved))
	work := t.TempDir()
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(name, work)
	}
	check := func() {
		t.Helper()
		entries, err := os.ReadDir(work)
		must(t, err)
		if len(entries) != 0 || !maps.Equal(before, setFiles(t, filepath.Dir(f.dbPath))) || !maps.Equal(archives, setFiles(t, filepath.Dir(moved))) {
			t.Fatal("staging survived or input files changed")
		}
	}
	f.clk.Advance(time.Hour)
	must(t, RehearseCombined(f.ctx, opt))
	check()
	wrong := opt
	wrong.ChainHead = later
	refuseCombined(t, wrong)
	check()
	must(t, RehearseCombined(f.ctx, opt))
	check()
}

func TestRehearseCombinedRequiresIndependentEvidence(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	other := newFixture(t, "")
	defer other.vault.Zero()
	opt := combinedEvidence(t, f)
	before := setFiles(t, f.out)
	live, err := f.aud.Head(f.ctx)
	must(t, err)
	for name, change := range map[string]func(*RehearseCombinedOptions){
		"no instance":     func(o *RehearseCombinedOptions) { o.InstanceID = "" },
		"wrong instance":  func(o *RehearseCombinedOptions) { o.InstanceID = other.id },
		"no version":      func(o *RehearseCombinedOptions) { o.ServerVersion = "" },
		"wrong version":   func(o *RehearseCombinedOptions) { o.ServerVersion = "another" },
		"no digest":       func(o *RehearseCombinedOptions) { o.ArchiveSHA256 = "" },
		"wrong digest":    func(o *RehearseCombinedOptions) { o.ArchiveSHA256 = digest([]byte("different")) },
		"short digest":    func(o *RehearseCombinedOptions) { o.ArchiveSHA256 = o.ArchiveSHA256[:63] },
		"no head":         func(o *RehearseCombinedOptions) { o.ChainHead = audit.Head{} },
		"missing hash":    func(o *RehearseCombinedOptions) { o.ChainHead.Hash = "" },
		"wrong hash":      func(o *RehearseCombinedOptions) { o.ChainHead.Hash = digest([]byte("another head")) },
		"wrong rows":      func(o *RehearseCombinedOptions) { o.ChainHead.Rows++ },
		"wrong sequence":  func(o *RehearseCombinedOptions) { o.ChainHead.Seq++; o.ChainHead.Rows++ },
		"no key":          func(o *RehearseCombinedOptions) { o.Installation = nil },
		"wrong key":       func(o *RehearseCombinedOptions) { o.Installation = other.vault },
		"no clock":        func(o *RehearseCombinedOptions) { o.Clock = nil },
		"no path":         func(o *RehearseCombinedOptions) { o.From = "" },
		"relative":        func(o *RehearseCombinedOptions) { o.From = filepath.Base(o.From) },
		"directory":       func(o *RehearseCombinedOptions) { o.From = f.out },
		"missing archive": func(o *RehearseCombinedOptions) { o.From = filepath.Join(f.out, "absent") },
	} {
		t.Run(name, func(t *testing.T) {
			bad := opt
			change(&bad)
			refuseCombined(t, bad)
		})
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if !errors.Is(RehearseCombined(ctx, opt), context.Canceled) {
		t.Fatal("cancellation lost")
	}
	must(t, RehearseCombined(f.ctx, opt))
	after, err := f.aud.Head(f.ctx)
	must(t, err)
	held, err := Quarantined(f.ctx, f.db.SQL())
	must(t, err)
	if held || after != live || !maps.Equal(before, setFiles(t, f.out)) {
		t.Fatal("rehearsal changed the source or archive")
	}
}

func TestRehearseCombinedAuthenticatedBoundaries(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt := combinedEvidence(t, f)
	snapshot := filepath.Join(t.TempDir(), databaseName)
	m, files, err := unpack(f.ctx, opt.From, snapshot, f.vault, false)
	must(t, err)
	candidate := func(raw []byte) RehearseCombinedOptions {
		t.Helper()
		o := opt
		o.From = filepath.Join(t.TempDir(), "candidate.vbackup")
		must(t, os.WriteFile(o.From, raw, 0600))
		o.ArchiveSHA256 = digest(raw)
		return o
	}
	// Even a second authentic archive with the exact same database, head,
	// version and instance cannot stand in for the pinned byte stream.
	later := m
	later.CreatedAt = later.CreatedAt.Add(time.Second)
	o := candidate(writeTestArchive(t, f, later, snapshot, files, f.vault))
	must(t, RehearseCombined(f.ctx, o))
	o.ArchiveSHA256 = opt.ArchiveSHA256
	refuseCombined(t, o)
	for _, format := range []int{legacyFormat, preLedgerFormat} {
		old := m
		old.FormatVersion = format
		old.SHA256 = maps.Clone(m.SHA256)
		delete(old.SHA256, erasureName)
		refuseCombined(t, candidate(writeTestArchive(t, f, old, snapshot, files, f.vault)))
	}
	// A matching external digest is not a substitute for authentication.
	raw, err := os.ReadFile(opt.From)
	must(t, err)
	raw[len(raw)-1] ^= 1
	refuseCombined(t, candidate(raw))
	refuseCombined(t, candidate(raw[:len(raw)/2]))
	for _, side := range []string{anchorName, erasureName} {
		bad := m
		bad.SHA256 = maps.Clone(m.SHA256)
		changed := *files
		data := []byte("unrelated\n")
		if side == anchorName {
			changed.anchor = data
		} else {
			changed.ledger = data
		}
		bad.SHA256[side] = digest(data)
		refuseCombined(t, candidate(writeTestArchive(t, f, bad, snapshot, &changed, f.vault)))
	}
	// A valid MAC and matching external head cannot replace a Combined role.
	for _, role := range []store.DatabaseRole{{Role: "platform", Preparing: true}, {Role: "tenant", TenantID: store.NewID("tenant"), PlatformInstanceID: store.NewID("inst")}} {
		path := filepath.Join(t.TempDir(), databaseName)
		must(t, copySnapshot(f.ctx, snapshot, path, m.SHA256[databaseName]))
		db, err := store.OpenExisting(f.ctx, path)
		must(t, err)
		must(t, store.SetDatabaseRole(f.ctx, db.SQL(), store.DatabaseRole{Role: "combined"}, role))
		must(t, db.Close())
		changed := m
		changed.SHA256 = maps.Clone(m.SHA256)
		changed.SHA256[databaseName], err = fileDigest(f.ctx, path)
		must(t, err)
		refuseCombined(t, candidate(writeTestArchive(t, f, changed, path, files, f.vault)))
	}
}

func TestRehearseCombinedRequiresUsableSource(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	other := newFixture(t, "")
	defer other.vault.Zero()
	opt := combinedEvidence(t, f)
	snapshot := filepath.Join(t.TempDir(), databaseName)
	m, files, err := unpack(f.ctx, opt.From, snapshot, f.vault, false)
	must(t, err)
	// Authenticate the same snapshot with a different test installation's
	// vault. The archive checks pass, but its sealed rows require the first.
	opt.Installation = other.vault
	opt.From = filepath.Join(t.TempDir(), "different.vbackup")
	raw := writeTestArchive(t, f, m, snapshot, files, other.vault)
	must(t, os.WriteFile(opt.From, raw, 0600))
	opt.ArchiveSHA256 = digest(raw)
	_, _, err = verify(f.ctx, opt.Clock, opt.From, filepath.Join(t.TempDir(), databaseName), other.vault, false)
	must(t, err)
	refuseCombined(t, opt)

	must(t, f.aud.RaiseAlert(f.ctx, f.db.SQL(), "system", restoreID, ConditionRestored, "synthetic restore"))
	refuseCombined(t, combinedEvidence(t, f))
	// An ordinary historical restore may still support this version, but
	// there is no explicit Combined role to prove at this migration gate.
	historical := newFixtureAt(t, "", 52)
	defer historical.vault.Zero()
	refuseCombined(t, combinedEvidence(t, historical))
}

func TestRehearseCombinedChecksRestoredCopy(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	defer f.vault.Zero()
	opt := combinedEvidence(t, f)
	path := filepath.Join(t.TempDir(), databaseName)
	m, files, err := verify(f.ctx, opt.Clock, opt.From, path, opt.Installation, false)
	must(t, err)
	must(t, os.WriteFile(path+".audit-anchor", files.anchor, 0600))
	must(t, os.WriteFile(path+erasure.Suffix, files.ledger, 0600))
	must(t, opt.checkCopy(f.ctx, path, m, false))
	refuse := func() {
		t.Helper()
		if opt.checkCopy(f.ctx, path, m, true) == nil {
			t.Fatal("accepted incomplete restored evidence")
		}
	}
	refuse()
	r := RestoreOptions{Clock: f.clk}
	must(t, markRestore(f.ctx, r, path, m))
	refuse() // no warning yet about deletions after the archived point
	must(t, restoreErasures(f.ctx, r, path, path, f.vault, files.ledger, m.CreatedAt, false))
	must(t, opt.checkCopy(f.ctx, path, m, true))
	wrong := opt
	wrong.ChainHead.Hash = strings.Repeat("0", 64)
	if wrong.checkCopy(f.ctx, path, m, true) == nil {
		t.Fatal("lost the archived audit prefix")
	}
	must(t, os.Rename(path+erasure.Suffix, path+erasure.Suffix+".away"))
	refuse() // even an empty ledger must be physically present
	must(t, os.Rename(path+erasure.Suffix+".away", path+erasure.Suffix))
	must(t, os.WriteFile(path+".audit-anchor", append(files.anchor, 'x'), 0600))
	refuse()
}
