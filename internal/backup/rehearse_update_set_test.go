package backup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func refuseRehearsal(t *testing.T, opt OpenUpdateSetOptions) {
	t.Helper()
	err := RehearseUpdateSet(t.Context(), opt)
	if err == nil {
		t.Fatal("incomplete rehearsal accepted")
	}
	if err.Error() != "the offline update restore rehearsal did not complete" {
		t.Fatal("unexpected public rehearsal error")
	}
}

func TestRehearseUpdateSetIsolated(t *testing.T) {
	// Confine the temporary directories and check cleanup on both paths.
	l, opt := openLab(t)
	for _, f := range []fixture{l.fixture, l.tenants["amber"], l.tenants["blue"]} {
		must(t, f.db.Close())
		for _, path := range []string{f.dbPath, f.keyPath, f.dbPath + ".audit-anchor"} {
			must(t, os.Rename(path, path+".away"))
		}
	}
	ledger := l.tenants["blue"].dbPath + erasure.Suffix
	must(t, os.Rename(ledger, ledger+".away"))
	opt.From = filepath.Join(t.TempDir(), "moved")
	must(t, os.Rename(l.out, opt.From))
	before := setFiles(t, opt.From)
	work := t.TempDir()
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, work)
	}
	check := func() {
		t.Helper()
		if !reflect.DeepEqual(before, setFiles(t, opt.From)) {
			t.Fatal("rehearsal modified archive tree")
		}
		entries, err := os.ReadDir(work)
		must(t, err)
		if len(entries) != 0 {
			t.Fatal("rehearsal files survived cleanup")
		}
	}
	l.clk.Advance(time.Hour)
	must(t, RehearseUpdateSet(l.ctx, opt))
	check()
	// A clock before the signed member completion prevents set completion
	// after the tenant copies have already been restored.
	bad := opt
	bad.Clock = clock.NewFake(l.clk.Now().Add(-2 * time.Hour))
	refuseRehearsal(t, bad)
	check()
	for _, m := range opt.Expected.Members {
		if m.Target == "blue" {
			file := filepath.Join(opt.From, m.Directory, m.Record.Name)
			must(t, os.Rename(file, file+".away"))
			refuseRehearsal(t, opt)
			must(t, os.Rename(file+".away", file))
		}
	}
	check()
	must(t, RehearseUpdateSet(l.ctx, opt))
	must(t, OpenUpdateSet(l.ctx, opt))
	check()
}

func TestRehearseUpdateSetRequiresOriginalProof(t *testing.T) {
	limitBackup(t)
	l, opt := openLab(t)
	raw, err := store.LastBackupIntent(l.ctx, l.db.SQL(), opt.Expected.ID, "publish", platformTarget)
	must(t, err)
	if raw == "" || raw != opt.Expected.PlatformPublication {
		t.Fatal("creation did not preserve original platform proof")
	}
	var a preparedArchive
	must(t, json.Unmarshal([]byte(raw), &a))
	a.Tag[0] ^= 1
	broken, err := json.Marshal(a)
	must(t, err)
	other, err := store.LastBackupIntent(l.ctx, l.db.SQL(), opt.Expected.ID, "publish", "blue")
	must(t, err)
	for _, proof := range []string{"", string(broken), other, raw + " ", strings.Repeat("x", maxManifest+1)} {
		bad := opt
		bad.Expected.PlatformPublication = proof
		refuseRehearsal(t, bad)
	}
	ctx, cancel := context.WithCancel(l.ctx)
	cancel()
	if !errors.Is(RehearseUpdateSet(ctx, opt), context.Canceled) {
		t.Fatal("cancellation lost")
	}
	must(t, RehearseUpdateSet(l.ctx, opt))
}

func stageRehearsal(t *testing.T, opt OpenUpdateSetOptions) *updateRehearsal {
	t.Helper()
	r := &updateRehearsal{OpenUpdateSetOptions: opt, root: t.TempDir(), copies: make(map[string]Manifest)}
	reader := updateSetReader{OpenUpdateSetOptions: opt, rehearsal: r}
	must(t, reader.open(t.Context()))
	return r
}

func TestRehearseUpdateSetReconcilesOnlyCopy(t *testing.T) {
	limitBackup(t)
	l, opt := openLab(t)
	original, originalRows := l.latest(t, "complete")
	before := setFiles(t, opt.From)
	r := stageRehearsal(t, opt)
	if len(r.copies) != 3 || r.copies["blue"].InstanceID != l.tenants["blue"].id {
		t.Fatal("not every member was staged")
	}
	read := func(state string) {
		t.Helper()
		db, err := store.OpenSnapshot(l.ctx, r.path(platformTarget))
		must(t, err)
		defer db.Close()
		set, err := store.GetBackupSet(l.ctx, db.SQL(), original.ID)
		must(t, err)
		if set.State != state {
			t.Fatal("incorrect staged set state")
		}
		proof, err := store.LastBackupIntent(l.ctx, db.SQL(), set.ID, "publish", platformTarget)
		if state == "pending" {
			if !errors.Is(err, store.ErrNotFound) {
				t.Fatal("unexpected self-publication in pending copy")
			}
			return
		}
		must(t, err)
		rows, err := store.ListBackupSetMembers(l.ctx, db.SQL(), set.ID)
		must(t, err)
		if proof != opt.Expected.PlatformPublication || !reflect.DeepEqual(rows, originalRows) || !set.Finished.Equal(l.clk.Now()) {
			t.Fatal("reconciled copy does not match publication evidence")
		}
		var count int
		must(t, db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='update.backup_set_reconciled' AND json_extract(detail,'$.setId')=?`, set.ID).Scan(&count))
		if count != 1 {
			t.Fatal("missing reconciliation evidence")
		}
	}
	read("pending")
	// Fail before any writable opening if the staged cell files were swapped.
	amber, blue := r.path("amber"), r.path("blue")
	must(t, os.Rename(amber, amber+".held"))
	must(t, os.Rename(blue, amber))
	must(t, os.Rename(amber+".held", blue))
	if err := r.restore(l.ctx); err == nil {
		t.Fatal("swapped staged cells accepted")
	}
	read("pending")
	must(t, os.Rename(blue, amber+".held"))
	must(t, os.Rename(amber, blue))
	must(t, os.Rename(amber+".held", amber))
	l.clk.Advance(time.Hour)
	must(t, r.restore(l.ctx))
	read("complete")
	must(t, r.reopen(l.ctx))
	for _, m := range opt.Expected.Members {
		db, err := store.OpenSnapshot(l.ctx, r.path(m.Target))
		must(t, err)
		var n int
		must(t, db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='update.rollback_restored' AND seq>?`, m.Record.ChainHead.Seq).Scan(&n))
		must(t, db.Close())
		if n != 1 {
			t.Fatal("member not restored exactly once")
		}
	}
	after, rows := l.latest(t, "complete")
	if after != original || !reflect.DeepEqual(rows, originalRows) || !reflect.DeepEqual(before, setFiles(t, opt.From)) {
		t.Fatal("original set changed")
	}
	// Reopening must check the suspended cell, not just the platform.
	ledger := r.path("blue") + erasure.Suffix
	must(t, os.Rename(ledger, ledger+".away"))
	if err := r.reopen(l.ctx); err == nil {
		t.Fatal("lost staged deletion history accepted")
	}
	must(t, os.Rename(ledger+".away", ledger))
	// Even an empty history must be present as archived; a missing file
	// normally means an empty history to the general erasure reader.
	empty := r.path("amber") + erasure.Suffix
	must(t, os.Rename(empty, empty+".away"))
	if err := r.reopen(l.ctx); err == nil {
		t.Fatal("missing empty ledger accepted")
	}
	must(t, os.Rename(empty+".away", empty))
	anchor := r.path(platformTarget) + ".audit-anchor"
	b, err := os.ReadFile(anchor)
	must(t, err)
	must(t, os.WriteFile(anchor, append(b, 'x'), 0600))
	if err := r.reopen(l.ctx); err == nil {
		t.Fatal("partial anchor tail accepted")
	}
	must(t, os.WriteFile(anchor, b, 0600))
	must(t, r.reopen(l.ctx))
}

func TestRehearseUpdateSetFailedCompletionIsAtomic(t *testing.T) {
	limitBackup(t)
	l, opt := openLab(t)
	r := stageRehearsal(t, opt)
	r.Clock = clock.NewFake(l.clk.Now().Add(-time.Hour))
	if err := r.restore(l.ctx); err == nil {
		t.Fatal("completion before member finish accepted")
	}
	db, err := store.OpenSnapshot(l.ctx, r.path(platformTarget))
	must(t, err)
	defer db.Close()
	if _, err := store.LastBackupIntent(l.ctx, db.SQL(), opt.Expected.ID, "publish", platformTarget); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("publication intent escaped transaction rollback")
	}
	rows, err := store.ListBackupSetMembers(l.ctx, db.SQL(), opt.Expected.ID)
	must(t, err)
	for _, m := range rows {
		if m.Target == platformTarget && m.State != "pending" {
			t.Fatal("self member escaped transaction rollback")
		}
	}
	must(t, RehearseUpdateSet(l.ctx, opt))
}
