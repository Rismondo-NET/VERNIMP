package app

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func coldTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	splitCheck(t, os.Chmod(dir, 0700))
	return dir
}

func TestCopyStoppedTenantSource(t *testing.T) {
	ctx := t.Context()
	password := store.NewID("test")
	s := prepareRegisterSite(t, password).copySite(t)
	a := s.open()
	secret := vault.SecretString(password)
	_, err := a.Auth.Login(ctx, "admin", secret, splitLoginSource)
	secret.Zero()
	splitCheck(t, err)
	cold := coldTestDir(t)
	cfg := s.cfg
	// LoadCredential supplies the service's key. Its source file is not
	// available to this process and should not be opened or copied.
	cfg.KEKSourceFile = filepath.Join(coldTestDir(t), "unavailable")
	if CopyStoppedTenantSource(ctx, cfg, cold) != tenancy.ErrUnavailable {
		t.Fatal("copied live installation")
	}
	splitCheck(t, a.Close())
	db := cfg.Database
	snapshots := [][]byte{s.read(db), s.read(db + ".audit-anchor")}
	splitCheck(t, CopyStoppedTenantSource(ctx, cfg, cold))
	if CopyStoppedTenantSource(ctx, cfg, cold) != tenancy.ErrUnavailable {
		t.Fatal("reused cold directory")
	}
	entries, err := os.ReadDir(cold)
	splitCheck(t, err)
	if len(entries) != 2 {
		t.Fatal("unexpected output")
	}
	// A record of erased keys is part of the copy, byte for byte.
	complete := coldTestDir(t)
	splitCheck(t, os.WriteFile(db+erasure.Suffix, []byte("record"), 0600))
	splitCheck(t, CopyStoppedTenantSource(ctx, cfg, complete))
	splitCheck(t, os.Remove(db+erasure.Suffix))
	if all, err := os.ReadDir(complete); err != nil || len(all) != 3 || string(s.read(filepath.Join(complete, "database"+erasure.Suffix))) != "record" {
		t.Fatal("the record of erased keys was not copied")
	}
	for i, suffix := range []string{"", ".audit-anchor"} {
		name := "database" + suffix
		dest := filepath.Join(cold, name)
		src := coldSourceFile(db + suffix)
		out := coldSourceFile(dest)
		if entries[i].Name() != name || src == nil || out == nil || os.SameFile(src, out) ||
			!stopFileMode(out.Mode(), runtime.GOOS == "windows") ||
			!bytes.Equal(snapshots[i], s.read(db+suffix)) || !bytes.Equal(snapshots[i], s.read(dest)) {
			t.Fatal("wrong file, identity, contents or mode")
		}
	}
	lock, err := instancelock.AcquireOffline(db+".lock", nil)
	splitCheck(t, err)
	splitCheck(t, lock.Release())
}

func coldTestInput(t *testing.T) (Config, string) {
	t.Helper()
	dir := coldTestDir(t)
	db := filepath.Join(dir, "source.db")
	key := filepath.Join(coldTestDir(t), "key")
	splitCheck(t, os.WriteFile(db, []byte("SQLite format 3\x00fixture"), 0600))
	splitCheck(t, os.WriteFile(db+".audit-anchor", []byte("fixture\n"), 0600))
	splitCheck(t, os.WriteFile(key, []byte("placeholder"), 0600))
	return Config{Database: db, KEKFile: key}, coldTestDir(t)
}

func TestCopyStoppedTenantSourceRefusals(t *testing.T) {
	for _, name := range []string{
		"nil-context", "cancel", "relative", "unclean", "relative-key", "relative-target", "missing-target",
		"under-source", "under-key", "under-key-source", "key-alias", "key-as-anchor", "source-key", "source-only",
		"hardlink", "hardlink-anchor", "hardlink-key", "hardlink-lock", "hardlink-wal", "empty", "missing-anchor",
		"partial-anchor", "journal", "wal", "wal-directory", "erasures", "existing", "extra", "busy",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, cold := coldTestInput(t)
			db, key := cfg.Database, cfg.KEKFile
			ctx := t.Context()
			write := func(path string) { splitCheck(t, os.WriteFile(path, []byte("marker"), 0600)) }
			link := func(path string) { splitCheck(t, os.Link(path, filepath.Join(t.TempDir(), "alias"))) }
			switch name {
			case "nil-context":
				ctx = nil
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "relative":
				cfg.Database = filepath.Base(db)
			case "unclean":
				cfg.Database = filepath.Dir(db) + string(filepath.Separator) + "." + string(filepath.Separator) + filepath.Base(db)
			case "relative-key":
				cfg.KEKFile = filepath.Base(key)
			case "relative-target":
				cold = filepath.Base(cold)
			case "missing-target":
				cold = filepath.Join(cold, "missing")
			case "under-source", "under-key":
				parent := filepath.Dir(db)
				if name == "under-key" {
					parent = filepath.Dir(key)
				}
				cold = filepath.Join(parent, "cold")
				splitCheck(t, os.Mkdir(cold, 0700))
			case "key-alias":
				cfg.KEKFile = db
			case "key-as-anchor":
				cfg.KEKFile = db + ".audit-anchor"
			case "source-key":
				cfg.KEKSourceFile = db
			case "under-key-source":
				cfg.KEKSourceFile = filepath.Join(cold, "unavailable")
			case "source-only":
				cfg.KEKSourceFile = key
				cfg.KEKFile = filepath.Join(filepath.Dir(key), "missing")
			case "hardlink":
				link(db)
			case "hardlink-anchor":
				link(db + ".audit-anchor")
			case "hardlink-key":
				link(key)
			case "hardlink-lock":
				write(db + ".lock")
				link(db + ".lock")
			case "hardlink-wal":
				splitCheck(t, os.WriteFile(db+"-wal", nil, 0600))
				link(db + "-wal")
			case "empty":
				splitCheck(t, os.Truncate(db, 0))
			case "missing-anchor":
				splitCheck(t, os.Remove(db+".audit-anchor"))
			case "partial-anchor":
				write(db + ".audit-anchor")
			case "journal":
				write(db + "-journal")
			case "wal":
				write(db + "-wal")
			case "wal-directory":
				splitCheck(t, os.Mkdir(db+"-wal", 0700))
			case "erasures":
				splitCheck(t, os.Mkdir(db+".erasures", 0700))
			case "existing":
				write(filepath.Join(cold, "database.audit-anchor"))
			case "extra":
				write(filepath.Join(cold, "extra"))
			case "busy":
				lock, err := instancelock.AcquireOffline(db+".lock", nil)
				splitCheck(t, err)
				defer func() { splitCheck(t, lock.Release()) }()
			}
			if CopyStoppedTenantSource(ctx, cfg, cold) != tenancy.ErrUnavailable {
				t.Fatal("unexpected copy")
			}
			if name == "relative-target" || name == "missing-target" {
				return
			}
			entries, err := os.ReadDir(cold)
			splitCheck(t, err)
			if name == "existing" || name == "extra" {
				if len(entries) != 1 {
					t.Fatal("wrote into nonempty directory")
				}
				data, err := os.ReadFile(filepath.Join(cold, entries[0].Name()))
				splitCheck(t, err)
				if string(data) != "marker" {
					t.Fatal("overwrote existing file")
				}
			} else if len(entries) != 0 {
				t.Fatal("published despite refusal")
			}
		})
	}
	if runtime.GOOS != "windows" {
		cfg, cold := coldTestInput(t)
		splitCheck(t, os.Chmod(cold, 0755))
		if CopyStoppedTenantSource(t.Context(), cfg, cold) != tenancy.ErrUnavailable {
			t.Fatal("public directory accepted")
		}
	}
}

func TestCopyStoppedTenantSourceParentLink(t *testing.T) {
	cfg, _ := coldTestInput(t)
	base := t.TempDir()
	real := filepath.Join(base, "real")
	alias := filepath.Join(base, "alias")
	splitCheck(t, os.Mkdir(real, 0700))
	splitCheck(t, os.Mkdir(filepath.Join(real, "cold"), 0700))
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd", "/d", "/c", "mklink", "/J", "alias", "real")
		cmd.Dir = base
		splitCheck(t, cmd.Run())
	} else {
		splitCheck(t, os.Symlink(real, alias))
	}
	if CopyStoppedTenantSource(t.Context(), cfg, filepath.Join(alias, "cold")) != tenancy.ErrUnavailable {
		t.Fatal("followed parent link")
	}
	entries, err := os.ReadDir(filepath.Join(real, "cold"))
	splitCheck(t, err)
	if len(entries) != 0 {
		t.Fatal("wrote through parent link")
	}
}

func TestCopyStoppedTenantSourceCompetition(t *testing.T) {
	cfg, cold := coldTestInput(t)
	start := make(chan struct{})
	var wg sync.WaitGroup
	var results [2]error
	for i := range results {
		wg.Go(func() { <-start; results[i] = CopyStoppedTenantSource(t.Context(), cfg, cold) })
	}
	close(start)
	wg.Wait()
	if results[0] != nil {
		results[0], results[1] = results[1], results[0]
	}
	if results[0] != nil || results[1] != tenancy.ErrUnavailable {
		t.Fatal("expected one successful copy")
	}
}
