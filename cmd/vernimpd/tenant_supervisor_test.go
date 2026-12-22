package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
)

func supervisorLine(t *testing.T, value any) []byte {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestServiceReply(t *testing.T) {
	old := [32]byte{1}
	exit := tenantExit{Confirmed: [32]byte{2}, Reload: true}
	raw := supervisorLine(t, exit)
	var good serviceReply
	for _, b := range raw {
		if n, err := good.Write([]byte{b}); n != 1 || err != nil {
			t.Fatal("chunk rejected")
		}
	}
	if got, err := good.read(old); err != nil || got != exit {
		t.Fatal("reply lost")
	}
	for name, b := range map[string][]byte{
		"empty": nil, "null": []byte("null\n"), "truncated": raw[:len(raw)-1],
		"two": bytes.Repeat(raw, 2), "suffix": append(bytes.Clone(raw), ' '),
		"duplicate": append([]byte("{\"Reload\":false,"), raw[1:]...),
		"zero":      supervisorLine(t, tenantExit{}), "previous": supervisorLine(t, tenantExit{Confirmed: old}),
	} {
		t.Run(name, func(t *testing.T) {
			var reply serviceReply
			if _, err := reply.Write(b); err != nil {
				t.Fatal(err)
			}
			if got, err := reply.read(old); err != errTenantChild || got != (tenantExit{}) {
				t.Fatal("invalid reply accepted")
			}
		})
	}
	if _, err := good.Write(make([]byte, 1025-len(raw))); err != errTenantChild {
		t.Fatal("overflow accepted")
	}
	if _, err := good.read(old); err != errTenantChild {
		t.Fatal("prefix released after overflow")
	}
}

func supervisorFixture(t *testing.T) (string, string, app.TenantLaunch) {
	t.Helper()
	dir, base := t.TempDir(), t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	l := writerFixture(base).Launch
	l.Installation = "synthetic"
	config := filepath.Join(base, "config.json")
	for path, data := range map[string][]byte{
		config:                              []byte(`{"listen":"127.0.0.1:0","database":"state.db","kek_file":"key","allowed_hosts":["console.example.test"]}`),
		filepath.Join(dir, supervisorLock):  nil,
		filepath.Join(dir, supervisorReady): supervisorLine(t, l),
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return config, dir, l
}

func TestSupervisorClaim(t *testing.T) {
	config, dir, l := supervisorFixture(t)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := instancelock.AcquireOffline(filepath.Join(dir, supervisorLock), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	a := serviceAuthority{dir, root, lock, info}
	if superviseTenants(t.Context(), config, dir, func(context.Context, string, []byte, io.Writer) error {
		t.Fatal("second owner invoked")
		return nil
	}) != errTenantChild {
		t.Fatal("lock bypassed")
	}
	changed := l
	changed.Installation += "other"
	if a.claim(changed) || !a.claim(l) || a.claim(l) {
		t.Fatal("claim not exclusive")
	}
	digest := [32]byte{9}
	if a.advance(changed, digest) || a.advance(l, [32]byte{}) || !a.advance(l, digest) || a.advance(l, digest) {
		t.Fatal("wrong publication")
	}
	next := l
	next.First = ""
	next.Previous = digest
	if !a.matches(supervisorReady, next) || a.claim(l) || !a.claim(next) || a.advance(next, digest) {
		t.Fatal("restart binding")
	}
}

func TestSupervisorPublishedStop(t *testing.T) {
	for _, name := range []string{"published", "extra", "next only", "no successor", "unrelated", "stale", "changed claim"} {
		t.Run(name, func(t *testing.T) {
			config, dir, old := supervisorFixture(t)
			next := old
			next.First, next.Previous = "", [32]byte{7}
			ready, busy := filepath.Join(dir, supervisorReady), filepath.Join(dir, supervisorBusy)
			if err := os.Rename(ready, busy); err != nil {
				t.Fatal(err)
			}
			write := func(name string, l app.TenantLaunch) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), supervisorLine(t, l), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch name {
			case "extra":
				write(supervisorNext, next)
			case "next only":
				write(supervisorNext, next)
			case "unrelated":
				next.State += "different"
			case "stale":
				next.Previous = old.Previous
			case "changed claim":
				other := old
				other.Installation += "different"
				write(supervisorBusy, other)
			}
			if name != "no successor" && name != "next only" {
				write(supervisorReady, next)
			}
			// Even a structurally valid pair lacks independent evidence here.
			if finalizeTenantStop(t.Context(), config, dir) != errTenantChild {
				t.Fatal("unverified stop accepted")
			}
			if _, err := os.Lstat(busy); err != nil {
				t.Fatal("claim lost on failure")
			}
			err := withAuthority(t.Context(), config, dir, func(a serviceAuthority) error {
				if a.retireClaim(old, next) != (name == "published") || a.retireClaim(old, next) {
					t.Fatal("incorrect claim retirement")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(busy); (name == "published" && !os.IsNotExist(err)) || (name != "published" && err != nil) {
				t.Fatal("unexpected claim state")
			}
		})
	}
}

func TestSupervisorInterruptions(t *testing.T) {
	for _, name := range []string{"exit", "empty", "duplicate", "unverified", "unexpected stop"} {
		t.Run(name, func(t *testing.T) {
			config, dir, l := supervisorFixture(t)
			calls := 0
			run := func(_ context.Context, path string, body []byte, out io.Writer) error {
				calls++
				if path != config || !bytes.Equal(body, supervisorLine(t, l)) {
					t.Fatal("wrong request")
				}
				if got, err := os.ReadFile(filepath.Join(dir, supervisorBusy)); err != nil || !bytes.Equal(body, got) {
					t.Fatal("unclaimed launch")
				}
				if name == "empty" {
					return nil
				}
				b := supervisorLine(t, tenantExit{Confirmed: [32]byte{9}, Reload: name != "unexpected stop"})
				if name == "duplicate" {
					b = bytes.Repeat(b, 2)
				}
				if _, err := out.Write(b); err != nil {
					t.Fatal(err)
				}
				if name == "exit" {
					return io.ErrUnexpectedEOF
				}
				return nil
			}
			if !errors.Is(superviseTenants(t.Context(), config, dir, run), errTenantChild) || calls != 0 {
				t.Fatal("unverified first launch claimed")
			}
			cfg, err := app.LoadConfig(config)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				err := withAuthority(t.Context(), config, dir, func(a serviceAuthority) error {
					reload, err := a.generation(t.Context(), config, cfg, l, run)
					if reload {
						t.Fatal("failed generation requested reload")
					}
					return err
				})
				if err != errTenantChild || calls != 1 {
					t.Fatal("failed run authorized a restart")
				}
				if _, err := os.Lstat(filepath.Join(dir, supervisorReady)); !os.IsNotExist(err) {
					t.Fatal("released failed claim")
				}
			}
		})
	}
}

func TestSupervisorRefusesBeforeClaim(t *testing.T) {
	cases := []string{"cancelled", "missing lock", "hard link", "malformed", "extra", "pending", "old version", "both", "no stop"}
	if runtime.GOOS == "linux" {
		cases = append(cases, "directory permissions", "file permissions", "lock permissions")
	}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			config, dir, l := supervisorFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ready := filepath.Join(dir, supervisorReady)
			lock := filepath.Join(dir, supervisorLock)
			var err error
			switch name {
			case "cancelled":
				cancel()
			case "missing lock":
				err = os.Remove(lock)
			case "hard link":
				err = os.Link(ready, filepath.Join(t.TempDir(), "alias"))
			case "malformed":
				err = os.WriteFile(ready, []byte("null\n"), 0600)
			case "extra":
				err = os.WriteFile(filepath.Join(dir, "extra"), nil, 0600)
			case "pending":
				err = os.WriteFile(filepath.Join(dir, supervisorNext), supervisorLine(t, l), 0600)
			case "directory permissions":
				err = os.Chmod(dir, 0750)
			case "file permissions":
				err = os.Chmod(ready, 0640)
			case "lock permissions":
				err = os.Chmod(lock, 0640)
			default:
				if name == "old version" {
					l.Version += ".other"
				} else {
					l.Previous[0] = 1
					if name == "no stop" {
						l.First = ""
					}
				}
				err = os.WriteFile(ready, supervisorLine(t, l), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !errors.Is(checkTenantStart(ctx, config, dir), errTenantChild) {
				t.Fatal("offline check accepted invalid authority")
			}
			if !errors.Is(superviseTenants(ctx, config, dir, func(context.Context, string, []byte, io.Writer) error {
				t.Fatal("unverified child")
				return nil
			}), errTenantChild) {
				t.Fatal("accepted invalid authority")
			}
			if _, err := os.Lstat(ready); err != nil {
				t.Fatal("authority consumed")
			}
			if name == "missing lock" {
				if _, err := os.Lstat(lock); !os.IsNotExist(err) {
					t.Fatal("lock created")
				}
			}
		})
	}
}
