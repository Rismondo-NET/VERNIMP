package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestRefusedStartupLeavesOldDatabaseUnchanged(t *testing.T) {
	ctx := t.Context()
	d := t.TempDir()
	dbPath := filepath.Join(d, "store.db")
	ref, err := store.OpenMigrationReference(ctx, 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, wrong := make([]byte, vault.KeySize), make([]byte, vault.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(wrong); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&keystore.Keystore{Vault: v, Clock: clock.Real()}).CheckKEK(ctx, ref); err != nil {
		t.Fatal(err)
	}
	if _, err := ref.SQL().ExecContext(ctx, `VACUUM INTO ?`, dbPath); err != nil {
		t.Fatal(err)
	}
	if err := ref.Close(); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	write(t, dbPath+".lock", []byte("lock marker"))
	write(t, filepath.Join(d, "good"), key)
	write(t, filepath.Join(d, "wrong"), wrong)
	for _, tc := range []struct{ name, listen, key string }{
		{"refused listen", "0.0.0.0:0", "good"},
		{"wrong key", "127.0.0.1:0", "wrong"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := filepath.Join(d, "config.json")
			raw, err := json.Marshal(map[string]any{"listen": tc.listen, "database": dbPath, "kek_file": filepath.Join(d, tc.key), "allowed_hosts": []string{"127.0.0.1"}})
			if err != nil {
				t.Fatal(err)
			}
			write(t, cfg, raw)
			err = run(ctx, []string{"-config", cfg}, io.Discard, func(net.Addr) { t.Error("refused startup listened") })
			if tc.key == "wrong" {
				if !errors.Is(err, keystore.ErrWrongKEK) {
					t.Fatalf("wrong key: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "not a private or loopback address") {
				t.Fatalf("public listen: %v", err)
			}
			after, err := os.ReadFile(dbPath)
			if err != nil || !bytes.Equal(original, after) {
				t.Fatalf("refused startup changed database bytes: %v", err)
			}
			lock, err := os.ReadFile(dbPath + ".lock")
			if err != nil || string(lock) != "lock marker" {
				t.Fatalf("refused startup rewrote the instance lock: %v", err)
			}
			if _, err := os.Stat(dbPath + ".audit-anchor"); !os.IsNotExist(err) {
				t.Fatalf("anchor appeared: %v", err)
			}
		})
	}
}

// A service without its database is started again every few seconds. It must
// leave the place empty, or the restore that follows finds files in its way.
func TestWithoutADatabaseNothingIsMade(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"missing directory", "empty directory", "dangling link", "link", "empty file"} {
		for _, command := range []string{"service", "audit accept-head"} {
			t.Run(state+", "+command, func(t *testing.T) {
				t.Parallel()
				d := t.TempDir()
				data := filepath.Join(d, "data")
				database, elsewhere := filepath.Join(data, "vernimp.db"), filepath.Join(d, "elsewhere.db")
				if state != "missing directory" {
					if err := os.Mkdir(data, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				wants, left := []string{database, "vernimp-installer restore --archive FILE"}, 0
				switch state {
				case "link":
					dbfixture.Seed(t, elsewhere)
					fallthrough
				case "dangling link":
					if err := os.Symlink(elsewhere, database); err != nil {
						t.Fatal(err)
					}
					left = 1
				case "empty file":
					write(t, database, nil)
					left = 1
				default:
					wants = append(wants, "vernimpd init -config FILE")
				}
				before, _ := os.ReadFile(elsewhere)
				key := make([]byte, vault.KeySize)
				if _, err := rand.Read(key); err != nil {
					t.Fatal(err)
				}
				write(t, filepath.Join(d, "kek"), key)
				raw, err := json.Marshal(map[string]any{"listen": "127.0.0.1:0", "database": database, "kek_file": filepath.Join(d, "kek"), "allowed_hosts": []string{"127.0.0.1"}})
				if err != nil {
					t.Fatal(err)
				}
				cfg := filepath.Join(d, "config.json")
				write(t, cfg, raw)
				if command == "service" {
					err = run(t.Context(), []string{"-config", cfg}, io.Discard, func(net.Addr) { t.Error("listened") })
				} else {
					err = runAcceptHead(t.Context(), []string{"-config", cfg}, io.Discard, io.Discard)
				}
				if !errors.Is(err, app.ErrNoDatabase) {
					t.Fatalf("it says %v", err)
				}
				for _, want := range wants {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("it does not name %q: %v", want, err)
					}
				}
				entries, err := os.ReadDir(data)
				if state == "missing directory" && !errors.Is(err, os.ErrNotExist) || state != "missing directory" && (err != nil || len(entries) != left) {
					t.Errorf("it left %v, %v", entries, err)
				}
				if after, _ := os.ReadFile(elsewhere); !bytes.Equal(before, after) {
					t.Error("it wrote through the link")
				}
			})
		}
	}
}
