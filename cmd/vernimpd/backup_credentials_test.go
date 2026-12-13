package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

func TestScheduledBackupUsesItsOwnCredentialDirectory(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	data := map[string]any{"listen": "127.0.0.1:0", "database": "state/database", "allowed_hosts": []string{"127.0.0.1"}, "kek_file": "server-unit/kek", "kek_source_file": "source/kek"}
	body, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	write(t, cfg, body)
	if err := runInit(t.Context(), []string{"-config", cfg}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "source", "kek"))
	if err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(dir, "backup-unit")
	write(t, filepath.Join(cred, "kek"), raw)
	t.Setenv("CREDENTIALS_DIRECTORY", cred)
	var stdout bytes.Buffer
	out := filepath.Join(dir, "backups")
	if err := runBackup(t.Context(), []string{"-config", cfg, "-out", out}, &stdout, io.Discard, clock.Real()); err != nil {
		t.Fatal(err)
	}
	paths, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || bytes.Contains(stdout.Bytes(), raw) {
		t.Fatal("backup did not publish exactly one archive without logging credentials")
	}
	if _, err := backup.Restore(t.Context(), backup.RestoreOptions{Database: filepath.Join(dir, "restored"), From: filepath.Join(out, paths[0].Name()), KEKFile: filepath.Join(cred, "kek"), Clock: clock.Real()}); err != nil {
		t.Fatal(err)
	}
}
