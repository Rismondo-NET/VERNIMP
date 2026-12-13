package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestExternalBackupHookUsesConfiguredKeyAndReportsFailure(t *testing.T) {
	dir := t.TempDir()
	cfg, db := filepath.Join(dir, "config.json"), filepath.Join(dir, "state", "database")
	body, err := json.Marshal(map[string]any{
		"listen": "127.0.0.1:0", "allowed_hosts": []string{"127.0.0.1"},
		"database": db, "kek_file": filepath.Join(dir, "source", "kek"),
	})
	if err != nil {
		t.Fatal(err)
	}
	write(t, cfg, body)
	if err := runInit(t.Context(), []string{"-config", cfg}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	out := filepath.Join(dir, "archives")
	clk := clock.Real()
	args := []string{"-config", cfg, "-out", out}
	if err := runBackup(t.Context(), args, io.Discard, io.Discard, clk); err != nil {
		t.Fatalf("non-interactive hook failed: %v", err)
	}
	live, err := store.OpenExisting(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	first, err := backup.LastVerifiedAt(t.Context(), live.SQL())
	if err != nil || first.IsZero() {
		t.Fatalf("successful hook did not record verification: %v", err)
	}

	// A unit without its private credential fails the hook instead of falling
	// back to a differently scoped key or reporting success to the job.
	t.Setenv("CREDENTIALS_DIRECTORY", filepath.Join(dir, "missing-credential"))
	if err := runBackup(t.Context(), args, io.Discard, io.Discard, clk); err == nil {
		t.Fatal("hook with a missing credential succeeded")
	}
	files, err := os.ReadDir(out)
	if err != nil || len(files) != 1 {
		t.Fatalf("failed hook changed the archive directory: %v, %v", files, err)
	}
	last, err := backup.LastVerifiedAt(t.Context(), live.SQL())
	if err != nil || !last.Equal(first) {
		t.Fatalf("failed hook changed the verified backup age: %v", err)
	}
}
