package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestExternalBackupRefusesHoldAndRecovery(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	database := filepath.Join(dir, "live.db")
	db, err := store.Open(ctx, database)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	check := func(want string) {
		t.Helper()
		err := checkExternalBackup(ctx, dir, database)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("guard error = %v, want %q", err, want)
		}
	}
	check("")
	mark := filepath.Join(dir, updates.HoldFile)
	write(t, mark, nil)
	check("update hold")
	if err := os.Remove(mark); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(dir, updates.StatusFile)
	write(t, status, []byte(store.JSONString(updates.Status{State: updates.Recovery})))
	check("update recovery")
	write(t, status, []byte("malformed status"))
	check("updater status")
	if err := os.Remove(status); err != nil {
		t.Fatal(err)
	}
	aud := audit.New(db, clock.Real())
	if err := aud.RaiseAlert(ctx, db.SQL(), "system", "restore", backup.ConditionRestored, "review restored instance"); err != nil {
		t.Fatal(err)
	}
	check("restore quarantine")
}
