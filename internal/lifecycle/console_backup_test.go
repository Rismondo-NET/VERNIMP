package lifecycle

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestConsoleBackupPublishedWithoutSuccessAudit(t *testing.T) {
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	path, key := filepath.Join(dir, "source.db"), filepath.Join(dir, "key")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	must(err)
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	raw := make([]byte, vault.KeySize)
	_, err = rand.Read(raw)
	must(err)
	must(os.WriteFile(key, raw, 0o600))
	v, err := vault.Load(key, 1)
	must(err)
	must((&keystore.Keystore{Vault: v, Clock: clk}).CheckKEK(ctx, db))
	id := store.NewID("inst")
	must(store.CreateInstance(ctx, db.SQL(), id, clk.Now()))
	must(store.CreateUser(ctx, db.SQL(), store.User{ID: "admin", Username: "admin", Role: "admin", Created: clk.Now()}))
	s := &Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	must(s.Audit.Append(ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: id}))
	head, err := s.Audit.Head(ctx)
	must(err)
	must(os.WriteFile(path+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, clk.Now().Unix()), 0o600))
	s.ConsoleBackup = NewConsoleBackup(path, key, 1, "test", func() bool { return false })
	actor := s.As(Actor{ID: "admin", Role: authz.Admin})
	status := func() ConsoleBackupStatus {
		t.Helper()
		view, err := actor.ConsoleBackupStatus(ctx)
		must(err)
		return view
	}
	// Install the fault after schema verification, on the live database only.
	var name string
	s.ConsoleBackup.options.Progress = func(step string) {
		if n, ok := strings.CutPrefix(step, "Verified archive published: "); ok {
			if view := status(); view.State != "running" || view.LastResult != nil || view.Revision != "" {
				t.Fatal("an in-flight request was mistaken for a completed attempt")
			}
			name = n
			_, err := db.SQL().ExecContext(ctx, `CREATE TRIGGER reject_success BEFORE INSERT ON audit_log
				WHEN NEW.action='backup.created' BEGIN SELECT RAISE(ABORT, 'fixture-private-error'); END`)
			must(err)
		}
	}
	revision := status().Revision
	rec, err := actor.CreateBackup(ctx, revision)
	if !errors.Is(err, ErrConflict) || name == "" || !strings.Contains(err.Error(), name) || rec.Name != "" || strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "fixture-private-error") {
		t.Fatal("expected a safe conflict after publication")
	}
	entries, err := os.ReadDir(filepath.Join(dir, "backups"))
	must(err)
	if len(entries) != 1 || entries[0].Name() != name {
		t.Fatal("expected the published archive to remain intact")
	}
	var detail string
	must(db.SQL().QueryRowContext(ctx, `SELECT detail FROM audit_log WHERE action='backup.unconfirmed' AND actor='admin' AND outcome='failed'`).Scan(&detail))
	if detail != fmt.Sprintf(`{"name":%q}`, name) {
		t.Fatal("uncertainty must identify only the published basename")
	}
	history, err := backup.ReadStatus(ctx, db.SQL(), clk)
	must(err)
	if history.LastBackup != nil || history.AgeSeconds != nil || status().State != "unconfirmed" || status().Revision != "" {
		t.Fatal("published archive without a success audit must not count as a recorded backup")
	}
	if _, err := actor.CreateBackup(ctx, revision); !errors.Is(err, ErrConflict) {
		t.Fatal("an uncertain attempt was repeated")
	}
	for range 2 {
		view := status()
		if view.State != "unconfirmed" || view.LastResult == nil || view.LastResult.Outcome != "unconfirmed" || view.LastResult.Name != name {
			t.Fatal("the latest manual result did not survive a fresh status read")
		}
		s.ConsoleBackup = NewConsoleBackup(path, key, 1, "test", func() bool { return false })
	}
}

// A backup that could not clean up behind itself is finished, and says so.
func TestConsoleBackupReportsCleanup(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "source.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC))
	if err := store.CreateInstance(ctx, db.SQL(), store.NewID("inst"), clk.Now()); err != nil {
		t.Fatal(err)
	}
	s := &Service{DB: db, Clock: clk, Audit: audit.New(db, clk)}
	s.ConsoleBackup = NewInstallationBackup(t.TempDir(), func() bool { return false }, func(context.Context, string) (backup.Record, error) {
		return backup.Record{Name: "finished"}, cause.With(errors.New("fixture"), "backup_retention_failed", nil)
	})
	actor := s.As(Actor{ID: "admin", Role: authz.Admin})
	status, err := actor.ConsoleBackupStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A key that cannot be proven is no storage problem, and its text stays out.
	finish := s.ConsoleBackup.create
	s.ConsoleBackup.create = func(context.Context, string) (backup.Record, error) {
		return backup.Record{}, cause.With(errors.New("fixture-private-error"), "restore_issuing_ca_key_unavailable", nil)
	}
	if _, err = actor.CreateBackup(ctx, status.Revision); !errors.Is(err, ErrConflict) || strings.Contains(err.Error(), "fixture-private-error") || strings.Contains(err.Error(), "free space") {
		t.Fatal(err)
	}
	for _, want := range []string{"issuing CA key", "certificate or signing request", "No backup was saved", "Keep earlier backups", "CA generations and pending requests"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
	s.ConsoleBackup.create = finish
	if status, err = actor.ConsoleBackupStatus(ctx); err != nil {
		t.Fatal(err)
	}
	rec, err := actor.CreateBackup(ctx, status.Revision)
	if err != nil || rec.Name != "finished" || !strings.Contains(rec.Warning, "could not be removed") {
		t.Fatalf("%+v (%v)", rec, err)
	}
}
