package backup

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func writeTestArchive(t *testing.T, f fixture, m Manifest, snapshot string, anchor *sidecars, v *vault.Vault) []byte {
	t.Helper()
	var b bytes.Buffer
	must(t, writeArchive(f.ctx, &b, m, snapshot, anchor, v))
	return b.Bytes()
}

func TestRestoreRejectsRehashedArchiveWithOriginalTag(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, path := f.pack(t)
	original, err := os.ReadFile(path)
	must(t, err)
	snapshot := filepath.Join(t.TempDir(), databaseName)
	m, anchor, err := unpack(f.ctx, path, snapshot, f.vault, false)
	must(t, err)
	// The manifest change is structurally valid and every public checksum can
	// be recomputed. Only the tag from the real backup remains valid evidence.
	m.ServerVersion = "altered"
	changed := writeTestArchive(t, f, m, snapshot, anchor, f.vault)
	copy(changed[len(changed)-sha256.Size:], original[len(original)-sha256.Size:])
	from := filepath.Join(t.TempDir(), "rehash")
	must(t, os.WriteFile(from, changed, 0o600))
	for _, legacy := range []bool{false, true} {
		destination := filepath.Join(t.TempDir(), "untouched", "db")
		_, err := Restore(f.ctx, RestoreOptions{Database: destination, From: from, KEKFile: f.keyPath, Clock: f.clk, AllowUnauthenticated: legacy})
		if cause.Of(err).Code != "backup_archive_authentication_failed" {
			t.Fatalf("rehashed archive accepted with legacy=%v: %v", legacy, err)
		}
		if _, err = os.Stat(filepath.Dir(destination)); !os.IsNotExist(err) {
			t.Fatal("restore touched destination")
		}
	}
}

func TestRestoreRejectsUnexpectedSchemaEvenWithValidTag(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, path := f.pack(t)
	snapshot := filepath.Join(t.TempDir(), databaseName)
	m, anchor, err := unpack(f.ctx, path, snapshot, f.vault, false)
	must(t, err)
	db, err := store.OpenExisting(f.ctx, snapshot)
	must(t, err)
	_, err = db.SQL().Exec(`CREATE VIEW extra_view AS SELECT 1 AS unused`)
	must(t, err)
	must(t, db.Close())
	m.SHA256[databaseName], err = fileDigest(f.ctx, snapshot)
	must(t, err)
	from := filepath.Join(t.TempDir(), "changed-schema")
	must(t, os.WriteFile(from, writeTestArchive(t, f, m, snapshot, anchor, f.vault), 0o600))
	assertRefused(t, f, from, f.keyPath, "backup_schema_invalid")
}

func TestLegacyRestoreRequiresOptInAndRecordsNoAuthentication(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, path := f.pack(t)
	snapshot := filepath.Join(t.TempDir(), databaseName)
	m, anchor, err := unpack(f.ctx, path, snapshot, f.vault, false)
	must(t, err)
	m.FormatVersion = legacyFormat
	from := filepath.Join(t.TempDir(), "legacy")
	must(t, os.WriteFile(from, writeTestArchive(t, f, m, snapshot, anchor, nil), 0o600))
	assertRefused(t, f, from, f.keyPath, "backup_archive_unauthenticated")
	dst := filepath.Join(t.TempDir(), "restored")
	var warning bool
	_, err = Restore(f.ctx, RestoreOptions{Database: dst, From: from, KEKFile: f.keyPath, Clock: f.clk, AllowUnauthenticated: true, Progress: func(msg string) {
		warning = warning || strings.Contains(msg, "origin and contents are not authenticated")
	}})
	must(t, err)
	if !warning {
		t.Fatal("no legacy archive warning")
	}
	db, err := store.OpenSnapshot(f.ctx, dst)
	must(t, err)
	defer db.Close()
	var authenticated bool
	must(t, db.SQL().QueryRow(`SELECT json_extract(detail,'$.authenticated') FROM audit_log WHERE action='backup.restored'`).Scan(&authenticated))
	if authenticated {
		t.Fatal("legacy restore audit incorrectly claims authentication")
	}
}
