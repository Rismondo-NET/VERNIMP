package backup

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func fixtureKey(t *testing.T, f fixture) (erasure.Key, store.SecretRow) {
	t.Helper()
	row, err := store.FirstSecret(f.ctx, f.db.SQL(), keystore.PurposeCertificateKey)
	must(t, err)
	key, err := x509.ParsePKCS8PrivateKey(f.der)
	must(t, err)
	pub, err := x509.MarshalPKIXPublicKey(key.(crypto.Signer).Public())
	must(t, err)
	sum := sha256.Sum256(pub)
	return erasure.Key{SecretID: row.ID, Fingerprint: hex.EncodeToString(sum[:])}, row
}

// destroy deletes the key as the certificate deletion does: intent, delete,
// audit row, one transaction, then the WAL is emptied.
func destroy(t *testing.T, f fixture, ks *keystore.Keystore, k erasure.Key) {
	t.Helper()
	must(t, f.db.Tx(f.ctx, func(tx *sql.Tx) error {
		if err := erasure.Record(f.ctx, tx, f.db.Path(), ks, f.aud, []erasure.Key{k}); err != nil {
			return err
		}
		if err := store.ReleaseKey(f.ctx, tx, k.SecretID); err != nil {
			return err
		}
		if err := store.DeleteSecret(f.ctx, tx, k.SecretID); err != nil {
			return err
		}
		return f.aud.AppendTx(f.ctx, tx, erasure.ErasedEvent("usr_test", "cert_test", k))
	}))
	must(t, erasure.Truncate(f.ctx, f.db, f.aud))
}

func archiveCount(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	must(t, err)
	n := 0
	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".vbackup" {
			n++
		}
	}
	return n
}

func TestErasurePhysicalAndArchiveBoundaries(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	k, row := fixtureKey(t, f)
	ks := &keystore.Keystore{Vault: f.vault, Clock: f.clk}
	read := func(path string) []byte { t.Helper(); b, err := os.ReadFile(path); must(t, err); return b }
	// Place real copies in both files. Prove these needles can be found
	// before the operation instead of testing an empty or unflushed file.
	if !bytes.Contains(read(f.dbPath+"-wal"), row.Sealed.Ciphertext) {
		t.Fatal("missing WAL positive control")
	}
	_, err := f.db.SQL().Exec(`PRAGMA wal_checkpoint(FULL)`)
	must(t, err)
	_, old, _ := f.make(t, 0)
	for _, path := range []string{f.dbPath, old} {
		if !bytes.Contains(read(path), row.Sealed.Ciphertext) {
			t.Fatal("missing positive control")
		}
	}
	f.clk.Advance(time.Hour)
	destroy(t, f, ks, k)
	check := func(path string) {
		t.Helper()
		b := read(path)
		if bytes.Contains(b, row.Sealed.Ciphertext) || bytes.Contains(b, row.Sealed.WrappedDEK) {
			t.Fatal("found erased sealed bytes")
		}
	}
	check(f.dbPath)
	check(f.dbPath + "-wal")
	_, fresh, _ := f.make(t, 0)
	check(fresh)
	if n := archiveCount(t, f.out); n != 2 {
		t.Fatalf("%d archives", n)
	}
	if !bytes.Contains(read(old), row.Sealed.Ciphertext) {
		t.Fatal("prior archive was changed")
	}
	ledger := read(f.dbPath + erasure.Suffix)
	m, files, err := unpack(f.ctx, fresh, filepath.Join(t.TempDir(), "snapshot"), f.vault, false)
	must(t, err)
	if m.FormatVersion != 3 || !bytes.Equal(files.ledger, ledger) {
		t.Fatal("ledger missing from new archive")
	}
	for _, tc := range []struct {
		name, archive    string
		keepsLedger      bool
		replays, unknown int
	}{
		{"older-with-newer-ledger", old, true, 1, 0}, {"fresh-host", fresh, false, 0, 1}, {"old-without-ledger", old, false, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "restored.db")
			if tc.keepsLedger {
				must(t, os.WriteFile(dst+erasure.Suffix, ledger, 0o600))
			}
			_, err := Restore(f.ctx, RestoreOptions{Database: dst, KEKFile: f.keyPath, Clock: f.clk, From: tc.archive})
			must(t, err)
			if tc.keepsLedger || tc.archive == fresh {
				check(dst)
				if !bytes.Equal(read(dst+erasure.Suffix), ledger) {
					t.Fatal("lost ledger")
				}
			}
			db, err := store.Open(f.ctx, dst)
			must(t, err)
			defer db.Close()
			aud := audit.New(db, f.clk)
			must(t, erasure.Replay(f.ctx, db, ks, aud))
			_, err = aud.Head(f.ctx)
			must(t, err)
			var n int
			must(t, db.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='key.erasure_reapplied'`).Scan(&n))
			if n != tc.replays {
				t.Fatalf("got %d replays", n)
			}
			must(t, db.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, ConditionErasuresUnknown).Scan(&n))
			if n != tc.unknown {
				t.Fatalf("got %d warnings", n)
			}
			_, err = store.GetSecret(f.ctx, db.SQL(), k.SecretID)
			if tc.keepsLedger || tc.archive == fresh {
				if !errors.Is(err, store.ErrNotFound) {
					t.Fatal("restored erased secret")
				}
			} else {
				must(t, err)
			}
		})
	}
}

func TestRestoreRefusesIncompleteDestinationLedger(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	first, _ := fixtureKey(t, f)
	ks := &keystore.Keystore{Vault: f.vault, Clock: f.clk}
	owner := store.NewID("ord")
	id, err := ks.Put(f.ctx, f.db.SQL(), owner, keystore.PurposeCertificateKey, vault.SecretString("invented test value"))
	must(t, err)
	_, old, _ := f.make(t, 0)
	destroy(t, f, ks, first)
	destroy(t, f, ks, erasure.Key{SecretID: id})
	raw, err := os.ReadFile(f.dbPath + erasure.Suffix)
	must(t, err)
	last := bytes.LastIndexByte(raw[:len(raw)-1], '\n') + 1
	for name, cut := range map[string]int{"newline": len(raw) - 1, "mid-line": last + (len(raw)-last)/2, "partial-header": 5, "empty": 0} {
		t.Run(name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "restored.db")
			must(t, os.WriteFile(dst+erasure.Suffix, raw[:cut], 0o600))
			_, err := Restore(f.ctx, RestoreOptions{Database: dst, KEKFile: f.keyPath, Clock: f.clk, From: old})
			if err == nil {
				db, err := store.Open(f.ctx, dst)
				must(t, err)
				defer db.Close()
				degraded, err := erasure.Start(f.ctx, db, ks, audit.New(db, f.clk))
				must(t, err)
				_, keyErr := ks.Get(f.ctx, db.SQL(), id, owner, keystore.PurposeCertificateKey)
				var alerts int
				must(t, db.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE state='open' AND condition IN (?,?)`, erasure.ConditionInvalid, ConditionErasuresUnknown).Scan(&alerts))
				t.Fatalf("unexpected publication: second test key readable=%v, degraded=%v, erasure alerts=%d", keyErr == nil, degraded, alerts)
			}
			if !errors.Is(err, erasure.ErrLedger) {
				t.Fatalf("want untrusted ledger: %v", err)
			}
			for _, suffix := range []string{"", ".audit-anchor"} {
				if _, err := os.Lstat(dst + suffix); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("published despite incomplete ledger")
				}
			}
			got, err := os.ReadFile(dst + erasure.Suffix)
			must(t, err)
			if !bytes.Equal(got, raw[:cut]) {
				t.Fatal("changed the supplied ledger")
			}
		})
	}
}

func TestErasureInvalidInsideAuthenticatedArchive(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	k, _ := fixtureKey(t, f)
	destroy(t, f, &keystore.Keystore{Vault: f.vault, Clock: f.clk}, k)
	_, path, _ := f.make(t, 0)
	snapshot := filepath.Join(t.TempDir(), databaseName)
	m, files, err := unpack(f.ctx, path, snapshot, f.vault, false)
	must(t, err)
	files.ledger[len(files.ledger)-2] ^= 1
	m.SHA256[erasureName] = digest(files.ledger)
	from := filepath.Join(t.TempDir(), "broken")
	must(t, os.WriteFile(from, writeTestArchive(t, f, m, snapshot, files, f.vault), 0o600))
	dst := filepath.Join(t.TempDir(), "unpublished")
	_, err = Restore(f.ctx, RestoreOptions{Database: dst, From: from, KEKFile: f.keyPath, Clock: f.clk})
	if !errors.Is(err, erasure.ErrLedger) {
		t.Fatalf("invalid inner MAC: %v", err)
	}
	for _, suffix := range []string{"", ".audit-anchor", erasure.Suffix} {
		if _, err = os.Lstat(dst + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("published despite invalid archive ledger")
		}
	}
}

func TestBackupRefusesPendingErasureWithoutCorruptionAlert(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	k, _ := fixtureKey(t, f)
	ks := &keystore.Keystore{Vault: f.vault, Clock: f.clk}
	interrupted := errors.New("interrupted after intent")
	err := f.db.Tx(f.ctx, func(tx *sql.Tx) error {
		if err := erasure.Record(f.ctx, tx, f.dbPath, ks, f.aud, []erasure.Key{k}); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("fixture: %v", err)
	}
	_, err = Create(f.ctx, CreateOptions{Database: f.dbPath, KEKFile: f.keyPath, Out: f.out, Clock: f.clk, ServerVersion: "test"})
	if err == nil || errors.Is(err, erasure.ErrLedger) || !strings.Contains(err.Error(), "whose deletion is not complete") {
		t.Fatalf("expected pending snapshot refusal: %v", err)
	}
	var n int
	must(t, f.db.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE condition=?`, erasure.ConditionInvalid).Scan(&n))
	if n != 0 || archiveCount(t, f.out) != 0 {
		t.Fatal("valid pending intent caused a corruption alert or archive publication")
	}
	_, err = store.GetSecret(f.ctx, f.db.SQL(), k.SecretID)
	must(t, err)
	must(t, erasure.Replay(f.ctx, f.db, ks, f.aud))
	f.make(t, 0)
}

func TestBackupReportsUntrustedLedgerAndRecovers(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	k, _ := fixtureKey(t, f)
	destroy(t, f, &keystore.Keystore{Vault: f.vault, Clock: f.clk}, k)
	path := f.dbPath + erasure.Suffix
	intact, err := os.ReadFile(path)
	must(t, err)
	must(t, os.Remove(path))
	open := func() int {
		t.Helper()
		var n int
		must(t, f.db.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, erasure.ConditionInvalid).Scan(&n))
		return n
	}
	for range 2 {
		_, err := Create(f.ctx, CreateOptions{Database: f.dbPath, KEKFile: f.keyPath, Out: f.out, Clock: f.clk, ServerVersion: "test"})
		if !errors.Is(err, erasure.ErrLedger) || cause.Of(err).Code != cause.ErasureLedgerInvalid || open() != 1 || archiveCount(t, f.out) != 0 {
			t.Fatalf("expected refusal, one alert and no archive: %v", err)
		}
	}
	must(t, os.WriteFile(path, intact, 0o600))
	f.make(t, 0)
	if open() != 0 || archiveCount(t, f.out) != 1 {
		t.Fatal("expected a published archive and closed alert after repair")
	}
}

func TestErasureDuringBackupVerificationPreventsPublication(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	k, _ := fixtureKey(t, f)
	removed := false
	_, err := Create(f.ctx, CreateOptions{Database: f.dbPath, KEKFile: f.keyPath, Out: f.out, Clock: f.clk, ServerVersion: "test", Progress: func(msg string) {
		if msg == "Archive authentication, checksums, snapshot and audit chain verified." {
			destroy(t, f, &keystore.Keystore{Vault: f.vault, Clock: f.clk}, k)
			removed = true
		}
	}})
	if err == nil || !removed {
		t.Fatal("expected rejection after concurrent erasure")
	}
	if n := archiveCount(t, f.out); n != 0 {
		t.Fatal("published stale backup")
	}
}

func TestPreLedgerRestoreAndInvalidDestinationLedger(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, archive := f.pack(t)
	opt := RestoreOptions{Database: filepath.Join(t.TempDir(), "target"), From: archive, Clock: f.clk, KEKFile: f.keyPath}
	m, err := Restore(f.ctx, opt)
	must(t, err)
	if m.FormatVersion != 2 {
		t.Fatal("not the authenticated old format")
	}
	opt.Database = filepath.Join(t.TempDir(), "target")
	must(t, os.WriteFile(opt.Database+erasure.Suffix, []byte("invalid\n"), 0o600))
	if _, err = Restore(f.ctx, opt); !errors.Is(err, erasure.ErrLedger) {
		t.Fatalf("bad ledger: %v", err)
	}
	for _, suffix := range []string{"", ".audit-anchor"} {
		if _, err = os.Stat(opt.Database + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("published despite ledger failure")
		}
	}
}

// Every new archive has format 3 and carries the ledger, also before the
// first deletion. Releases up to 0.1.36 accept only formats 1 and 2.
func TestNewArchiveCarriesTheLedgerAlsoWhenEmpty(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	if _, err := os.Lstat(f.dbPath + erasure.Suffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("fixture: a ledger exists before any deletion")
	}
	_, path, _ := f.make(t, 0)
	m, files, err := unpack(f.ctx, path, filepath.Join(t.TempDir(), "snapshot"), f.vault, false)
	must(t, err)
	if m.FormatVersion != 3 || string(files.ledger) != "VERNIMP erasures 1\n" || m.SHA256[erasureName] != digest(files.ledger) {
		t.Fatalf("format %d, ledger %q", m.FormatVersion, files.ledger)
	}
}
