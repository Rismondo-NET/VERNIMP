package backup

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// backupLimit caps concurrent SQLite/schema-verification work inside one test
// binary to 2: under -race, higher intra-package concurrency contends on
// modernc.org/sqlite's process-wide locks and increases both wall and CPU time.
var backupLimit = make(chan struct{}, 2)

func acquireBackupSlot() func() {
	backupLimit <- struct{}{}
	return func() { <-backupLimit }
}

func withBackupSlot(fn func()) {
	release := acquireBackupSlot()
	defer release()
	fn()
}

func limitBackup(t *testing.T) {
	t.Helper()
	t.Parallel()
	release := acquireBackupSlot()
	t.Cleanup(release)
}

var (
	fixtureVersionMu        sync.Mutex
	fixtureVersionSnapshots = map[int][]byte{}
)

func seedVersionSnapshot(t *testing.T, ctx context.Context, version int, dst string) {
	t.Helper()
	fixtureVersionMu.Lock()
	raw, ok := fixtureVersionSnapshots[version]
	fixtureVersionMu.Unlock()
	if !ok {
		ref, err := store.OpenMigrationReference(ctx, version, nil)
		must(t, err)
		tmp := filepath.Join(t.TempDir(), fmt.Sprintf("ref-%04d.db", version))
		_, err = ref.SQL().Exec(`VACUUM INTO ?`, tmp)
		must(t, errors.Join(err, ref.Close()))
		raw, err = os.ReadFile(tmp)
		must(t, err)
		fixtureVersionMu.Lock()
		if existing, exists := fixtureVersionSnapshots[version]; exists {
			raw = existing
		} else {
			fixtureVersionSnapshots[version] = raw
		}
		fixtureVersionMu.Unlock()
	}
	must(t, os.WriteFile(dst, raw, 0o600))
}

type fixture struct {
	ctx                      context.Context
	clk                      *clock.Fake
	db                       *store.DB
	aud                      *audit.Writer
	dbPath, out, keyPath, id string
	key, der                 []byte
	vault                    *vault.Vault
}

func newFixture(t *testing.T, out string) fixture {
	t.Helper()
	return newFixtureAt(t, out, 0)
}

func newFixtureAt(t *testing.T, out string, version int) fixture {
	t.Helper()
	d := t.TempDir()
	f := fixture{ctx: t.Context(), clk: clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)), dbPath: filepath.Join(d, "source.db"), keyPath: filepath.Join(d, "key"), out: out, id: store.NewID("inst")}
	if out == "" {
		f.out = filepath.Join(d, "backups")
	}
	if version != 0 {
		seedVersionSnapshot(t, f.ctx, version, f.dbPath)
	}
	var err error
	if version != 0 {
		f.db, err = store.OpenExisting(f.ctx, f.dbPath)
	} else {
		dbfixture.Seed(t, f.dbPath)
		f.db, err = store.Open(f.ctx, f.dbPath)
	}
	must(t, err)
	t.Cleanup(func() { _ = f.db.Close() })
	f.aud = audit.New(f.db, f.clk)
	f.key = randomKey(t, f.keyPath)
	v, err := vault.Load(f.keyPath, 1)
	must(t, err)
	f.vault = v
	ks := &keystore.Keystore{Vault: v, Clock: f.clk}
	must(t, ks.CheckKEK(f.ctx, f.db))
	generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	f.der, err = x509.MarshalPKCS8PrivateKey(generated)
	must(t, err)
	_, err = ks.Put(f.ctx, f.db.SQL(), "generated-test-key", keystore.PurposeCertificateKey, vault.NewSecret(f.der))
	must(t, err)
	must(t, store.CreateInstance(f.ctx, f.db.SQL(), f.id, f.clk.Now()))
	must(t, f.aud.Append(f.ctx, audit.Event{Actor: "system", Action: "instance.created", ObjectType: "instance", ObjectID: f.id}))
	h, err := f.aud.Head(f.ctx)
	must(t, err)
	must(t, os.WriteFile(f.dbPath+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", h.Seq, h.Hash, f.clk.Now().Unix()), 0o600))
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func randomKey(t *testing.T, path string) []byte {
	t.Helper()
	key := make([]byte, vault.KeySize)
	_, err := rand.Read(key)
	must(t, err)
	must(t, os.WriteFile(path, key, 0o600))
	return key
}

func (f fixture) make(t *testing.T, keep int) (Record, string, []string) {
	t.Helper()
	var lines []string
	rec, err := Create(f.ctx, CreateOptions{Database: f.dbPath, Out: f.out, KEKFile: f.keyPath, Keep: keep, Clock: f.clk, ServerVersion: "test", Progress: func(line string) { lines = append(lines, line) }})
	must(t, err)
	return rec, filepath.Join(f.out, rec.Name), lines
}

// pack writes a real authenticated archive from the test's isolated database
// without running Create's two extra schema-reference rebuilds. Restore and
// RestoreUpdate tests still run the full verifySchema and key-proof pipeline
// when they read the archive. Keep make for historical schemas and tests
// that exercise Create's archive naming, retention or online snapshot.
func (f fixture) pack(t *testing.T) (Record, string) {
	t.Helper()
	must(t, os.MkdirAll(f.out, 0o700))
	snapshot := filepath.Join(t.TempDir(), databaseName)
	_, err := f.db.SQL().ExecContext(f.ctx, `VACUUM INTO ?`, snapshot)
	must(t, err)
	anchor, err := readAnchor(f.dbPath + ".audit-anchor")
	must(t, err)
	snap, err := store.OpenSnapshot(f.ctx, snapshot)
	must(t, err)
	// Exercise the authenticated pre-ledger format independently of Create.
	m := Manifest{FormatVersion: preLedgerFormat, ServerVersion: "test", CreatedAt: f.clk.Now().UTC()}
	m.SchemaVersion, err = store.SchemaVersion(f.ctx, snap.SQL())
	must(t, err)
	m.InstanceID, _, err = store.GetInstance(f.ctx, snap.SQL())
	must(t, err)
	m.ChainHead, err = audit.New(snap, f.clk).Head(f.ctx)
	must(t, errors.Join(err, snap.Close()))
	sha, err := fileDigest(f.ctx, snapshot)
	must(t, err)
	m.SHA256 = map[string]string{databaseName: sha, anchorName: digest(anchor)}
	name := namePrefix(m) + strings.TrimPrefix(store.NewID("archive"), "archive_") + ".vbackup"
	path := filepath.Join(f.out, name)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	must(t, err)
	must(t, errors.Join(writeArchive(f.ctx, file, m, snapshot, &sidecars{anchor: anchor}, f.vault), file.Close()))
	st, err := os.Stat(path)
	must(t, err)
	return Record{CreatedAt: m.CreatedAt, Name: name, SizeBytes: st.Size(), ChainHead: m.ChainHead, Authenticated: true}, path
}

func TestOnlineBackupWhileAnotherConnectionWrites(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	start, finished := make(chan struct{}), make(chan error, 1)
	go func() {
		close(start)
		for i := range 80 {
			if err := f.aud.Append(f.ctx, audit.Event{Actor: "system", Action: "job.test", Detail: map[string]any{"iteration": i}}); err != nil {
				finished <- err
				return
			}
		}
		finished <- nil
	}()
	<-start
	rec, path, lines := f.make(t, 0)
	must(t, <-finished)
	info, err := os.Stat(path)
	must(t, err)
	if rec.SizeBytes != info.Size() || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatal("incorrect archive size or permissions")
	}
	m, _, err := verify(f.ctx, f.clk, path, filepath.Join(t.TempDir(), databaseName), f.vault, false)
	must(t, err)
	if m.ChainHead != rec.ChainHead || m.InstanceID != f.id || len(lines) != 5 {
		t.Fatalf("unexpected snapshot metadata or progress: %+v (%d lines)", m, len(lines))
	}
	h, err := f.aud.Head(f.ctx)
	must(t, err)
	if h.Seq != 82 || h.Seq <= m.ChainHead.Seq {
		t.Fatalf("live audit head %v, snapshot %v", h, m.ChainHead)
	}
	rows, err := f.aud.Rows(f.ctx, 0, 100)
	must(t, err)
	auditText := ""
	for _, r := range rows {
		if r.Action == createdAction {
			auditText += store.JSONString(r.Detail)
		}
	}
	if !strings.Contains(auditText, rec.Name) || strings.Contains(auditText, f.out) {
		t.Fatal("success audit does not contain only basename metadata")
	}
	archive, err := os.ReadFile(path)
	must(t, err)
	for _, candidate := range [][]byte{f.der, f.key, []byte("BEGIN PRIVATE KEY"), []byte("BEGIN EC PRIVATE KEY"), []byte("BEGIN RSA PRIVATE KEY"), []byte(hex.EncodeToString(f.key))} {
		if bytes.Contains(archive, candidate) || strings.Contains(strings.Join(lines, "\n"), string(candidate)) || strings.Contains(auditText, string(candidate)) {
			t.Fatal("plaintext secret found in archive, progress or audit")
		}
	}
}

func TestRestoreRefusalsLeaveDestinationUntouched(t *testing.T) {
	t.Parallel()
	var (
		f       fixture
		archive string
		raw     []byte
		m       Manifest
		anchor  *sidecars
	)
	withBackupSlot(func() {
		f = newFixture(t, "")
		_, archive = f.pack(t)
		var err error
		raw, err = os.ReadFile(archive)
		must(t, err)
		m, anchor, err = unpack(f.ctx, archive, filepath.Join(t.TempDir(), databaseName), f.vault, false)
		must(t, err)
	})
	t.Run("wrong key", func(t *testing.T) {
		limitBackup(t)
		key := filepath.Join(t.TempDir(), "different-key")
		randomKey(t, key)
		assertRefused(t, f, archive, key, "backup_archive_authentication_failed")
	})
	t.Run("flipped bytes", func(t *testing.T) {
		limitBackup(t)
		// Probe the tar header, manifest/body, database, padding, end marker,
		// and checksum itself. A flip is never repaired by rewriting the file.
		for _, i := range []int{0, 512, len(raw) / 2, len(raw) - 1200, len(raw) - 500, len(raw) - 1} {
			data := bytes.Clone(raw)
			data[i] ^= 1
			path := filepath.Join(t.TempDir(), "flipped")
			must(t, os.WriteFile(path, data, 0o600))
			want := "backup_archive_invalid"
			if i == len(raw)-1 {
				want = "backup_archive_authentication_failed"
			}
			assertRefused(t, f, path, f.keyPath, want)
		}
	})
	t.Run("truncated and extended", func(t *testing.T) {
		limitBackup(t)
		for _, data := range [][]byte{raw[:len(raw)-1], raw[:len(raw)/2], append(bytes.Clone(raw), 0)} {
			path := filepath.Join(t.TempDir(), "damaged")
			must(t, os.WriteFile(path, data, 0o600))
			assertRefused(t, f, path, f.keyPath, "backup_archive_invalid")
		}
	})
	t.Run("valid format with false claims", func(t *testing.T) {
		limitBackup(t)
		for _, tc := range []struct {
			change func(*Manifest)
			code   string
		}{
			{func(m *Manifest) { m.SchemaVersion += 100 }, "backup_schema_unsupported"},
			{func(m *Manifest) { m.ChainHead.Hash = audit.GenesisHash }, "backup_audit_invalid"},
			{func(m *Manifest) { m.SHA256[databaseName] = audit.GenesisHash }, "backup_archive_invalid"},
		} {
			snap := filepath.Join(t.TempDir(), databaseName)
			_, _, err := unpack(f.ctx, archive, snap, f.vault, false)
			must(t, err)
			mut := m
			mut.SHA256 = map[string]string{databaseName: m.SHA256[databaseName], anchorName: m.SHA256[anchorName]}
			tc.change(&mut)
			path := filepath.Join(t.TempDir(), "changed")
			out, err := os.Create(path)
			must(t, err)
			must(t, errors.Join(writeArchive(f.ctx, out, mut, snap, anchor, f.vault), out.Close()))
			assertRefused(t, f, path, f.keyPath, tc.code)
		}
	})
	t.Run("audit row tampered with valid archive checksums", func(t *testing.T) {
		limitBackup(t)
		snap := filepath.Join(t.TempDir(), databaseName)
		_, _, err := unpack(f.ctx, archive, snap, f.vault, false)
		must(t, err)
		db, err := store.OpenExisting(f.ctx, snap)
		must(t, err)
		var trigger string
		must(t, db.SQL().QueryRow(`SELECT sql FROM sqlite_master WHERE name='audit_log_no_update'`).Scan(&trigger))
		_, err = db.SQL().Exec(`DROP TRIGGER audit_log_no_update; UPDATE audit_log SET actor='different' WHERE seq=1; ` + trigger)
		must(t, errors.Join(err, db.Close()))
		mut := m
		sha, err := fileDigest(f.ctx, snap)
		must(t, err)
		mut.SHA256 = map[string]string{databaseName: sha, anchorName: m.SHA256[anchorName]}
		path := filepath.Join(t.TempDir(), "tampered")
		out, err := os.Create(path)
		must(t, err)
		must(t, errors.Join(writeArchive(f.ctx, out, mut, snap, anchor, f.vault), out.Close()))
		assertRefused(t, f, path, f.keyPath, "backup_audit_invalid")
	})
	t.Run("what an archive says about itself", func(t *testing.T) {
		if got, err := ReadManifest(f.ctx, archive); err != nil || got.InstanceID != m.InstanceID || !got.CreatedAt.Equal(m.CreatedAt) {
			t.Fatal("the archive was not recognised", err)
		}
		if _, err := ReadManifest(f.ctx, filepath.Join(t.TempDir(), "absent")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a missing file must be recognised as missing", err)
		}
		if _, err := ReadManifest(f.ctx, f.keyPath); cause.Of(err).Code != "backup_archive_invalid" {
			t.Fatal("another file was read as an archive", err)
		}
	})
	t.Run("existing files", func(t *testing.T) {
		limitBackup(t)
		for _, suffix := range []string{"", "-wal", "-shm", "-journal", ".audit-anchor"} {
			dst := filepath.Join(t.TempDir(), "target.db")
			marker := sha256.Sum256([]byte(suffix))
			must(t, os.WriteFile(dst+suffix, marker[:], 0o600))
			_, err := Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
			if cause.Of(err).Code != "restore_destination_exists" {
				t.Fatalf("expected existing file refusal; got %v", err)
			}
			if !strings.Contains(err.Error(), dst+suffix) || !strings.Contains(err.Error(), RestoreCommand) {
				t.Fatalf("the refusal names neither the file nor the next step: %v", err)
			}
			b, err := os.ReadFile(dst + suffix)
			must(t, err)
			if !bytes.Equal(b, marker[:]) {
				t.Fatal("restore replaced existing evidence")
			}
		}
	})
	t.Run("existing lock contents are unchanged", func(t *testing.T) {
		limitBackup(t)
		dst := filepath.Join(t.TempDir(), "target.db")
		marker := []byte("old lock evidence\n")
		must(t, os.WriteFile(dst+".lock", marker, 0o600))
		_, err := Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk, Own: func(file *os.File) error {
			if filepath.Ext(file.Name()) == ".lock" {
				t.Error("restore tried to change ownership of the pre-existing lock")
			}
			return nil
		}})
		must(t, err)
		got, err := os.ReadFile(dst + ".lock")
		must(t, err)
		if !bytes.Equal(got, marker) {
			t.Fatal("restore rewrote pre-existing lock evidence")
		}
	})
	t.Run("instance lock held", func(t *testing.T) {
		limitBackup(t)
		dst := filepath.Join(t.TempDir(), "target.db")
		lock, err := instancelock.Acquire(dst + ".lock")
		must(t, err)
		defer lock.Release()
		_, err = Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
		if !errors.Is(err, instancelock.ErrHeld) {
			t.Fatalf("want lock refusal, got %v", err)
		}
		for _, p := range []string{dst, dst + ".audit-anchor"} {
			if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("restore wrote state despite lock")
			}
		}
	})
}

func assertRefused(t *testing.T, f fixture, archive, key, code string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "not-created")
	_, err := Restore(f.ctx, RestoreOptions{Database: filepath.Join(dir, "target.db"), From: archive, KEKFile: key, Clock: f.clk})
	if cause.Of(err).Code != code {
		t.Fatalf("wanted %s, got %v (%s)", code, err, cause.Of(err).Code)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refusal modified destination")
	}
	if strings.Contains(err.Error(), archive) || strings.Contains(err.Error(), key) {
		t.Fatal("refusal exposed a path")
	}
}

func TestRetentionOnlyPrunesReadableNamedArchivesForThisInstance(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, old := f.pack(t)
	f.clk.Advance(time.Hour)
	_, next := f.pack(t)
	other := newFixture(t, f.out)
	_, otherPath := other.pack(t)
	unrelated := filepath.Join(f.out, "keep-this")
	must(t, os.WriteFile(unrelated, []byte("unrelated"), 0o600))
	unreadable := strings.Replace(old, filepath.Base(old)[len(filepath.Base(old))-32:], "000000000000000000000000.vbackup", 1)
	must(t, os.WriteFile(unreadable, []byte("no manifest"), 0o600))
	f.clk.Advance(time.Hour)
	_, current, _ := f.make(t, 1)
	for _, p := range []string{old, next} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("old archive remained: %v", err)
		}
	}
	for _, p := range []string{current, otherPath, unrelated, unreadable} {
		_, err := os.Stat(p)
		must(t, err)
	}
}

func TestVerifyDistinguishesAStorageFailureFromADamagedBackup(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, archive := f.pack(t)
	dst := filepath.Join(t.TempDir(), "missing", "db")
	_, _, err := verify(f.ctx, f.clk, archive, dst, f.vault, false)
	if cause.Of(err).Code != "backup_file_failed" || !errors.Is(err, os.ErrNotExist) || strings.Contains(err.Error(), dst) {
		t.Fatalf("wrong diagnosis for a missing extraction directory: %v", err)
	}
}

func TestRetentionAfterClockCorrection(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, future := f.pack(t)
	f.clk.StepBack(48 * time.Hour)
	_, first, _ := f.make(t, 1)
	if _, err := os.Stat(first); err != nil {
		t.Fatal("retention discarded the just-verified archive after a clock correction", err)
	}
	f.clk.Advance(time.Hour)
	_, latest, _ := f.make(t, 1)
	for _, file := range []string{future, latest} {
		_, err := os.Stat(file)
		must(t, err)
	}
	if _, err := os.Stat(first); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("normal retention on the corrected clock did not resume")
	}
	for range 3 {
		f.clk.StepBack(24 * time.Hour)
		_, justSaved, _ := f.make(t, 1)
		files, err := os.ReadDir(f.out)
		must(t, err)
		if len(files) != 2 {
			t.Fatalf("after another clock reversal got %d backups, want one current and one future", len(files))
		}
		for _, path := range []string{future, justSaved} {
			_, err := os.Stat(path)
			must(t, err)
		}
	}
}

const brokenIssuingRequest = `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca_broken','broken','','lab',0);
		INSERT INTO issuing_ca_profiles(ca_profile_id,kind,policy) VALUES('ca_broken','subordinate','{}');
		INSERT INTO issuing_ca_requests(ca_profile_id,generation,csr_der,key_secret_id,issuer_url,crl_url)
		SELECT 'ca_broken',1,X'00',id,'','' FROM secrets WHERE object_id='generated-test-key'`

func TestBackupRefusesAnIssuingKeyThatWouldPreventRollback(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	_, good := f.pack(t)
	f.clk.Advance(time.Hour)
	// A damaged pending request does not prevent opening the installation key.
	// But neither restore path can use a snapshot containing it.
	_, err := f.db.SQL().ExecContext(f.ctx, brokenIssuingRequest)
	must(t, err)

	// An earlier version still wrote such an archive. The restore refuses it.
	snapshot := filepath.Join(t.TempDir(), databaseName)
	m, anchor, err := unpack(f.ctx, good, snapshot, f.vault, false)
	must(t, err)
	old, err := store.OpenExisting(f.ctx, snapshot)
	must(t, err)
	_, err = old.SQL().ExecContext(f.ctx, brokenIssuingRequest)
	must(t, err)
	must(t, old.Close())
	m.SHA256[databaseName], err = fileDigest(f.ctx, snapshot)
	must(t, err)
	from := filepath.Join(t.TempDir(), "earlier")
	must(t, os.WriteFile(from, writeTestArchive(t, f, m, snapshot, anchor, f.vault), 0o600))
	assertRefused(t, f, from, f.keyPath, "restore_issuing_ca_key_unavailable")

	rec, err := Create(f.ctx, CreateOptions{Database: f.dbPath, Out: f.out, Keep: 1, Clock: f.clk, ServerVersion: "test", KEKFile: f.keyPath})
	if cause.Of(err).Code != "restore_issuing_ca_key_unavailable" || rec.Name != "" {
		t.Fatalf("unrestorable backup reported as verified: %q, %v", rec.Name, err)
	}
	files, err := os.ReadDir(f.out)
	must(t, err)
	if len(files) != 1 || files[0].Name() != filepath.Base(good) {
		t.Fatal("last good backup displaced")
	}
}

func TestRetentionAtTheSameClockReading(t *testing.T) {
	limitBackup(t)
	for _, lowerName := range []bool{false, true} {
		f := newFixture(t, "")
		_, first := f.pack(t)
		_, second := f.pack(t)
		published := filepath.Base(max(first, second))
		if lowerName {
			published = filepath.Base(min(first, second))
		}
		existing, err := os.ReadDir(f.out)
		must(t, err)
		path := filepath.Join(f.out, published)
		info, err := os.Stat(path)
		must(t, err)
		sum, err := fileDigest(f.ctx, path)
		must(t, err)
		pass := retention{dir: f.out, instance: f.id, existing: existing, published: Record{CreatedAt: f.clk.Now(), Name: published},
			verified: &sidecars{archiveInfo: info, archiveSHA256: sum}}
		n, err := pass.prune(f.ctx, 1)
		must(t, err)
		files, err := os.ReadDir(f.out)
		must(t, err)
		if n != 1 || len(files) != 1 || files[0].Name() != published {
			t.Errorf("same timestamp removed %d, kept %v, want only %s", n, files, published)
		}
	}
}

func TestRetentionKeepsNewestWithinEachGroup(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	var history []string
	for range 5 {
		_, path := f.pack(t)
		history = append(history, path)
		f.clk.Advance(time.Hour)
	}
	f.clk.StepBack(3*time.Hour + 30*time.Minute)
	_, current, _ := f.make(t, 2)
	// Published at 01:30. Keep 01:00 and the two latest future dates.
	files, err := os.ReadDir(f.out)
	must(t, err)
	if len(files) != 4 {
		t.Fatalf("want two groups of two, got %v", files)
	}
	for _, path := range []string{history[1], current, history[3], history[4]} {
		_, err := os.Stat(path)
		must(t, err)
	}
}

func TestRetentionRequiresTheVerifiedPublication(t *testing.T) {
	limitBackup(t)
	for _, fault := range []string{"truncated", "missing", "same size", "identical replacement", "unrecorded successor", "damaged successor"} {
		t.Run(fault, func(t *testing.T) {
			f := newFixture(t, "")
			_, good, _ := f.make(t, 0)
			before, err := fileDigest(f.ctx, good)
			must(t, err)
			f.clk.Advance(time.Hour)
			var published string
			opt := CreateOptions{Database: f.dbPath, Out: f.out, KEKFile: f.keyPath, Keep: 1, Clock: f.clk, ServerVersion: "test"}
			opt.Progress = func(line string) {
				if name, ok := strings.CutPrefix(line, "Verified archive published: "); ok {
					published = filepath.Join(f.out, name)
				}
				if line != "Backup recorded in the live audit log." {
					return
				}
				switch fault {
				case "truncated":
					must(t, os.Truncate(published, 0))
				case "missing":
					must(t, os.Remove(published))
				case "unrecorded successor":
					must(t, os.Remove(published))
					f.clk.Advance(time.Hour)
					f.pack(t)
				case "damaged successor":
					must(t, os.Remove(published))
					f.clk.Advance(time.Hour)
					_, next, _ := f.make(t, 0)
					data, err := os.ReadFile(next)
					must(t, err)
					data[len(data)/2] ^= 1
					must(t, os.WriteFile(next, data, 0o600))
				default:
					data, err := os.ReadFile(published)
					must(t, err)
					if fault == "same size" {
						data[len(data)/2] ^= 1
					} else {
						must(t, os.Remove(published))
					}
					must(t, os.WriteFile(published, data, 0o600))
				}
			}
			rec, err := Create(f.ctx, opt)
			if cause.Of(err).Code != "backup_retention_failed" || rec.Name != filepath.Base(published) || !strings.Contains(err.Error(), "could no longer be verified") {
				t.Errorf("missing retention warning for %q: %v", rec.Name, err)
			}
			if after, err := fileDigest(f.ctx, good); err != nil || after != before {
				t.Fatalf("last intact backup lost: %v", err)
			}
		})
	}
}

func TestRetentionOverlappingPublications(t *testing.T) {
	limitBackup(t)
	for _, tc := range []struct {
		beforeAudit, backwards bool
	}{{}, {beforeAudit: true}, {backwards: true}} {
		f := newFixture(t, "")
		// Finish the second run before the first can prune. Distinct times
		// make the expected result independent of random archive names.
		var second string
		first, err := Create(f.ctx, CreateOptions{Database: f.dbPath, Out: f.out, KEKFile: f.keyPath,
			Keep: 1, Clock: f.clk, ServerVersion: "test", Progress: func(line string) {
				if tc.beforeAudit && strings.HasPrefix(line, "Verified archive published: ") ||
					!tc.beforeAudit && line == "Backup recorded in the live audit log." {
					if tc.backwards {
						f.clk.StepBack(time.Hour)
					} else {
						f.clk.Advance(time.Hour)
					}
					_, second, _ = f.make(t, 1)
				}
			}})
		must(t, err)
		_, err = os.Stat(second)
		must(t, err)
		_, err = os.Stat(filepath.Join(f.out, first.Name))
		if tc.backwards && err != nil || !tc.backwards && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first publication after overlapping pass (%+v): %v", tc, err)
		}
	}
}

func TestRestorePre0008SuspendsHostsBeforeEnablingDelivery(t *testing.T) {
	limitBackup(t)
	f := newFixtureAt(t, "", 7)
	for _, stmt := range []string{
		`INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con_old','worker','worker','device.invalid',443,'lab',0)`,
		`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca_old','CA','','lab',0)`,
		`INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms) VALUES('crt_old','cert','[]','ca_old','{}','lab',0)`,
		`INSERT INTO consumers(id,name,adapter,connection_profile_id,environment,created_ms) VALUES('cn_old','device','worker','con_old','lab',0)`,
		`INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('ver_old','crt_old','ord_old','','','','',0,1,'',0)`,
		`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,next_run_ms,created_ms,updated_ms) VALUES('job_old','deploy','old','deployment','dep_old','succeeded',0,0,0)`,
		`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,stage,state,job_id,created_ms,updated_ms) VALUES('dep_old','ver_old','cn_old','crt_old','verified','succeeded','job_old',0,0)`,
		`INSERT INTO worker_hosts(id,hostname,address,environment,fingerprint,state,created_ms,csr,connection_id,receipt_digest) VALUES
			('wrk_delivered','delivered.test','127.0.0.1','lab','delivered','active',0,X'','con_old','old-receipt'),
			('wrk_unused','unused.test','127.0.0.1','lab','unused','active',0,X'',NULL,NULL),
			('wrk_pending','pending.test','127.0.0.1','lab','pending','pending',0,X'01',NULL,'pending-receipt')`,
		`INSERT INTO worker_operations(id,call_key,host_id,job_id,delivery_id,state,operation,offered_ms,reported_status) VALUES
			('op_old','old','wrk_delivered','job_old','dep_old','reported','{"kind":"import_pfx"}',0,'ok'),
			('op_unused','unused','wrk_unused','job_old','dep_old','offered','{"kind":"import_pfx"}',0,'')`,
	} {
		_, err := f.db.SQL().ExecContext(f.ctx, stmt)
		must(t, err)
	}
	_, archive, _ := f.make(t, 0)
	dst := filepath.Join(t.TempDir(), "restored.db")
	m, err := Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	if m.SchemaVersion != 7 {
		t.Fatalf("expected a schema 7 backup, got %d", m.SchemaVersion)
	}
	db, err := store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	for _, want := range []struct{ id, state, reason, mode string }{
		{"wrk_delivered", "active", "host_suspended_after_restore", "deliver"},
		{"wrk_unused", "active", "host_suspended_after_restore", "inspect"},
		{"wrk_pending", "revoked", "", "inspect"},
	} {
		var state, reason, mode string
		var renewed, csr int
		var noReceipt bool
		must(t, db.SQL().QueryRowContext(f.ctx, `SELECT state,suspension_reason,mode,last_renewed_ms,length(csr),receipt_digest IS NULL FROM worker_hosts WHERE id=?`, want.id).
			Scan(&state, &reason, &mode, &renewed, &csr, &noReceipt))
		if state != want.state || reason != want.reason || mode != want.mode || renewed != 0 || csr != 0 || !noReceipt {
			t.Errorf("%s: state=%s reason=%s mode=%s renewed=%d csr bytes=%d no receipt=%t", want.id, state, reason, mode, renewed, csr, noReceipt)
		}
	}
	var state string
	must(t, db.SQL().QueryRowContext(f.ctx, `SELECT state FROM worker_operations WHERE id='op_unused'`).Scan(&state))
	if state != "unknown" {
		t.Fatalf("restore left an offer in %s", state)
	}
}

func TestRestoreOlderSchemaWithoutMigrating(t *testing.T) {
	limitBackup(t)
	f := newFixtureAt(t, "", 3)
	older, err := store.SchemaVersion(f.ctx, f.db.SQL())
	must(t, err)
	if older != 3 {
		t.Fatalf("the fixture did not start at schema 3: %d", older)
	}
	_, err = f.db.SQL().ExecContext(f.ctx, `INSERT INTO connection_profiles(id,name,adapter,host,port,environment,created_ms) VALUES('con_old','Old connection','test','device.invalid',443,'lab',0)`)
	must(t, err)
	_, archive, _ := f.make(t, 0)
	dst := filepath.Join(t.TempDir(), "restored.db")
	_, err = Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	db, err := store.OpenSnapshot(f.ctx, dst)
	must(t, err)
	version, err := store.SchemaVersion(f.ctx, db.SQL())
	must(t, err)
	var state string
	err = db.SQL().QueryRowContext(f.ctx, `SELECT state FROM alerts WHERE object_id='con_old' AND condition=?`, ConditionNotContacted).Scan(&state)
	must(t, errors.Join(err, db.Close()))
	if state != "open" {
		t.Fatalf("restored connection alert state: %q", state)
	}
	if version != older {
		t.Fatalf("restore changed schema from %d to %d", older, version)
	}
	db, err = store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	policy, err := store.GetPolicy(f.ctx, db.SQL())
	must(t, err)
	if policy.BackupMaxAgeDays != 7 {
		t.Fatal("normal startup did not migrate backup policy")
	}
}
