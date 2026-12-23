package erasure

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type lab struct {
	t              *testing.T
	ctx            context.Context
	db             *store.DB
	ks             *keystore.Keystore
	aud            *audit.Writer
	instance, path string
	kek            []byte
}

func newLab(t *testing.T) *lab {
	t.Helper()
	kek := make([]byte, vault.KeySize)
	_, err := rand.Read(kek)
	must(t, err)
	return newLabWith(t, kek)
}

func newLabWith(t *testing.T, kek []byte) *lab {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "state.db")
	dbfixture.Seed(t, path)
	db, err := store.Open(ctx, path)
	must(t, err)
	t.Cleanup(func() { _ = db.Close() })
	v, err := vault.New(1, kek)
	must(t, err)
	clk := clock.NewFake(time.Unix(100, 0))
	ks := &keystore.Keystore{Vault: v, Clock: clk}
	must(t, ks.CheckKEK(ctx, db))
	instance := store.NewID("inst")
	must(t, store.CreateInstance(ctx, db.SQL(), instance, clk.Now()))
	return &lab{t, ctx, db, ks, audit.New(db, clk), instance, path + Suffix, kek}
}

func (l *lab) key() Key {
	l.t.Helper()
	id, err := l.ks.Put(l.ctx, l.db.SQL(), store.NewID("ord"), keystore.PurposeCertificateKey, vault.SecretString("invented test key"))
	must(l.t, err)
	return Key{SecretID: id, VersionID: store.NewID("ver"), Fingerprint: "fp-test"}
}

// erase does what the certificate deletion does: record, delete, audit, in
// one transaction. fail, if set, makes the transaction fail after the intent.
func (l *lab) erase(fail error, keys ...Key) error {
	return l.db.Tx(l.ctx, func(tx *sql.Tx) error {
		if err := Record(l.ctx, tx, l.db.Path(), l.ks, l.aud, keys); err != nil {
			return err
		}
		if fail != nil {
			return fail
		}
		for _, k := range keys {
			if err := store.ReleaseKey(l.ctx, tx, k.SecretID); err != nil {
				return err
			}
			if err := store.DeleteSecret(l.ctx, tx, k.SecretID); err != nil {
				return err
			}
			if err := l.aud.AppendTx(l.ctx, tx, ErasedEvent("usr_test", "cert_test", k)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (l *lab) count(query string, args ...any) int {
	l.t.Helper()
	var n int
	must(l.t, l.db.SQL().QueryRowContext(l.ctx, query, args...).Scan(&n))
	return n
}

func (l *lab) present(k Key) bool {
	l.t.Helper()
	_, err := store.GetSecret(l.ctx, l.db.SQL(), k.SecretID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		l.t.Fatal(err)
	}
	return err == nil
}

func (l *lab) entries() int {
	l.t.Helper()
	x, err := read(l.path, l.instance, l.ks.Vault)
	must(l.t, err)
	return len(x.keys)
}

var errInterrupted = errors.New("interrupted after the intent")

// An intent that became durable stands when its transaction fails. The next
// start completes it once, and a later deletion neither repeats nor loses it.
func TestInterruptedIntentIsCompletedOnce(t *testing.T) {
	l := newLab(t)
	k := l.key()
	if err := l.erase(errInterrupted, k); !errors.Is(err, errInterrupted) {
		t.Fatalf("interrupt: %v", err)
	}
	if !l.present(k) || l.entries() != 1 {
		t.Fatal("the failed transaction must leave the key and its intent")
	}
	for range 2 {
		must(t, Replay(l.ctx, l.db, l.ks, l.aud))
	}
	if l.present(k) {
		t.Fatal("the intent was not completed")
	}
	if n := l.count(`SELECT count(*) FROM audit_log WHERE action=? AND object_id=?`, ActionReapplied, k.SecretID); n != 1 {
		t.Fatalf("%d completions recorded", n)
	}
	// The next deletion appends exactly one entry and completes its own key.
	next := l.key()
	must(t, l.erase(nil, next))
	if l.present(next) || l.entries() != 2 {
		t.Fatalf("second deletion: present %v, %d entries", l.present(next), l.entries())
	}
	_, err := l.aud.Verify(l.ctx)
	must(t, err)
}

// A deletion that is retried after its intent stood is recorded once; an
// earlier intent of another key is completed by the later deletion.
func TestLaterDeletionCompletesEarlierIntent(t *testing.T) {
	l := newLab(t)
	first, second := l.key(), l.key()
	if err := l.erase(errInterrupted, first); !errors.Is(err, errInterrupted) {
		t.Fatal(err)
	}
	must(t, l.erase(nil, second))
	if l.present(first) || l.present(second) {
		t.Fatal("a key is still there")
	}
	if l.entries() != 2 {
		t.Fatalf("%d entries", l.entries())
	}
	// Retrying the first deletion does not add an entry.
	if err := l.erase(errInterrupted, second); err == nil {
		t.Fatal("a key that is gone was deleted again")
	}
	if l.entries() != 2 {
		t.Fatal("a retried deletion appended again")
	}
}

// Replay releases every reference to exactly the recorded key, so no foreign
// key stops it, and leaves the records and other keys in place.
func TestReplayReleasesReferencesToTheKey(t *testing.T) {
	l := newLab(t)
	k, other := l.key(), l.key()
	_, err := l.db.SQL().ExecContext(l.ctx, `INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms,source) VALUES('ca','ca','','lab',0,'manual');
		INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,environment,created_ms,archived,paused) VALUES('cert','invented','[]','ca','{}','lab',0,1,1);
		INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			VALUES('ver_a','cert','req_a','','',?1,'fp-a',0,0,'01',0),('ver_b','cert','ord_b','','',?2,'fp-b',0,0,'02',0);
		INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms) VALUES('ord_a','cert','job_a','ca','valid',?1,0,0);
		INSERT INTO manual_certificate_profiles(certificate_id,subject) VALUES('cert','{}');
		INSERT INTO manual_certificate_requests(id,certificate_id,csr_der,key_secret_id,created_ms,version_id) VALUES('req_a','cert',X'01',?1,0,'ver_a')`,
		k.SecretID, other.SecretID)
	must(t, err)
	if err := l.erase(errInterrupted, k); !errors.Is(err, errInterrupted) {
		t.Fatal(err)
	}
	must(t, Replay(l.ctx, l.db, l.ks, l.aud))
	if l.present(k) || !l.present(other) {
		t.Fatal("wrong key deleted")
	}
	if n := l.count(`SELECT count(*) FROM versions WHERE key_secret_id=?`, k.SecretID) + l.count(`SELECT count(*) FROM acme_orders WHERE key_secret_id=?`, k.SecretID) +
		l.count(`SELECT count(*) FROM manual_certificate_requests`); n != 0 {
		t.Fatalf("%d references are left", n)
	}
	if l.count(`SELECT count(*) FROM versions WHERE key_secret_id=?`, other.SecretID) != 1 || l.count(`SELECT count(*) FROM versions`) != 2 ||
		l.count(`SELECT count(*) FROM certificates WHERE archived=1`) != 1 {
		t.Fatal("the records that stay changed")
	}
	if l.count(`SELECT count(*) FROM pragma_foreign_key_check`) != 0 {
		t.Fatal("broken references")
	}
}

// A ledger that cannot be trusted deletes nothing, not even the key of a valid
// intent before the damage, and one alert is open. The start goes on degraded;
// deletion refuses. Once the intact ledger is back, the next start closes the
// alert and completes the intent.
func TestUntrustedLedgerRefusesAndDeletesNothing(t *testing.T) {
	for _, mode := range []string{"forged", "truncated", "reordered", "missing", "other installation", "edited line"} {
		t.Run(mode, func(t *testing.T) {
			l := newLab(t)
			first, second, pending := l.key(), l.key(), l.key()
			must(t, l.erase(nil, first))
			must(t, l.erase(nil, second))
			if err := l.erase(errInterrupted, pending); !errors.Is(err, errInterrupted) {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(l.path)
			must(t, err)
			intact := bytes.Clone(raw)
			lines := bytes.SplitAfter(raw[len(header):], []byte{'\n'})
			switch mode {
			case "forged":
				raw[len(header)+len(lines[0])-3] ^= 1
			case "truncated":
				raw = raw[:len(header)+len(lines[0])]
			case "reordered":
				raw = append([]byte(header), bytes.Join([][]byte{lines[1], lines[0], lines[2]}, nil)...)
			case "missing":
				must(t, os.Remove(l.path))
			case "edited line":
				raw = bytes.Replace(raw, []byte(" fp-test "), []byte(" fp-tost "), 1)
			case "other installation":
				// The same key-encryption key, another installation.
				other := newLabWith(t, l.kek)
				must(t, other.erase(nil, other.key()))
				raw, err = os.ReadFile(other.path)
				must(t, err)
			}
			if mode != "missing" {
				must(t, os.WriteFile(l.path, raw, 0o600))
			}
			if degraded, err := Start(l.ctx, l.db, l.ks, l.aud); err != nil || !degraded {
				t.Fatalf("start with an untrusted ledger: degraded %v, %v", degraded, err)
			}
			if err := Replay(l.ctx, l.db, l.ks, l.aud); !errors.Is(err, ErrLedger) {
				t.Fatalf("not refused: %v", err)
			}
			if !l.present(pending) {
				t.Fatal("a key was deleted on the strength of an untrusted ledger")
			}
			if l.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, ConditionInvalid) != 1 ||
				l.count(`SELECT count(*) FROM audit_log WHERE action='alert.opened' AND object_id=?`, AlertObjectID) != 1 {
				t.Fatal("want exactly one alert")
			}
			// A deletion is refused too, and records nothing.
			if err := l.erase(nil, pending); !errors.Is(err, ErrLedger) {
				t.Fatalf("deletion with an untrusted ledger: %v", err)
			}
			if !l.present(pending) {
				t.Fatal("a refused deletion deleted the key")
			}
			// The intact ledger is put back.
			must(t, os.WriteFile(l.path, intact, 0o600))
			if degraded, err := Start(l.ctx, l.db, l.ks, l.aud); err != nil || degraded {
				t.Fatalf("start with the intact ledger: degraded %v, %v", degraded, err)
			}
			if l.present(pending) {
				t.Fatal("the pending intent was not completed after the repair")
			}
			if l.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, ConditionInvalid) != 0 {
				t.Fatal("the alert stayed open after the repair")
			}
		})
	}
}

func TestLedgerFileGuards(t *testing.T) {
	l := newLab(t)
	refuse := func(path string) {
		t.Helper()
		if _, err := read(path, l.instance, l.ks.Vault); !errors.Is(err, ErrLedger) {
			t.Fatal("expected refusal of unsafe ledger")
		}
	}
	refuse(t.TempDir())
	for _, mode := range []os.FileMode{os.ModeSymlink, os.ModeNamedPipe, os.ModeDevice, os.ModeSocket, os.ModeDir} {
		if safeMode(mode|0o600, true) || safeMode(mode|0o600, false) {
			t.Errorf("accepted non-regular mode %v", mode)
		}
	}
	must(t, os.WriteFile(l.path, []byte(header), 0o600))
	_, err := read(l.path, l.instance, l.ks.Vault)
	must(t, err)
	// Windows may require special privileges to create symlinks. Exercise
	// both mode policies everywhere, and the actual Unix files on Linux.
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644} {
		if safeMode(mode, false) || !safeMode(mode, true) {
			t.Errorf("unexpected permission policy for %v", mode)
		}
		if runtime.GOOS != "windows" {
			must(t, os.Chmod(l.path, mode))
			refuse(l.path)
		}
	}
	if runtime.GOOS != "windows" {
		must(t, os.Chmod(l.path, 0o600))
		must(t, os.Symlink(l.path, l.path+".link"))
		refuse(l.path + ".link")
	}
	must(t, os.Link(l.path, l.path+".second"))
	refuse(l.path)
	must(t, os.Remove(l.path+".second"))
	_, err = read(l.path, l.instance, l.ks.Vault)
	must(t, err)
	must(t, os.Truncate(l.path, MaxSize+1))
	refuse(l.path)
}

func TestLedgerEntryGuards(t *testing.T) {
	l := newLab(t)
	k := l.key()
	// Authenticate both entries so a MAC failure cannot mask a duplicate.
	dup, err := empty().entries(l.instance, l.ks.Vault, []Key{k, k}, 1)
	must(t, err)
	long := append(bytes.Repeat([]byte("a"), maxLine+1), '\n')
	for _, body := range [][]byte{dup, long} {
		must(t, os.WriteFile(l.path, append([]byte(header), body...), 0o600))
		if _, err := read(l.path, l.instance, l.ks.Vault); !errors.Is(err, ErrLedger) {
			t.Fatal("accepted duplicate or oversized line")
		}
	}
	if _, err := parse(append([]byte(header), long[:maxLine]...), l.instance, l.ks.Vault); err != nil {
		t.Fatal("rejected a partial line at the byte limit")
	}
	full := empty()
	full.valid = MaxSize
	path := filepath.Join(t.TempDir(), "full")
	if err := full.appendIntents(path, l.instance, l.ks.Vault, []Key{k}, 1); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatal("expected capacity refusal before writing")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created file despite size limit")
	}
}

func TestCheckCandidateInstanceRead(t *testing.T) {
	t.Run("missing instance row", func(t *testing.T) {
		l := newLab(t)
		_, err := l.db.SQL().Exec("DELETE FROM instance")
		must(t, err)
		must(t, empty().checkCandidate(l.ctx, l.db.Path(), l.instance))
	})
	t.Run("missing instance with deletion", func(t *testing.T) {
		l := newLab(t)
		must(t, l.erase(nil, l.key()))
		_, err := l.db.SQL().Exec("DELETE FROM instance")
		must(t, err)
		if !errors.Is(empty().checkCandidate(l.ctx, l.db.Path(), l.instance), ErrLedger) {
			t.Fatal("missing instance hid a deletion")
		}
	})
	t.Run("blank instance with deletion", func(t *testing.T) {
		l := newLab(t)
		must(t, l.erase(nil, l.key()))
		_, err := l.db.SQL().Exec("UPDATE instance SET instance_id=''")
		must(t, err)
		if !errors.Is(empty().checkCandidate(l.ctx, l.db.Path(), l.instance), ErrLedger) {
			t.Fatal("blank instance hid a deletion")
		}
	})
	t.Run("different installation", func(t *testing.T) {
		l := newLab(t)
		must(t, l.erase(nil, l.key()))
		must(t, empty().checkCandidate(l.ctx, l.db.Path(), store.NewID("inst")))
	})
	t.Run("corrupt instance page", func(t *testing.T) {
		l := newLab(t)
		must(t, l.erase(nil, l.key()))
		must(t, checkpoint(l.ctx, l.db))
		var page, size int
		must(t, l.db.SQL().QueryRow("SELECT rootpage FROM main.sqlite_schema WHERE name='instance'").Scan(&page))
		must(t, l.db.SQL().QueryRow("PRAGMA page_size").Scan(&size))
		data, err := os.ReadFile(l.db.Path())
		must(t, err)
		path := filepath.Join(t.TempDir(), "candidate.db")
		must(t, os.WriteFile(path, data, 0600))
		if !errors.Is(empty().checkCandidate(l.ctx, path, l.instance), ErrLedger) {
			t.Fatal("fixture did not retain the deletion witness")
		}
		// Invalidate only the instance b-tree in a disposable copy. The
		// schema, migration register and audit witness must remain readable.
		offset := (page - 1) * size
		if page <= 1 || size <= 0 || offset >= len(data) || data[offset] != 13 {
			t.Fatal("expected a leaf table page")
		}
		data[offset] = 0
		must(t, os.WriteFile(path, data, 0600))
		db, err := store.OpenSnapshot(l.ctx, path)
		must(t, err)
		must(t, db.Tx(l.ctx, func(tx *sql.Tx) error {
			return store.CheckNoSplitAttempt(l.ctx, tx, true)
		}))
		_, _, readErr := store.GetInstance(l.ctx, db.SQL())
		var code interface{ Code() int }
		if !errors.As(readErr, &code) || code.Code()&255 != 11 || !errors.Is(empty().checkHistory(l.ctx, db.SQL()), ErrLedger) {
			t.Fatal("expected isolated SQLite corruption with a readable deletion witness")
		}
		must(t, db.Close())
		if err := empty().checkCandidate(l.ctx, path, l.instance); err == nil {
			t.Fatal("rollback permitted after SQLite corruption")
		} else if err != errRollbackCandidate {
			t.Fatal("unreadable instance did not block rollback with a fixed error")
		}
	})
	t.Run("instance schema change in WAL", func(t *testing.T) {
		l := newLab(t)
		must(t, checkpoint(l.ctx, l.db))
		_, err := l.db.SQL().Exec("ALTER TABLE instance RENAME COLUMN created_ms TO missing_created_ms")
		must(t, err)
		wal, err := os.Lstat(l.db.Path() + "-wal")
		must(t, err)
		if !wal.Mode().IsRegular() || wal.Size() == 0 {
			t.Fatal("expected a populated WAL")
		}
		if err := empty().checkCandidate(l.ctx, l.db.Path(), l.instance); err == nil {
			t.Fatal("rollback permitted after instance read error with WAL")
		} else if err != errRollbackCandidate {
			t.Fatal("instance read error with WAL did not block rollback")
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		l := newLab(t)
		ctx, cancel := context.WithCancel(l.ctx)
		cancel()
		if !errors.Is(empty().checkCandidate(ctx, l.db.Path(), l.instance), context.Canceled) {
			t.Fatal("lost cancellation")
		}
		if !errors.Is(empty().checkCandidate(ctx, filepath.Join(t.TempDir(), "missing.db"), l.instance), context.Canceled) {
			t.Fatal("lost cancellation before recovery")
		}
	})
	t.Run("register conflict", func(t *testing.T) {
		l := newLab(t)
		_, err := l.db.SQL().Exec("ALTER TABLE split_attempts RENAME TO unavailable_attempts")
		must(t, err)
		if !errors.Is(empty().checkCandidate(l.ctx, l.db.Path(), l.instance), store.ErrConflict) {
			t.Fatal("lost register conflict")
		}
	})
}

func TestCheckCandidateStandaloneDamage(t *testing.T) {
	l := newLab(t)
	path := filepath.Join(t.TempDir(), "candidate.db")
	must(t, empty().checkCandidate(l.ctx, path, l.instance))
	must(t, os.WriteFile(path, bytes.Repeat([]byte("damaged"), 128), 0600))
	must(t, empty().checkCandidate(l.ctx, path, l.instance))
	must(t, os.WriteFile(path+"-wal", []byte("incomplete"), 0600))
	if err := empty().checkCandidate(l.ctx, path, l.instance); !errors.Is(err, errRollbackCandidate) {
		t.Fatal("damaged database with a WAL treated as a standalone file")
	}
}

func TestCheckCandidateUnreadableWAL(t *testing.T) {
	l := newLab(t)
	must(t, checkpoint(l.ctx, l.db))
	raw, err := os.ReadFile(l.db.Path())
	must(t, err)
	path := filepath.Join(t.TempDir(), "candidate.db")
	must(t, os.WriteFile(path, raw, 0600))
	must(t, empty().checkCandidate(l.ctx, path, l.instance))
	// A directory at the WAL name cannot be a committed recovery log.
	// A failed open must never look like proof that there was no witness.
	must(t, os.Mkdir(path+"-wal", 0700))
	if err := empty().checkCandidate(l.ctx, path, l.instance); err == nil {
		t.Fatal("rollback permitted with unreadable WAL")
	} else if !errors.Is(err, errRollbackCandidate) {
		t.Fatal("unreadable sidecar did not block rollback with a safe error")
	}
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(raw, after) {
		t.Fatal("inspection changed the candidate")
	}
}

func TestCheckCandidateReadsWALWitness(t *testing.T) {
	l := newLab(t)
	k := l.key()
	l.db.SQL().SetMaxOpenConns(1)
	_, err := l.db.SQL().Exec(`PRAGMA wal_autocheckpoint=0`)
	must(t, err)
	must(t, checkpoint(l.ctx, l.db))
	before, err := os.ReadFile(l.db.Path())
	must(t, err)
	must(t, l.erase(nil, k))
	after, err := os.ReadFile(l.db.Path())
	must(t, err)
	wal, err := os.Stat(l.db.Path() + "-wal")
	must(t, err)
	if wal.Size() == 0 || !bytes.Equal(before, after) {
		t.Fatal("fixture: deletion witness must be in WAL only")
	}
	if err := empty().checkCandidate(l.ctx, l.db.Path(), l.instance); !errors.Is(err, ErrLedger) {
		t.Fatalf("missed candidate WAL witness: %v", err)
	}
	intact, err := read(l.path, l.instance, l.ks.Vault)
	must(t, err)
	must(t, intact.checkCandidate(l.ctx, l.db.Path(), l.instance))
}

func TestInvalidIncompleteTail(t *testing.T) {
	l := newLab(t)
	for name, tail := range map[string][]byte{"oversized": bytes.Repeat([]byte("a"), maxLine+1), "binary": {'s', 0, 0xff}, "punctuation": []byte("sec_!")} {
		t.Run(name, func(t *testing.T) {
			raw := append([]byte(header), tail...)
			must(t, os.WriteFile(l.path, raw, 0o600))
			if _, err := parse(raw, l.instance, l.ks.Vault); !errors.Is(err, ErrLedger) {
				t.Error("accepted invalid tail")
			}
			if degraded, err := Start(l.ctx, l.db, l.ks, l.aud); err != nil || !degraded {
				t.Errorf("expected degraded startup: %v, %v", degraded, err)
			}
			got, err := os.ReadFile(l.path)
			must(t, err)
			if !bytes.Equal(got, raw) {
				t.Fatal("changed an untrusted file")
			}
		})
	}
}

func TestStartPreservesWitnessedPartialEntry(t *testing.T) {
	l := newLab(t)
	must(t, l.erase(nil, l.key()))
	raw, err := os.ReadFile(l.path)
	must(t, err)
	cut := raw[:len(raw)-1]
	must(t, os.WriteFile(l.path, cut, 0o600))
	if degraded, err := Start(l.ctx, l.db, l.ks, l.aud); err != nil || !degraded {
		t.Fatal("missing a committed witness must degrade startup")
	}
	got, err := os.ReadFile(l.path)
	must(t, err)
	if !bytes.Equal(got, cut) {
		t.Fatal("discarded an entry before checking history")
	}
}

// A live append interrupted before commitment is repaired on startup.
func TestInterruptedAppendIsIgnoredAndRepaired(t *testing.T) {
	l := newLab(t)
	first := l.key()
	must(t, l.erase(nil, first))
	raw, err := os.ReadFile(l.path)
	must(t, err)
	torn := l.key()
	half, err := read(l.path, l.instance, l.ks.Vault)
	must(t, err)
	line, err := half.entries(l.instance, l.ks.Vault, []Key{torn}, 1)
	must(t, err)
	must(t, os.WriteFile(l.path, append(append([]byte{}, raw...), line[:len(line)/2]...), 0o600))
	if degraded, err := Start(l.ctx, l.db, l.ks, l.aud); err != nil || degraded {
		t.Fatalf("start after interrupted append: %v, %v", degraded, err)
	}
	clean, err := os.ReadFile(l.path)
	must(t, err)
	if !bytes.Equal(clean, raw) {
		t.Error("startup left the incomplete tail on disk")
	}
	if !l.present(torn) || l.entries() != 1 {
		t.Fatal("an unfinished append was treated as an intent")
	}
	next := l.key()
	must(t, l.erase(nil, next))
	after, err := os.ReadFile(l.path)
	must(t, err)
	if !bytes.HasPrefix(after, raw) || bytes.Contains(after, line[:len(line)/2]) || l.entries() != 2 || l.present(next) {
		t.Fatal("the next append did not cut off the unfinished one")
	}
	// An interrupted creation of the file is no ledger yet.
	fresh := newLab(t)
	must(t, os.WriteFile(fresh.path, []byte(header[:5]), 0o600))
	must(t, Replay(fresh.ctx, fresh.db, fresh.ks, fresh.aud))
	clean, err = os.ReadFile(fresh.path)
	must(t, err)
	if string(clean) != header {
		t.Error("startup did not finish the interrupted header")
	}
	must(t, fresh.erase(nil, fresh.key()))
	if fresh.entries() != 1 {
		t.Fatal("the ledger was not created over an interrupted creation")
	}
}

// Restore uses one history only: the longer of the archive's and the
// destination's, if one begins with the other.
func TestRestoreRequiresOneHistoryAndPreservesAbsentTip(t *testing.T) {
	l := newLab(t)
	k := l.key()
	if err := l.erase(errInterrupted, k); !errors.Is(err, errInterrupted) {
		t.Fatal(err)
	}
	prefix, err := os.ReadFile(l.path)
	must(t, err)
	// A key this database never had, recorded by a later deletion.
	absent := Key{SecretID: store.NewID("sec"), Fingerprint: "fp-absent"}
	x, err := read(l.path, l.instance, l.ks.Vault)
	must(t, err)
	must(t, x.appendIntents(l.path, l.instance, l.ks.Vault, []Key{absent}, 2))
	longer, err := os.ReadFile(l.path)
	must(t, err)
	other := filepath.Join(t.TempDir(), "destination")
	start, err := parse([]byte(header), l.instance, l.ks.Vault)
	must(t, err)
	must(t, start.appendIntents(other+Suffix, l.instance, l.ks.Vault, []Key{absent}, 0))
	if _, err = Restore(l.ctx, l.db, l.ks.Vault, l.aud, longer, other, false, nil); !errors.Is(err, ErrLedger) {
		t.Fatalf("two histories: %v", err)
	}
	if !l.present(k) {
		t.Fatal("a refused restore deleted a key")
	}
	if _, err = Restore(l.ctx, l.db, l.ks.Vault, l.aud, longer[:len(longer)-1], other, false, nil); !errors.Is(err, ErrLedger) {
		t.Fatalf("an archive with an unfinished entry: %v", err)
	}
	must(t, os.WriteFile(other+Suffix, prefix, 0o600))
	newer, err := Restore(l.ctx, l.db, l.ks.Vault, l.aud, longer, other, false, nil)
	must(t, err)
	got, err := os.ReadFile(other + Suffix)
	must(t, err)
	if newer || !bytes.Equal(got, longer) {
		t.Fatal("the archive did not extend the shorter ledger")
	}
	must(t, Replay(l.ctx, l.db, l.ks, l.aud))
	if l.count(`SELECT count(*) FROM audit_log WHERE action=?`, ActionReapplied) != 1 || l.count(`SELECT count(*) FROM audit_log WHERE action=?`, ActionPreserved) != 1 {
		t.Fatal("want one completion and one preserved tip")
	}
	must(t, os.WriteFile(l.path, prefix, 0o600))
	if err = Replay(l.ctx, l.db, l.ks, l.aud); !errors.Is(err, ErrLedger) {
		t.Fatalf("a ledger that lost its tail: %v", err)
	}
}

func TestSecureDeleteOnPooledWriters(t *testing.T) {
	l := newLab(t)
	existing, err := store.OpenExisting(l.ctx, l.db.Path())
	must(t, err)
	defer existing.Close()
	for _, db := range []*store.DB{l.db, existing} {
		for range 4 {
			conn, err := db.SQL().Conn(l.ctx)
			must(t, err)
			defer conn.Close()
			var enabled int
			must(t, conn.QueryRowContext(l.ctx, `PRAGMA secure_delete`).Scan(&enabled))
			if enabled != 1 {
				t.Fatal("secure_delete is off")
			}
		}
	}
}

func TestRecordRefusesBeforeWritingAnything(t *testing.T) {
	l := newLab(t)
	k := l.key()
	wrong := newLab(t)
	if err := l.db.Tx(l.ctx, func(tx *sql.Tx) error { return Record(l.ctx, tx, l.db.Path(), wrong.ks, l.aud, []Key{k}) }); !errors.Is(err, keystore.ErrWrongKEK) {
		t.Fatalf("wrong key-encryption key: %v", err)
	}
	check, err := store.FirstSecret(l.ctx, l.db.SQL(), keystore.PurposeKEKCheck)
	must(t, err)
	for _, bad := range []Key{{check.ID, "", ""}, {k.SecretID, "two words", ""}, {k.SecretID, "", "line\nbreak"}, {"sec_short", "", ""}, {store.NewID("sec"), "", ""}} {
		if l.erase(nil, bad) == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if _, err = os.Lstat(l.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused deletion wrote an intent")
	}
	if l.count(`SELECT count(*) FROM secrets`) != 2 {
		t.Fatal("a refused deletion deleted a secret")
	}
}

func (l *lab) checkPublicAlert(condition string) {
	l.t.Helper()
	if l.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open' AND message<>'' AND instr(message,?)=0`, condition, l.db.Path()) != 1 {
		l.t.Errorf("%s: missing alert or exposed database path", condition)
	}
	if l.count(`SELECT count(*) FROM audit_log WHERE action='alert.opened' AND object_id=? AND json_extract(detail,'$.condition')=? AND instr(detail,?)=0`, AlertObjectID, condition, l.db.Path()) != 1 {
		l.t.Errorf("%s: missing audit row or exposed database path", condition)
	}
}

func TestInvalidLedgerAlertHasNoPath(t *testing.T) {
	l := newLab(t)
	diagnostic := &os.PathError{Op: "open", Path: l.db.Path(), Err: errors.New("synthetic driver detail")}
	err := Report(l.ctx, l.db, l.aud, errors.Join(ErrLedger, diagnostic))
	if !errors.Is(err, ErrLedger) || !errors.Is(err, diagnostic) || err.Error() != ErrLedger.Error() {
		t.Fatal("missing ledger failure or exposed diagnostic")
	}
	l.checkPublicAlert(ConditionInvalid)
	for _, failure := range []error{diagnostic, errors.Join(errWALUnconfirmed, diagnostic)} {
		msg := checkpointMessage(failure)
		if strings.Contains(msg, diagnostic.Path) || strings.Contains(msg, diagnostic.Err.Error()) {
			t.Fatal("checkpoint alert exposed a diagnostic")
		}
	}
}

// A WAL that cannot be emptied after a committed deletion opens one alert; the
// next confirmed emptying, at the next deletion or start, closes it.
func TestUnconfirmedWALTruncationOpensAndClosesAlert(t *testing.T) {
	l := newLab(t)
	must(t, l.erase(nil, l.key()))
	reader, err := store.OpenReadOnly(l.ctx, l.db.Path())
	must(t, err)
	defer reader.Close()
	tx, err := reader.SQL().BeginTx(l.ctx, nil)
	must(t, err)
	defer tx.Rollback()
	var n int
	must(t, tx.QueryRow(`SELECT count(*) FROM secrets`).Scan(&n))
	l.db.SQL().SetMaxOpenConns(1)
	_, err = l.db.SQL().Exec(`PRAGMA busy_timeout(1)`)
	must(t, err)
	must(t, l.erase(nil, l.key()))
	for range 2 {
		if err := Truncate(l.ctx, l.db, l.aud); err == nil {
			t.Fatal("a busy WAL was reported as emptied")
		}
	}
	if l.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, ConditionWALUnconfirmed) != 1 ||
		l.count(`SELECT count(*) FROM audit_log WHERE action='alert.opened'`) != 1 {
		t.Fatal("want one open alert")
	}
	l.checkPublicAlert(ConditionWALUnconfirmed)
	must(t, tx.Rollback())
	// The next start retries and closes it.
	must(t, Replay(l.ctx, l.db, l.ks, l.aud))
	if l.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, ConditionWALUnconfirmed) != 0 {
		t.Fatal("the alert did not close")
	}
}

func TestStartStopsWhenLedgerAlertCannotBeRecorded(t *testing.T) {
	l := newLab(t)
	must(t, os.WriteFile(l.path, []byte("damaged\n"), 0o600))
	_, err := l.db.SQL().Exec(`CREATE TRIGGER reject_alert BEFORE INSERT ON alerts BEGIN SELECT RAISE(ABORT,'alert unavailable'); END`)
	must(t, err)
	degraded, err := Start(l.ctx, l.db, l.ks, l.aud)
	if degraded || !errors.Is(err, errAlertNotRecorded) {
		t.Fatalf("expected startup to stop on alert failure: degraded %v, %v", degraded, err)
	}
}

// Only a damaged ledger lets the start go on. A verified entry that names a
// secret which is not a certificate key is a state the server must not run
// on: the start stops, nothing is deleted, and no ledger alert claims damage.
func TestStartStopsWhenAVerifiedEntryNamesAnotherSecret(t *testing.T) {
	l := newLab(t)
	id, err := l.ks.Put(l.ctx, l.db.SQL(), store.NewID("dns"), keystore.PurposeDNSCredential, vault.SecretString("invented dns credential"))
	must(t, err)
	current, err := read(l.path, l.instance, l.ks.Vault)
	must(t, err)
	must(t, current.appendIntents(l.path, l.instance, l.ks.Vault, []Key{{SecretID: id}}, 1))
	degraded, err := Start(l.ctx, l.db, l.ks, l.aud)
	if err == nil || degraded || errors.Is(err, ErrLedger) {
		t.Fatalf("start went on: degraded %v, %v", degraded, err)
	}
	if !l.present(Key{SecretID: id}) {
		t.Fatal("a secret that is not a certificate key was deleted")
	}
	if l.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, ConditionInvalid) != 0 {
		t.Fatal("a sound ledger was reported as damaged")
	}
}
