package erasure

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// convert gives the database of l a new instance and a new key-encryption key,
// as the conversion of an installation does, and leaves the ledger alone.
func convert(l *lab) (previous Owner) {
	l.t.Helper()
	previous = Owner{l.instance, l.ks.Vault}
	kek := make([]byte, vault.KeySize)
	_, err := rand.Read(kek)
	must(l.t, err)
	v, err := vault.New(1, kek)
	must(l.t, err)
	l.instance = store.NewID("inst")
	_, err = l.db.SQL().ExecContext(l.ctx, `UPDATE instance SET instance_id=?`, l.instance)
	must(l.t, err)
	_, err = l.db.SQL().ExecContext(l.ctx, `DELETE FROM secrets`)
	must(l.t, err)
	l.ks = &keystore.Keystore{Vault: v, Clock: l.ks.Clock}
	must(l.t, l.ks.CheckKEK(l.ctx, l.db))
	return previous
}

func (l *lab) read() []byte {
	l.t.Helper()
	raw, err := os.ReadFile(l.path)
	must(l.t, err)
	return raw
}

func TestAdopt(t *testing.T) {
	l := newLab(t)
	keys := []Key{l.key(), l.key(), l.key()}
	must(t, l.erase(nil, keys[:2]...))
	must(t, l.erase(nil, keys[2]))
	before := l.read()
	previous := convert(l)
	own := Owner{l.instance, l.ks.Vault}
	if _, err := Verify(l.ctx, l.db.SQL(), l.db.Path(), own); !errors.Is(err, ErrLedger) {
		t.Fatal("the new identity accepted the old binding")
	}
	if got, err := Verify(l.ctx, l.db.SQL(), l.db.Path(), previous); err != nil || !slices.Equal(got, keys) || !bytes.Equal(l.read(), before) {
		t.Fatal("the unchanged ledger did not verify", err)
	}
	must(t, Adopt(l.ctx, l.db, previous, l.ks.Vault, l.aud))
	after := l.read()
	if n := l.count(`SELECT count(*) FROM audit_log WHERE action=?`, ActionAdopted); n != 1 {
		t.Fatalf("%d records of the takeover", n)
	}
	if got, err := Verify(l.ctx, l.db.SQL(), l.db.Path(), own); err != nil || !slices.Equal(got, keys) {
		t.Fatal("entries lost", err)
	}
	// Only the last field, the authentication, differs.
	a, b := bytes.Fields(before), bytes.Fields(after)
	if len(a) != len(b) || len(before) != len(after) {
		t.Fatal("different shape")
	}
	for i := range a {
		if last := i > 2 && (i-3)%5 == 4; bytes.Equal(a[i], b[i]) == last {
			t.Fatalf("field %d: %s became %s", i, a[i], b[i])
		}
	}
	// A repeated start changes nothing, and the ledger can be extended.
	must(t, Adopt(l.ctx, l.db, previous, l.ks.Vault, l.aud))
	if !bytes.Equal(l.read(), after) {
		t.Fatal("adopted twice")
	}
	must(t, Replay(l.ctx, l.db, l.ks, l.aud))
	must(t, l.erase(nil, l.key()))
	if l.entries() != 4 {
		t.Fatal("the adopted ledger could not be extended")
	}
	// The old file must not come back: it lacks the later deletion.
	must(t, os.WriteFile(l.path, before, 0o600))
	must(t, Adopt(l.ctx, l.db, previous, l.ks.Vault, l.aud))
	if !bytes.Equal(l.read(), before) {
		t.Fatal("adopted an outdated ledger")
	}
	if degraded, err := Start(l.ctx, l.db, l.ks, l.aud); err != nil || !degraded {
		t.Fatal("an outdated ledger was not reported")
	}
}

// The event names a ledger from before the conversion, never one that the
// tenant started itself.
func TestAdoptRecordsAnInterruptedTakeoverOnce(t *testing.T) {
	l := newLab(t)
	completed := func() {
		must(t, l.aud.Append(l.ctx, audit.Event{Actor: "system:migration", Action: "migration.completed", ObjectType: "split_attempt", ObjectID: "attempt"}))
	}
	events := func(when string, want int) {
		t.Helper()
		own := Owner{l.instance, l.ks.Vault}
		for range 2 {
			must(t, Adopt(l.ctx, l.db, own, l.ks.Vault, l.aud))
			if n := l.count(`SELECT count(*) FROM audit_log WHERE action=?`, ActionAdopted); n != want {
				t.Fatalf("%s: %d records of the takeover", when, n)
			}
		}
	}
	must(t, l.erase(nil, l.key()))
	events("never converted", 0)
	previous := Owner{l.instance, l.ks.Vault}
	file := l.read()
	completed()
	must(t, os.Remove(l.path))
	events("missing ledger", 0)
	must(t, os.WriteFile(l.path, file[:len(file)-4], 0o600))
	events("torn ledger", 0)
	must(t, os.WriteFile(l.path, file, 0o600))
	events("handed over without the event", 1)
	convert(l)
	must(t, Adopt(l.ctx, l.db, previous, l.ks.Vault, l.aud))
	if !bytes.Equal(l.read(), file) || l.count(`SELECT count(*) FROM audit_log WHERE action=?`, ActionAdopted) != 1 {
		t.Fatal("the previous identity counted after the recorded takeover")
	}

	l = newLab(t)
	completed()
	must(t, l.erase(nil, l.key()))
	events("first deletion after the conversion", 0)
}

func TestAdoptRefusesOtherLedgers(t *testing.T) {
	for name, change := range map[string]func([]byte) []byte{
		"changed":   func(b []byte) []byte { b[len(header)+5] ^= 1; return b },
		"shortened": func(b []byte) []byte { return b[:bytes.LastIndexByte(b[:len(b)-1], '\n')+1] },
		"torn":      func(b []byte) []byte { return b[:len(b)-4] },
		"foreign":   nil,
		"missing":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			must(t, l.erase(nil, l.key(), l.key()))
			previous := convert(l)
			switch name {
			case "foreign":
				previous.Instance = store.NewID("inst")
			case "missing":
				must(t, os.Remove(l.path))
			default:
				must(t, os.WriteFile(l.path, change(l.read()), 0o600))
			}
			before, _ := os.ReadFile(l.path)
			must(t, Adopt(l.ctx, l.db, previous, l.ks.Vault, l.aud))
			if after, _ := os.ReadFile(l.path); !bytes.Equal(before, after) {
				t.Fatal("an untrusted ledger was rewritten")
			}
			if degraded, err := Start(l.ctx, l.db, l.ks, l.aud); err != nil || !degraded {
				t.Fatal("an untrusted ledger was not reported", err)
			}
		})
	}
}

// An interrupted takeover can be finished from every state it leaves, and only
// from the ledger that was verified.
func TestFinishAdoption(t *testing.T) {
	l := newLab(t)
	must(t, l.erase(nil, l.key(), l.key()))
	previous := convert(l)
	before := l.read()
	v, err := CheckAdoption(l.ctx, l.db.SQL(), l.db.Path(), previous, l.ks.Vault)
	must(t, err)
	if !bytes.Equal(l.read(), before) {
		t.Fatal("the check changed the ledger")
	}
	stale, kept := filepath.Join(filepath.Dir(l.path), copyPrefix+"77"), filepath.Join(filepath.Dir(l.path), copyPrefix+"note")
	must(t, os.WriteFile(stale, before[:30], 0o600))
	must(t, os.WriteFile(kept, nil, 0o600))
	for range 2 {
		must(t, v.Finish(l.db.Path()))
		state, err := Check(l.ctx, l.db.SQL(), l.db.Path(), l.ks.Vault)
		if err != nil || state != v.State() {
			t.Fatal("the takeover left another state", err)
		}
	}
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an interrupted copy stayed", err)
	}
	if _, err := os.Lstat(kept); err != nil {
		t.Fatal("an unrelated file was removed", err)
	}
	for name, raw := range map[string][]byte{"shortened": before[:len(before)-1], "empty": nil} {
		must(t, os.WriteFile(l.path, raw, 0o600))
		if err := v.Finish(l.db.Path()); !errors.Is(err, ErrLedger) {
			t.Fatalf("%s: replaced another ledger: %v", name, err)
		}
	}
	must(t, os.Remove(l.path))
	if err := v.Finish(l.db.Path()); !errors.Is(err, ErrLedger) {
		t.Fatal("created a ledger that was gone", err)
	}
	if _, err := CheckAdoption(l.ctx, l.db.SQL(), l.db.Path(), previous, l.ks.Vault); !errors.Is(err, ErrLedger) {
		t.Fatal("accepted a missing ledger", err)
	}
}

func TestVerifyReportsPendingDeletion(t *testing.T) {
	l := newLab(t)
	interrupted := errors.New("interrupted")
	if err := l.erase(interrupted, l.key()); !errors.Is(err, interrupted) {
		t.Fatal(err)
	}
	own := Owner{l.instance, l.ks.Vault}
	if _, err := Verify(l.ctx, l.db.SQL(), l.db.Path(), own); !errors.Is(err, ErrPending) {
		t.Fatal("a deletion in progress was accepted", err)
	}
	must(t, Replay(l.ctx, l.db, l.ks, l.aud))
	if got, err := Verify(l.ctx, l.db.SQL(), l.db.Path(), own); err != nil || len(got) != 1 {
		t.Fatal("a completed deletion was refused", err)
	}
}
