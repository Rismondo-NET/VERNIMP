package erasure

import (
	"bytes"
	"database/sql"
	"errors"
	"os"
	"testing"
)

func TestIncompleteLedgerBackup(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string][]byte{"empty": {}, "short": []byte(header[:2]), "partial": []byte(header + "partial")} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			must(t, os.WriteFile(l.path, raw, 0600))
			_, err := Snapshot(l.ctx, l.db, l.db.Path(), l.ks.Vault)
			if !errors.Is(err, ErrLedger) {
				t.Error("snapshot did not reject incomplete ledger", err)
			}
			valid := []byte(header)
			err = l.db.Tx(l.ctx, func(tx *sql.Tx) error { return CheckPublication(l.ctx, tx, l.db.Path(), l.ks.Vault, valid) })
			if !errors.Is(err, ErrLedger) {
				t.Error("publication did not reject incomplete ledger", err)
			}
			got, err := os.ReadFile(l.path)
			must(t, err)
			if !bytes.Equal(got, raw) {
				t.Fatal("backup altered ledger")
			}
		})
	}
}

func TestExistingIntentIncompleteTail(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	key := l.key()
	stop := errors.New("stop after recording intent")
	if err := l.erase(stop, key); !errors.Is(err, stop) || !l.present(key) {
		t.Fatal("expected rolled-back delete")
	}
	valid, err := os.ReadFile(l.path)
	must(t, err)
	must(t, os.WriteFile(l.path, append(bytes.Clone(valid), "partial"...), 0600))
	must(t, l.erase(nil, key))
	got, err := os.ReadFile(l.path)
	must(t, err)
	if !bytes.Equal(got, valid) || l.present(key) {
		t.Fatal("existing intent did not leave a complete ledger")
	}
	snapshot, err := Snapshot(l.ctx, l.db, l.db.Path(), l.ks.Vault)
	must(t, err)
	if !bytes.Equal(snapshot, valid) {
		t.Fatal("backup lost a complete entry")
	}
	must(t, l.db.Tx(l.ctx, func(tx *sql.Tx) error {
		return CheckPublication(l.ctx, tx, l.db.Path(), l.ks.Vault, snapshot)
	}))
}
