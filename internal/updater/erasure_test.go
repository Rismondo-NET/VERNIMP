package updater

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Exercise the helper's actual staging and proof on Windows too. Only the
// outer Linux-only directory flush and service management are omitted.
func TestRollbackErasureStagingAndProof(t *testing.T) {
	limitRollback(t)
	ctx := t.Context()
	l := newLab(t)
	v, err := vault.Load(l.key, 1)
	must(t, err)
	ks := &keystore.Keystore{Vault: v, Clock: l.clk}
	id, err := ks.Put(ctx, l.db.SQL(), store.NewID("ord"), keystore.PurposeCertificateKey, vault.SecretString("synthetic"))
	must(t, err)
	rec, err := backup.Create(ctx, backup.CreateOptions{Database: l.dbPath, Out: l.dir, KEKFile: l.key, Clock: l.clk, ServerVersion: l.tx.Version})
	must(t, err)
	stage := func() (backup.RestoreOptions, archiveHead) {
		t.Helper()
		opt := backup.RestoreOptions{Database: filepath.Join(t.TempDir(), "database"), RollbackDatabase: l.dbPath, From: filepath.Join(l.dir, rec.Name), KEKFile: l.key, Clock: l.clk}
		m, err := backup.RestoreUpdate(ctx, opt, l.instance, l.tx.Version)
		must(t, err)
		return opt, archiveHead{m.InstanceID, m.SchemaVersion, m.ChainHead.Seq, m.ChainHead.Hash}
	}
	prove := func(path string, h archiveHead, want string) {
		t.Helper()
		facts := &Facts{}
		classifyLive(ctx, path, h, facts)
		if facts.Class != want {
			t.Fatalf("class %q, want %q", facts.Class, want)
		}
	}
	first, h := stage()
	prove(first.Database, h, "backup")
	// No audit witness yet: even a plausible interrupted append must stop
	// both staging and resuming, without repairing the operator's file.
	ledger := l.dbPath + erasure.Suffix
	partial := []byte("VERNIMP erasures 1\nsec_ab")
	must(t, os.WriteFile(ledger, partial, 0o600))
	incomplete := first
	incomplete.Database = filepath.Join(t.TempDir(), "database")
	if _, err := backup.RestoreUpdate(ctx, incomplete, l.instance, l.tx.Version); !errors.Is(err, erasure.ErrLedger) {
		t.Errorf("incomplete ledger during fresh rollback: %v", err)
	}
	if err := backup.ResumeUpdateErasures(ctx, first); !errors.Is(err, erasure.ErrLedger) {
		t.Errorf("incomplete ledger during resumed rollback: %v", err)
	}
	got, err := os.ReadFile(ledger)
	must(t, err)
	if string(got) != string(partial) {
		t.Fatal("offline rollback modified a partial ledger")
	}
	must(t, os.Remove(ledger))
	// What the certificate deletion does, run by the candidate release.
	k := erasure.Key{SecretID: id, Fingerprint: "fp-invented"}
	must(t, l.db.Tx(ctx, func(tx *sql.Tx) error {
		if err := erasure.Record(ctx, tx, l.dbPath, ks, l.aud, []erasure.Key{k}); err != nil {
			return err
		}
		if err := store.DeleteSecret(ctx, tx, id); err != nil {
			return err
		}
		return l.aud.AppendTx(ctx, tx, erasure.ErasedEvent("usr_test", "cert_test", k))
	}))
	prove(l.dbPath, h, "new")
	must(t, l.db.Close())
	// A valid old archive must not override a surviving audit witness.
	must(t, os.Rename(ledger, ledger+".saved"))
	missing := first
	missing.Database = filepath.Join(t.TempDir(), "database")
	if _, err = backup.RestoreUpdate(ctx, missing, l.instance, l.tx.Version); !errors.Is(err, erasure.ErrLedger) {
		t.Fatalf("missing ledger during fresh rollback: %v", err)
	}
	if err = backup.ResumeUpdateErasures(ctx, first); !errors.Is(err, erasure.ErrLedger) {
		t.Fatalf("missing ledger during resumed rollback: %v", err)
	}
	must(t, os.Rename(ledger+".saved", ledger))
	second, _ := stage()
	for _, opt := range []backup.RestoreOptions{first, second} {
		if opt.Database == second.Database && auditCount(t, ctx, opt.Database, "key.erasure_reapplied") != 1 {
			t.Fatal("fresh rollback did not replay before publication")
		}
		must(t, backup.ResumeUpdateErasures(ctx, opt))
		prove(opt.Database, h, "backup")
		db, err := store.OpenSnapshot(ctx, opt.Database)
		must(t, err)
		if _, err = store.GetSecret(ctx, db.SQL(), id); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("rollback resurrected key")
		}
		_, err = audit.New(db, l.clk).Head(ctx)
		must(t, err)
		must(t, db.Close())
		if auditCount(t, ctx, opt.Database, "key.erasure_reapplied") != 1 {
			t.Fatal("incorrect replay count")
		}
	}
}
