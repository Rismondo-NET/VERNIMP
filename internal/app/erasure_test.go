package app

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestErasureOnActualStartupAndRestore(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newInitializedSite(t)
	a := s.open()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	id, err := a.Keys.Put(ctx, a.DB.SQL(), store.NewID("ord"), keystore.PurposeCertificateKey, vault.SecretString("test only"))
	check(err)
	dir := t.TempDir()
	r, err := backup.Create(ctx, backup.CreateOptions{Database: s.cfg.Database, KEKFile: s.cfg.KEKFile, Clock: s.clk, Out: dir, ServerVersion: "test"})
	check(err)
	// The intent becomes durable, then the transaction fails.
	interrupted := errors.New("interrupted")
	err = a.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := erasure.Record(ctx, tx, a.DB.Path(), a.Keys, a.Audit, []erasure.Key{{SecretID: id, Fingerprint: "fp-invented"}}); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("interrupt: %v", err)
	}
	_, err = store.GetSecret(ctx, a.DB.SQL(), id)
	check(err)
	check(a.Close())
	assertStart := func() {
		t.Helper()
		a := s.open()
		defer a.Close()
		if _, err = store.GetSecret(ctx, a.DB.SQL(), id); !errors.Is(err, store.ErrNotFound) {
			t.Fatal("erased key present at startup")
		}
		var n int
		check(a.DB.SQL().QueryRow(`SELECT count(*) FROM audit_log WHERE action='key.erasure_reapplied' AND object_id=?`, id).Scan(&n))
		if n != 1 {
			t.Fatalf("got %d replay events", n)
		}
		_, err = a.Audit.Head(ctx)
		check(err)
	}
	assertStart()
	assertStart()
	ledger := s.read(s.cfg.Database + erasure.Suffix)
	s.cfg.Database = filepath.Join(t.TempDir(), "restored.db")
	check(os.WriteFile(s.cfg.Database+erasure.Suffix, ledger, 0o600))
	_, err = backup.Restore(ctx, backup.RestoreOptions{Database: s.cfg.Database, KEKFile: s.cfg.KEKFile, From: filepath.Join(dir, r.Name), Clock: s.clk})
	check(err)
	assertStart()
	// A damaged ledger does not stop the start (product rule 2): one alert,
	// nothing deleted, and deletion and backup refuse until it is repaired.
	a = s.open()
	pending, err := a.Keys.Put(ctx, a.DB.SQL(), store.NewID("ord"), keystore.PurposeCertificateKey, vault.SecretString("test only"))
	check(err)
	err = a.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := erasure.Record(ctx, tx, a.DB.Path(), a.Keys, a.Audit, []erasure.Key{{SecretID: pending}}); err != nil {
			return err
		}
		return interrupted
	})
	if !errors.Is(err, interrupted) {
		t.Fatalf("interrupt: %v", err)
	}
	// Queue notifications locally without starting a sender or configuring an endpoint.
	_, err = a.DB.SQL().Exec(`INSERT INTO notification_channels(id,name,kind,settings) VALUES ('ch','Synthetic','webhook','{}');
		INSERT INTO notification_rules(id,name,spec,since_ms) VALUES ('rule','Every change','{"events":["failure","warning","resolved"],"delivery":"immediately"}',0);
		INSERT INTO notification_rule_channels(rule_id,channel_id) VALUES ('rule','ch')`)
	check(err)
	checkNotifications := func(a *App, open, resolved int) {
		t.Helper()
		var states, openings, resolutions int
		check(a.DB.SQL().QueryRow(`SELECT count(*) FROM notification_alert_state WHERE object_type=? AND object_id=? AND condition=?`, erasure.AlertObjectType, erasure.AlertObjectID, erasure.ConditionInvalid).Scan(&states))
		check(a.DB.SQL().QueryRow(`SELECT count(*) FILTER (WHERE event IN ('failure','warning')), count(*) FILTER (WHERE event='resolved')
			FROM notification_outbox WHERE channel_id='ch' AND json_extract(payload,'$.cause.code')=?`, erasure.ConditionInvalid).Scan(&openings, &resolutions))
		if states != open || openings != 1 || resolutions != resolved {
			t.Errorf("notification state=%d opened=%d resolved=%d, want %d/1/%d", states, openings, resolutions, open, resolved)
		}
	}
	check(a.Close())
	intact := s.read(s.cfg.Database + erasure.Suffix)
	damaged := append([]byte(nil), intact...)
	damaged[len(damaged)-3] ^= 1 // the last entry's authentication no longer matches
	check(os.WriteFile(s.cfg.Database+erasure.Suffix, damaged, 0o600))
	openAlerts := func(a *App) int {
		t.Helper()
		var n int
		check(a.DB.SQL().QueryRow(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, erasure.ConditionInvalid).Scan(&n))
		return n
	}
	for range 2 {
		a = s.open()
		checkNotifications(a, 1, 0)
		if openAlerts(a) != 1 {
			t.Fatal("want exactly one alert about the damaged ledger")
		}
		if _, err = store.GetSecret(ctx, a.DB.SQL(), pending); err != nil {
			t.Fatalf("a key was deleted on the strength of a damaged ledger: %v", err)
		}
		err = a.DB.Tx(ctx, func(tx *sql.Tx) error {
			return erasure.Record(ctx, tx, a.DB.Path(), a.Keys, a.Audit, []erasure.Key{{SecretID: pending}})
		})
		if !errors.Is(err, erasure.ErrLedger) {
			t.Fatalf("deletion with a damaged ledger: %v", err)
		}
		if _, err = backup.Create(ctx, backup.CreateOptions{Database: s.cfg.Database, KEKFile: s.cfg.KEKFile, Clock: s.clk, Out: t.TempDir(), ServerVersion: "test"}); !errors.Is(err, erasure.ErrLedger) {
			t.Fatalf("backup with a damaged ledger: %v", err)
		}
		check(a.Close())
	}
	// The intact ledger is put back: the next start completes the intent and
	// closes the alert.
	check(os.WriteFile(s.cfg.Database+erasure.Suffix, intact, 0o600))
	a = s.open()
	defer a.Close()
	if _, err = store.GetSecret(ctx, a.DB.SQL(), pending); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the pending intent was not completed after the repair")
	}
	checkNotifications(a, 0, 1)
	if openAlerts(a) != 0 {
		t.Fatal("the alert stayed open after the repair")
	}
	_, err = a.Audit.Head(ctx)
	check(err)
}
