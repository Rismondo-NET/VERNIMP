package lifecycle

import (
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/erasure"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (r certificateDeletion) ledger() string { return r.db.Path() + erasure.Suffix }

func (r certificateDeletion) keysLeft() int {
	r.t.Helper()
	n := 0
	for _, id := range r.keys {
		if _, err := store.GetSecret(r.t.Context(), r.db.SQL(), id); err == nil {
			n++
		} else if !errors.Is(err, store.ErrNotFound) {
			r.t.Fatal(err)
		}
	}
	return n
}

func (r certificateDeletion) actions(action string) int {
	r.t.Helper()
	return r.count(`SELECT count(*) FROM audit_log WHERE action=?`, action)
}

// The deletion records each key in the ledger before deleting it, and audits
// each key next to the certificate.
func TestDeleteCertificateRecordsEveryKey(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	r.must(r.as(authz.Admin).DeleteCertificate(r.confirmedPerson(false), gone, r.review()))
	raw, err := os.ReadFile(r.ledger())
	r.must(err)
	for _, id := range r.keys {
		if n := r.count(`SELECT count(*) FROM audit_log WHERE action=? AND object_id=? AND actor='usr_admin' AND json_extract(detail,'$.certificate')=?`,
			erasure.ActionErased, id, gone); n != 1 {
			t.Errorf("key %s: %d audit rows", id, n)
		}
		if !contains(raw, id) {
			t.Errorf("key %s is not in the ledger", id)
		}
	}
	if r.actions("certificate.deleted") != 1 || r.actions(erasure.ActionErased) != 3 || r.keysLeft() != 0 {
		t.Fatal("wrong record of the deletion")
	}
	if contains(raw, "Name of") {
		t.Fatal("the ledger holds a certificate name")
	}
}

func contains(raw []byte, s string) bool { return len(s) > 0 && strings.Contains(string(raw), s) }

// A transaction that fails after the intent is durable: the intent stands and
// is completed at once. The certificate stays archived without keys, and a
// second deletion completes it.
func TestDeleteCertificateInterruptedAfterIntentIsCompleted(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	admin := r.as(authz.Admin)
	r.exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_log WHEN NEW.action='key.erased' BEGIN SELECT RAISE(ABORT,'no audit'); END`)
	if err := admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()); err == nil {
		t.Fatal("the deletion went through")
	}
	r.exec(`DROP TRIGGER fail`)
	if r.keysLeft() != 0 || r.actions(erasure.ActionReapplied) != 3 || r.actions("certificate.deleted") != 0 {
		t.Fatalf("not completed: %d keys left", r.keysLeft())
	}
	c, err := store.GetCertificate(t.Context(), r.db.SQL(), gone)
	r.must(err)
	if c.Deleted || !c.Archived {
		t.Fatalf("certificate afterwards: %+v", c)
	}
	plan, err := admin.CertificateDeletion(t.Context(), gone)
	r.must(err)
	if plan.Keys != 0 || len(plan.Versions) != 2 {
		t.Fatalf("plan afterwards: %+v", plan)
	}
	r.must(admin.DeleteCertificate(r.confirmedPerson(false), gone, plan.Review))
	if c, err := store.GetCertificate(t.Context(), r.db.SQL(), gone); err != nil || !c.Deleted {
		t.Fatalf("second deletion: %+v, %v", c, err)
	}
	if r.count(`SELECT count(*) FROM pragma_foreign_key_check`) != 0 {
		t.Fatal("broken references")
	}
}

// With no keys left to record, a deletion still checks the ledger. Repairing
// the file and retrying without a restart also completes an unrelated intent.
func TestDeleteCertificateWithoutKeysRechecksLedger(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	ctx := t.Context()
	admin := r.as(authz.Admin)
	var pending string
	r.must(r.db.SQL().QueryRow(`SELECT key_secret_id FROM versions WHERE id='ver_other'`).Scan(&pending))
	interrupt := func(ids ...string) {
		t.Helper()
		var erase []erasure.Key
		for _, id := range ids {
			erase = append(erase, erasure.Key{SecretID: id})
		}
		interrupted := errors.New("interrupted")
		err := r.db.Tx(ctx, func(tx *sql.Tx) error {
			if err := erasure.Record(ctx, tx, r.db.Path(), r.s.Keys, r.s.Audit, erase); err != nil {
				return err
			}
			return interrupted
		})
		if !errors.Is(err, interrupted) {
			t.Fatal(err)
		}
	}
	interrupt(r.keys...)
	r.must(erasure.Replay(ctx, r.db, r.s.Keys, r.s.Audit))
	if r.keysLeft() != 0 {
		t.Fatal("expected a certificate with no keys left")
	}
	interrupt(pending)
	intact, err := os.ReadFile(r.ledger())
	r.must(err)
	r.must(os.WriteFile(r.ledger(), []byte("damaged\n"), 0o600))
	if err := admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()); !errors.Is(err, ErrConflict) {
		t.Fatalf("keyless deletion with damaged ledger: %v", err)
	}
	if r.actions("certificate.deleted") != 0 || r.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, erasure.ConditionInvalid) != 1 {
		t.Fatal("expected a refused deletion and one alert")
	}
	_, err = store.GetSecret(ctx, r.db.SQL(), pending)
	r.must(err)
	r.must(os.WriteFile(r.ledger(), intact, 0o600))
	r.must(admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()))
	if _, err = store.GetSecret(ctx, r.db.SQL(), pending); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pending key after repair: %v", err)
	}
	if r.actions("certificate.deleted") != 1 || r.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, erasure.ConditionInvalid) != 0 {
		t.Fatal("expected a completed deletion and a closed alert")
	}
}

// A crash between the durable intent and the commit: nothing completes it in
// this process; the start does.
func TestDeleteCertificateCrashAfterIntentIsCompletedAtStart(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	admin := r.as(authz.Admin)
	r.exec(`CREATE TRIGGER fail BEFORE INSERT ON audit_log WHEN NEW.action IN ('key.erased','key.erasure_reapplied') BEGIN SELECT RAISE(ABORT,'crash'); END`)
	if err := admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()); err == nil {
		t.Fatal("the deletion went through")
	}
	r.exec(`DROP TRIGGER fail`)
	if r.keysLeft() != 3 {
		t.Fatal("keys went without a committed record")
	}
	r.must(erasure.Replay(t.Context(), r.db, r.s.Keys, r.s.Audit))
	if r.keysLeft() != 0 || r.actions(erasure.ActionReapplied) != 3 {
		t.Fatal("the start did not complete the deletion")
	}
	r.must(admin.DeleteCertificate(r.confirmedPerson(false), gone, r.review()))
	if n := r.count(`SELECT count(*) FROM certificates WHERE id=? AND name LIKE '%(deleted%'`, gone); n != 1 {
		t.Fatal("the second deletion did not complete")
	}
}

// A ledger that cannot be trusted refuses the deletion before anything is
// deleted, and opens one alert.
func TestDeleteCertificateRefusesWithUntrustedLedger(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	r.must(os.WriteFile(r.ledger(), []byte("VERNIMP erasures 1\nnot an entry\n"), 0o600))
	for range 2 {
		err := r.as(authz.Admin).DeleteCertificate(r.confirmedPerson(false), gone, r.review())
		if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "record of deleted certificate keys") {
			t.Fatalf("refusal: %v", err)
		}
	}
	r.intact()
	if r.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, erasure.ConditionInvalid) != 1 || r.actions("alert.opened") != 2 {
		// The fixture opened one alert of its own.
		t.Fatal("want exactly one ledger alert")
	}
}

// Emptying the WAL that cannot be confirmed does not turn a committed deletion
// into a failure. An alert says so, and closes at the next confirmed emptying.
func TestDeleteCertificateWithUnconfirmedWALIsDone(t *testing.T) {
	t.Parallel()
	r := archivedCertificate(t)
	reader, err := store.OpenReadOnly(t.Context(), r.db.Path())
	r.must(err)
	defer reader.Close()
	tx, err := reader.SQL().BeginTx(t.Context(), nil)
	r.must(err)
	defer tx.Rollback()
	var n int
	r.must(tx.QueryRow(`SELECT count(*) FROM secrets`).Scan(&n))
	r.db.SQL().SetMaxOpenConns(1)
	r.exec(`PRAGMA busy_timeout(1)`)
	r.must(r.as(authz.Admin).DeleteCertificate(r.confirmedPerson(false), gone, r.review()))
	if r.keysLeft() != 0 || r.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, erasure.ConditionWALUnconfirmed) != 1 {
		t.Fatal("want a done deletion and an open alert")
	}
	r.must(tx.Rollback())
	r.must(erasure.Replay(t.Context(), r.db, r.s.Keys, r.s.Audit))
	if r.count(`SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, erasure.ConditionWALUnconfirmed) != 0 {
		t.Fatal("the alert did not close")
	}
}
