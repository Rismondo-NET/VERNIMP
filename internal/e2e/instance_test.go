package e2e_test

import (
	"crypto/rand"
	"errors"
	"log/slog"
	"os"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/challtestsrv"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A second server on the same database must not start: two schedulers would
// repeat each other's side effects.
func TestSecondServerOnTheSameDatabaseDoesNotStart(t *testing.T) {
	w := newWorld(t)
	second, err := app.New(w.ctx, w.cfg, app.Options{Clock: w.clk, Adapters: adapters.NewRegistry(fortios.New()),
		DNS: dnsprovider.NewRegistry(challtestsrv.Definition()), Log: logging.New(w.logs, slog.LevelDebug), Version: "test"})
	if err == nil {
		second.Close()
		t.Fatal("a second server opened the database")
	}
	if !errors.Is(err, instancelock.ErrHeld) {
		t.Errorf("error: %v", err)
	}
	// The first server is unharmed, and after it stops the database is free.
	w.admin().must(200, "GET", "/api/v1/session", nil)
	w.restart()
	w.admin().must(200, "GET", "/api/v1/session", nil)
}

// The head of the audit chain is stored outside the database. Removing the
// newest rows while the server is stopped leaves a chain that verifies; the
// stored head shows it, and the server says so with an alert.
func TestRemovedAuditRowsAreNoticedAtStart(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.close() // stores the head
	trusted := w.anchorFile()
	db, err := store.Open(w.ctx, w.cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	for _, trigger := range []string{"audit_log_no_update", "audit_log_no_delete"} {
		if _, err := db.SQL().Exec(`DROP TRIGGER ` + trigger); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SQL().Exec(`DELETE FROM audit_log WHERE seq > (SELECT MAX(seq) - 3 FROM audit_log)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	w.open()
	if got := w.openAlerts(); !slices.Contains(got, "audit_chain") {
		t.Errorf("open alerts: %v", got)
	}
	// The chain is not what the anchor vouches for, so nothing is added to the
	// anchor: the last trusted head keeps standing as evidence, however long the
	// server runs and however it is stopped.
	w.admin().must(200, "GET", "/api/v1/session", nil)
	w.close()
	if got := w.anchorFile(); got != trusted {
		t.Errorf("the anchor moved while the alert was open:\n%s\nwas\n%s", got, trusted)
	}
	w.open()
	if got := w.openAlerts(); !slices.Contains(got, "audit_chain") {
		t.Errorf("the alert did not survive a restart: %v", got)
	}
	w.close()
	if got := w.anchorFile(); got != trusted {
		t.Errorf("the anchor moved after a restart with the alert open:\n%s\nwas\n%s", got, trusted)
	}
}

func (w *world) anchorFile() string {
	w.t.Helper()
	raw, err := os.ReadFile(w.cfg.Database + ".audit-anchor")
	if err != nil {
		w.t.Fatal(err)
	}
	return string(raw)
}

// While the alert is open the chain is not walked again after every commit: a
// chain that is long and wrong would otherwise be read in full for each request
// that writes a row.
func TestChainIsNotWalkedAfterEveryCommitWhileTheAlertIsOpen(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.close()
	// A chain that does not verify and no head to compare it with: no first head
	// can be stored, which is what used to send every commit walking the chain.
	if err := os.Remove(w.cfg.Database + ".audit-anchor"); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(w.ctx, w.cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	for _, trigger := range []string{"audit_log_no_update", "audit_log_no_delete"} {
		if _, err := db.SQL().Exec(`DROP TRIGGER ` + trigger); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SQL().Exec(`UPDATE audit_log SET actor='someone' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	w.open()
	if got := w.openAlerts(); !slices.Contains(got, "audit_chain") {
		t.Fatalf("open alerts: %v", got)
	}
	before := w.app.Audit.Walks()
	// An issuance and a delivery are dozens of committed transactions.
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	if _, err := os.Stat(w.cfg.Database + ".audit-anchor"); err == nil {
		t.Error("a head was stored although the chain does not verify")
	}
	if got := w.app.Audit.Walks() - before; got != 0 {
		t.Errorf("the chain was walked %d times while the alert was open", got)
	}
}

// Closing the server never gives a rewritten chain a head: nothing is stored
// either when the alert opens while the server is running.
func TestBrokenChainFoundWhileRunningOpensTheAlertAndKeepsTheAnchor(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.close()
	w.open()
	trusted := w.anchorFile()
	for _, trigger := range []string{"audit_log_no_update", "audit_log_no_delete"} {
		if _, err := w.app.DB.SQL().Exec(`DROP TRIGGER ` + trigger); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.app.DB.SQL().Exec(`UPDATE audit_log SET actor='someone' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	w.srv.Close()
	err := w.app.Close()
	if !errors.Is(err, audit.ErrChainBroken) {
		t.Errorf("close: %v", err)
	}
	w.app = nil
	if got := w.anchorFile(); got != trusted {
		t.Errorf("the anchor moved although the chain does not verify")
	}
	w.open()
	if got := w.openAlerts(); !slices.Contains(got, "audit_chain") {
		t.Errorf("the broken chain raised no alert: %v", got)
	}
}

func TestUntouchedAuditChainRaisesNoAlertAtStart(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.restart()
	w.restart()
	if got := w.openAlerts(); slices.Contains(got, "audit_chain") {
		t.Errorf("open alerts: %v", got)
	}
}

// A wrong key-encryption key is refused at start, before it can seal anything
// or make every job fail.
func TestWrongKeyEncryptionKeyIsRefusedAtStart(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	good, err := os.ReadFile(w.cfg.KEKFile)
	if err != nil {
		t.Fatal(err)
	}
	w.close()
	wrong := make([]byte, 32)
	if _, err := rand.Read(wrong); err != nil {
		t.Fatal(err)
	}
	w.write("kek", wrong)
	_, err = app.New(w.ctx, w.cfg, app.Options{Clock: w.clk, Adapters: adapters.NewRegistry(fortios.New()),
		DNS: dnsprovider.NewRegistry(challtestsrv.Definition()), Log: logging.New(w.logs, slog.LevelDebug), Version: "test"})
	if !errors.Is(err, keystore.ErrWrongKEK) {
		t.Fatalf("a wrong key: %v", err)
	}
	// The refusal released the database, and the right key opens it as before.
	w.write("kek", good)
	w.open()
	w.admin().must(200, "GET", "/api/v1/session", nil)
}

// The alert does not close by itself and the anchor does not move while it is
// open, so there has to be a deliberate way out: accepting the chain as it is,
// which is refused for a chain that does not verify, recorded in the audit log,
// and stores the head again.
func TestAcceptingTheChainStoresTheHeadAndClosesTheAlert(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.close()
	if err := os.Remove(w.cfg.Database + ".audit-anchor"); err != nil {
		t.Fatal(err)
	}
	w.open()
	if got := w.openAlerts(); !slices.Contains(got, "audit_chain") {
		t.Fatalf("open alerts: %v", got)
	}
	if _, err := os.Stat(w.cfg.Database + ".audit-anchor"); err == nil {
		t.Fatal("the head was stored while the alert is open")
	}
	if err := w.app.AcceptHead(w.ctx, "cli"); err != nil {
		t.Fatal(err)
	}
	if got := w.openAlerts(); slices.Contains(got, "audit_chain") {
		t.Errorf("the alert is still open: %v", got)
	}
	if w.auditActions()["audit.head_accepted"] != 1 {
		t.Errorf("the decision is not in the audit log: %v", w.auditActions())
	}
	if len(w.anchorFile()) == 0 {
		t.Error("no head was stored")
	}
	w.restart()
	if got := w.openAlerts(); slices.Contains(got, "audit_chain") {
		t.Errorf("the alert came back after the head was accepted: %v", got)
	}
	if err := w.app.AcceptHead(w.ctx, "cli"); !errors.Is(err, app.ErrNoChainAlert) {
		t.Errorf("accepting with no alert: %v", err)
	}
}

func TestAChainThatDoesNotVerifyCannotBeAccepted(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.close()
	if err := os.Remove(w.cfg.Database + ".audit-anchor"); err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(w.ctx, w.cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	for _, trigger := range []string{"audit_log_no_update", "audit_log_no_delete"} {
		if _, err := db.SQL().Exec(`DROP TRIGGER ` + trigger); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.SQL().Exec(`UPDATE audit_log SET actor='someone' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	w.open()
	if err := w.app.AcceptHead(w.ctx, "cli"); !errors.Is(err, audit.ErrChainBroken) {
		t.Fatalf("accepting a chain that does not verify: %v", err)
	}
	if got := w.openAlerts(); !slices.Contains(got, "audit_chain") {
		t.Errorf("open alerts: %v", got)
	}
}
