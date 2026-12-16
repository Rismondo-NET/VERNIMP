package acme

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/letsencrypt/pebble/v2/ca"
	"github.com/letsencrypt/pebble/v2/db"
	"github.com/letsencrypt/pebble/v2/wfe"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// Deliberately outside migrations until the lifecycle handles concurrent
// issuance, revocation, profile changes and production approvals.
const rolloverSchema = `
CREATE TABLE acme_key_changes (
	id TEXT PRIMARY KEY NOT NULL,
	profile_id TEXT NOT NULL REFERENCES ca_profiles(id),
	directory_url TEXT NOT NULL,
	account_url TEXT NOT NULL,
	old_id TEXT NOT NULL,
	new_id TEXT NOT NULL CHECK(new_id <> old_id),
	state TEXT NOT NULL CHECK(state IN ('unknown','old_observed','changed')),
	requested_ms INTEGER NOT NULL,
	observed_ms INTEGER
);
CREATE UNIQUE INDEX one_pending_key_change ON acme_key_changes(profile_id) WHERE state <> 'changed';`

const labDirectory = "https://issuer.test/dir"

// Pebble receives HTTP requests in memory, without a listener, resolver or
// validation agent. Only account operations and newOrder are needed here.
type memoryCA struct {
	handler                  http.Handler
	writes, accounts, orders int
	fault                    string
	delayed                  *http.Request
	onWrite                  func()
}

func (*memoryCA) inProcessOnly() {}

func (m *memoryCA) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if req.URL.Scheme != "https" || req.URL.Host != "issuer.test" {
		return nil, errors.New("outside the test CA")
	}
	r := req.Clone(req.Context())
	r.RequestURI = r.URL.RequestURI()
	r.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	switch r.URL.Path {
	case "/rollover-account-key":
		m.writes++
		if m.onWrite != nil {
			m.onWrite()
		}
		switch m.fault {
		case "delayed":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			m.delayed = r
			return nil, io.ErrUnexpectedEOF
		case "bad_nonce":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"type":"urn:ietf:params:acme:error:badNonce","detail":"untrusted text"}`)
			return w.Result(), nil
		case "redirect":
			w.Header().Set("Location", r.URL.String())
			w.WriteHeader(http.StatusTemporaryRedirect)
			return w.Result(), nil
		case "false_success":
			w.WriteHeader(http.StatusOK)
			return w.Result(), nil
		}
	case "/sign-me-up":
		m.accounts++
		if m.fault == "lost_and_offline" && m.writes > 0 {
			return nil, io.ErrUnexpectedEOF
		}
	case "/order-plz":
		m.orders++
	}
	m.handler.ServeHTTP(w, r)
	if r.URL.Path == "/sign-me-up" && m.fault == "gateway" && w.Code == http.StatusBadRequest {
		// Preserve the accountDoesNotExist problem but contradict it with a 503.
		res := w.Result()
		res.StatusCode = http.StatusServiceUnavailable
		res.Status = "503 Service Unavailable"
		return res, nil
	}
	if r.URL.Path == "/rollover-account-key" && (m.fault == "lost" || m.fault == "lost_and_offline") {
		return nil, io.ErrUnexpectedEOF
	}
	if r.URL.Path == "/sign-me-up" && m.fault == "foreign_account" && m.writes > 0 && w.Code == http.StatusOK {
		// Header has already been snapshotted by ResponseRecorder.
		res := w.Result()
		res.Header.Set("Location", "https://issuer.test/other-account")
		return res, nil
	}
	return w.Result(), nil
}

func (l *rolloverLab) profile(t *testing.T) store.CAProfile {
	t.Helper()
	p, err := store.GetCAProfile(t.Context(), l.DB.SQL(), "ca")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (l *rolloverLab) lego(t *testing.T) *client {
	t.Helper()
	p := l.profile(t)
	key, err := l.accountKey(t.Context(), p.ID)
	if err != nil {
		t.Fatal(err)
	}
	c, err := dial(t.Context(), &http.Client{Transport: l.ca}, p.ID, p.DirectoryURL, p.AccountURL, key, l.Clock.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newRolloverLab(t *testing.T) (*rolloverLab, *memoryCA) {
	t.Helper()
	t.Setenv("PEBBLE_WFE_NONCEREJECT", "0")
	quiet := log.New(io.Discard, "", 0)
	database := db.NewMemoryStore()
	issuer := ca.New(quiet, database, "", "ecdsa", 0, 1, map[string]ca.Profile{"default": {Description: "test"}})
	front := wfe.New(quiet, database, nil, issuer, []string{"issuer.test"}, false, false, 0, 0)
	m := &memoryCA{handler: front.Handler()}
	path := filepath.Join(t.TempDir(), "rollover.db")
	dbfixture.Seed(t, path)
	conn, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	kek := make([]byte, vault.KeySize)
	_, _ = rand.Read(kek)
	v, err := vault.New(1, kek)
	clear(kek)
	if err != nil {
		t.Fatal(err)
	}
	l := &rolloverLab{Issuer: &Issuer{DB: conn, Clock: clk, Keys: &keystore.Keystore{Clock: clk, Vault: v}, Audit: audit.New(conn, clk)}, ca: m}
	t.Cleanup(func() { l.DB.Close() })
	if _, err := conn.SQL().ExecContext(t.Context(), rolloverSchema); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateCAProfile(t.Context(), conn.SQL(), store.CAProfile{ID: "ca", Name: "offline", DirectoryURL: labDirectory, Environment: store.EnvLab, Created: clk.Now()}); err != nil {
		t.Fatal(err)
	}
	account, err := l.lego(t).register("", nil)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := l.saveAccount(t.Context(), "ca", account); err != nil {
		t.Fatal(err)
	}
	return l, m
}

func (l *rolloverLab) restart(t *testing.T) {
	t.Helper()
	path := l.DB.Path()
	if err := l.DB.Close(); err != nil {
		t.Fatal(err)
	}
	conn, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	l.Issuer = &Issuer{DB: conn, Clock: l.Clock, Keys: &keystore.Keystore{Clock: l.Clock, Vault: l.Keys.Vault}, Audit: audit.New(conn, l.Clock)}
}

func (l *rolloverLab) journal(t *testing.T, want string, keys int) {
	t.Helper()
	var got string
	var n int
	if err := l.DB.SQL().QueryRowContext(t.Context(), `SELECT state,(SELECT count(*) FROM secrets WHERE purpose=?)
		FROM acme_key_changes WHERE id='op'`, keystore.PurposeAccountKey).Scan(&got, &n); err != nil || got != want || n != keys {
		t.Fatalf("journal state %q with %d keys, want %q with %d keys: %v", got, n, want, keys, err)
	}
	if v, err := l.Audit.Verify(t.Context()); err != nil || !v.OK {
		t.Fatalf("audit verification failed: %v", err)
	}
}

func TestRolloverSameAccountAndNextOrder(t *testing.T) {
	for _, fault := range []string{"normal", "lost", "lost_and_offline", "foreign_account", "gateway"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			l, m := newRolloverLab(t)
			before := l.profile(t)
			m.fault = fault
			m.onWrite = func() { l.journal(t, rollUnknown, 2) }
			state, err := l.start(ctx, "admin", authz.Admin, "ca", "op")
			if fault == "lost_and_offline" || fault == "foreign_account" || fault == "gateway" {
				if !errors.Is(err, errRollUnknown) || state != rollUnknown || before != l.profile(t) {
					t.Fatalf("ambiguous response: %q, %v", state, err)
				}
				l.journal(t, rollUnknown, 2)
			} else if err != nil || state != rollChanged {
				t.Fatalf("start: %q, %v", state, err)
			}
			m.fault = ""
			l.restart(t)
			for range 2 {
				if got, err := l.reconcile(ctx, "op"); err != nil || got != rollChanged {
					t.Fatalf("reconcile: %q, %v", got, err)
				}
			}
			if _, err := l.start(ctx, "admin", authz.Admin, "ca", "op"); !errors.Is(err, errRollBlocked) {
				t.Fatal("duplicate operation was allowed")
			}
			after := l.profile(t)
			if before.AccountKeySecretID == after.AccountKeySecretID || after.AccountURL == "" {
				t.Fatal("account key did not change")
			}
			before.AccountKeySecretID = after.AccountKeySecretID
			if before != after || m.writes != 1 || m.orders != 0 {
				t.Fatal("unexpected profile changes, write count or order")
			}
			l.journal(t, rollChanged, 1)
			if _, err := l.lego(t).newOrder([]string{"service.example.test"}, "", ""); err != nil || m.orders != 1 {
				t.Fatalf("next order was not accepted: %v", err)
			}
		})
	}
}

func TestRolloverOldObservedNeverReplays(t *testing.T) {
	for _, fault := range []string{"bad_nonce", "redirect", "false_success", "delayed"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			l, m := newRolloverLab(t)
			before := l.profile(t)
			m.fault = fault
			if state, err := l.start(ctx, "admin", authz.Admin, "ca", "op"); err != nil || state != rollOld {
				t.Fatalf("want old key observed, got %q, %v", state, err)
			}
			l.restart(t)
			if state, err := l.reconcile(ctx, "op"); err != nil || state != rollOld || before != l.profile(t) {
				t.Fatalf("old key after restart: %q, %v", state, err)
			}
			if _, err := l.start(ctx, "admin", authz.Admin, "ca", "second"); !errors.Is(err, errRollBlocked) {
				t.Fatal("second intent passed a pending key change")
			}
			l.journal(t, rollOld, 2)
			if fault == "delayed" {
				w := httptest.NewRecorder()
				m.handler.ServeHTTP(w, m.delayed)
				if w.Code != http.StatusOK {
					t.Fatalf("delayed key change returned %d", w.Code)
				}
				l.restart(t)
				if state, err := l.reconcile(ctx, "op"); err != nil || state != rollChanged || before.AccountURL != l.profile(t).AccountURL {
					t.Fatalf("late completion: %q, %v", state, err)
				}
				l.journal(t, rollChanged, 1)
			}
			if m.writes != 1 || m.orders != 0 {
				t.Fatalf("unexpected writes %d, orders %d", m.writes, m.orders)
			}
		})
	}
}

func TestRolloverAdmission(t *testing.T) {
	for _, tc := range []struct {
		name   string
		role   authz.Role
		update string
	}{
		{"operator", authz.Operator, ""},
		{"viewer", authz.Viewer, ""},
		{"production", authz.Admin, "UPDATE ca_profiles SET environment='production'"},
		{"staging", authz.Admin, "UPDATE ca_profiles SET environment='staging'"},
		{"no_account", authz.Admin, "UPDATE ca_profiles SET account_url=''"},
		{"wrong_origin", authz.Admin, "UPDATE ca_profiles SET account_url='https://other.test/account'"},
		{"no_key", authz.Admin, "UPDATE ca_profiles SET account_key_secret_id=''"},
		{"rejected", authz.Admin, "UPDATE ca_profiles SET status='credential_rejected'"},
		{"audit_failure", authz.Admin, `CREATE TRIGGER stop_intent BEFORE INSERT ON audit_log
			BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, m := newRolloverLab(t)
			ctx := t.Context()
			if tc.update != "" {
				if _, err := l.DB.SQL().ExecContext(ctx, tc.update); err != nil {
					t.Fatal(err)
				}
			}
			before := l.profile(t)
			if _, err := l.start(ctx, "user", tc.role, "ca", "op"); !errors.Is(err, errRollBlocked) {
				t.Fatal("admission unexpectedly allowed")
			}
			var records, keys int
			err := l.DB.SQL().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM acme_key_changes),count(*) FROM secrets`).Scan(&records, &keys)
			if err != nil || records != 0 || keys != 1 || before != l.profile(t) || m.writes != 0 || m.accounts != 1 {
				t.Fatalf("admission side effects, records %d, keys %d, writes %d, account requests %d: %v", records, keys, m.writes, m.accounts, err)
			}
		})
	}
}

func TestRolloverCommitFailureAndRestart(t *testing.T) {
	l, m := newRolloverLab(t)
	ctx := t.Context()
	before := l.profile(t)
	if _, err := l.DB.SQL().ExecContext(ctx, `CREATE TEMP TRIGGER stop_change BEFORE INSERT ON audit_log
		WHEN NEW.action='acme.account.key_change.changed'
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	if state, err := l.start(ctx, "admin", authz.Admin, "ca", "op"); state != rollUnknown || !errors.Is(err, errRollUnknown) || before != l.profile(t) {
		t.Fatalf("failed audit did not roll back: %q, %v", state, err)
	}
	l.journal(t, rollUnknown, 2)
	l.restart(t)
	if state, err := l.reconcile(ctx, "op"); state != rollChanged || err != nil || m.writes != 1 {
		t.Fatalf("restart after transaction failure: %q, %v, %d writes", state, err, m.writes)
	}
	l.journal(t, rollChanged, 1)
}

func TestRolloverInterruptedBeforeSend(t *testing.T) {
	l, m := newRolloverLab(t)
	before := l.profile(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	l.DB.AfterCommit(func(context.Context) { cancel() })
	if state, err := l.start(ctx, "admin", authz.Admin, "ca", "op"); state != rollUnknown || !errors.Is(err, errRollUnknown) {
		t.Fatalf("interrupted intent: %q, %v", state, err)
	}
	l.journal(t, rollUnknown, 2)
	l.restart(t)
	if state, err := l.reconcile(t.Context(), "op"); state != rollOld || err != nil || l.profile(t) != before || m.writes != 0 {
		t.Fatalf("unexpected result after cancellation: %q, %v, %d writes", state, err, m.writes)
	}
	l.journal(t, rollOld, 2)
}

func TestRolloverRefusesOpenOrder(t *testing.T) {
	l, m := newRolloverLab(t)
	ctx := t.Context()
	if err := store.CreateCertificate(ctx, l.DB.SQL(), store.Certificate{ID: "cert", Name: "service", Names: []string{"service.example.test"}, CAProfileID: "ca", KeyPolicy: "ecdsa-p256", Environment: store.EnvLab, Created: l.Clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := l.DB.SQL().ExecContext(ctx, `INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms)
		VALUES('order','cert','job','ca','open','key',1,1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.start(ctx, "admin", authz.Admin, "ca", "op"); !errors.Is(err, errRollBlocked) || m.writes != 0 || m.accounts != 1 {
		t.Fatal("attempted rotation with open order")
	}
}

func TestRolloverRefusesChangedAccount(t *testing.T) {
	l, m := newRolloverLab(t)
	ctx := t.Context()
	if err := store.SetCAAccountURL(ctx, l.DB.SQL(), "ca", "https://issuer.test/other-account"); err != nil {
		t.Fatal(err)
	}
	if state, err := l.start(ctx, "admin", authz.Admin, "ca", "op"); state != rollUnknown || !errors.Is(err, errRollUnknown) || m.writes != 0 {
		t.Fatal("stale account snapshot permitted a write")
	}
	l.journal(t, rollUnknown, 2)
	l.restart(t)
	if _, err := l.DB.SQL().ExecContext(ctx, "UPDATE ca_profiles SET environment='production'"); err != nil {
		t.Fatal(err)
	}
	accounts := m.accounts
	if state, err := l.reconcile(ctx, "op"); state != rollUnknown || !errors.Is(err, errRollUnknown) || accounts != m.accounts || m.writes != 0 {
		t.Fatal("reconciliation contacted the CA after profile change")
	}
}
