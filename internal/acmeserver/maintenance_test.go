package acmeserver

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	lego "github.com/go-acme/lego/v4/acme/api"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestACMEValidationAlertsFollowAccounts(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	fail := true
	f := setup(t, clk, func(context.Context, Profile, Proof) error {
		if fail {
			return remote.Errorf(remote.Terminal, "the challenge proof did not match")
		}
		return nil
	})
	p := f.profile(t, "Validation alerts", dns01)
	first, _ := f.enroll(t, p)
	second, _ := f.enroll(t, p)
	for _, c := range []*lego.Core{first, first, second} {
		challenge, err := queueDNSOrder(c)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Challenges.New(challenge); err != nil {
			t.Fatal(err)
		}
		f.tick(t)
	}
	assertOpen := func(want int) {
		t.Helper()
		var got int
		if err := f.server.db().QueryRow("SELECT COUNT(*) FROM alerts WHERE state='open' AND condition=?", validationCondition).Scan(&got); err != nil || got != want {
			t.Fatalf("open validation alerts = %d, want %d, error %v", got, want, err)
		}
	}
	assertOpen(2)
	var linked int
	if err := f.server.db().QueryRow(`SELECT COUNT(*) FROM alerts WHERE object_type='acme_profile_account' AND object_id LIKE ?`, p.ID+"/%").Scan(&linked); err != nil || linked != 2 {
		t.Fatalf("alerts linked to profile = %d, %v", linked, err)
	}
	fail = false
	challenge, err := queueDNSOrder(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Challenges.New(challenge); err != nil {
		t.Fatal(err)
	}
	f.tick(t)
	assertOpen(2)
	names := []string{"node.example.test"}
	issueEnrollmentVersion(t, f, first, elliptic.P256(), names, names)
	assertOpen(1)
	if err := f.server.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	assertOpen(1)
	clk.Advance(orderLifetime)
	if err := f.server.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	assertOpen(0)
}

func TestACMEProblemLoggingOmitsRequestData(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Listener logging", dns01)
	var logged bytes.Buffer
	f.server.opts.Log = slog.New(slog.NewJSONHandler(&logged, nil))
	req := httptest.NewRequest(http.MethodPost, f.server.base(p.ID)+"/new-account", strings.NewReader("private-test-payload"))
	req.Header.Set("Content-Type", "text/plain")
	resp := httptest.NewRecorder()
	f.server.ServeHTTP(resp, req)
	line := logged.String()
	for _, field := range []string{`"route":"new-account"`, `"profile":"` + p.ID + `"`, `"error_class":"urn:ietf:params:acme:error:malformed"`} {
		if !strings.Contains(line, field) {
			t.Fatalf("log lacks %s: %s", field, line)
		}
	}
	if resp.Code != http.StatusUnsupportedMediaType || strings.Contains(line, "private-test-payload") {
		t.Fatalf("unexpected listener response or payload logged: %d", resp.Code)
	}
}

func queueDNSOrder(c *lego.Core) (string, error) {
	o, err := c.Orders.New([]string{"node.example.test"})
	if err != nil {
		return "", err
	}
	a, err := c.Authorizations.Get(o.Authorizations[0])
	if err != nil {
		return "", err
	}
	return a.Challenges[0].URL, nil
}

func TestACMEValidationAdmissionIsPerAccount(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), func(context.Context, Profile, Proof) error { return nil })
	p := f.profile(t, "Validation admission", dns01)
	first, _ := f.enroll(t, p)
	second, _ := f.enroll(t, p)
	for range maxPendingValidations {
		url, err := queueDNSOrder(first)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := first.Challenges.New(url); err != nil {
			t.Fatal(err)
		}
		// ACK is idempotent and does not add another pending validation.
		if _, err := first.Challenges.New(url); err != nil {
			t.Fatal(err)
		}
	}
	extra, err := queueDNSOrder(first)
	if err != nil {
		t.Fatal(err)
	}
	_, err = first.Challenges.New(extra)
	wantProblem(t, err, "rateLimited")
	other, err := queueDNSOrder(second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Challenges.New(other); err != nil {
		t.Fatal(err)
	}
	var locks int
	if err := f.server.db().QueryRow(`SELECT COUNT(DISTINCT lock_key) FROM jobs WHERE kind=?`, validationKind).Scan(&locks); err != nil || locks != 2 {
		t.Fatalf("account validation lock domains = %d, %v", locks, err)
	}
}

func TestACMEStatelessNonceReplayAndRestart(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Stateless nonce", dns01)
	rawURL := f.server.base(p.ID)
	get := func(method, path string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(f.ctx, method, rawURL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := f.http.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		n := resp.Header.Get("Replay-Nonce")
		if resp.StatusCode != 200 || n == "" {
			t.Fatalf("%s %s returned %d and nonce present=%v", method, path, resp.StatusCode, n != "")
		}
		return n
	}
	first := get(http.MethodGet, "/directory")
	second := get(http.MethodHead, "/new-nonce")
	if first == second {
		t.Fatal("two fresh nonces matched")
	}
	if err := f.server.consumeNonce(f.ctx, p.ID, first); err != nil {
		t.Fatal(err)
	}
	if err := f.server.consumeNonce(f.ctx, p.ID, first); !errors.Is(err, badNonce) {
		t.Fatalf("replayed nonce: %v", err)
	}
	// A new process has a new signing key, even with the same database.
	restarted := New(f.server.ca, f.eng, f.server.opts)
	if err := restarted.consumeNonce(f.ctx, p.ID, second); !errors.Is(err, badNonce) {
		t.Fatalf("pre-restart nonce: %v", err)
	}
}

func TestACMEUsedNonceCacheFailsClosed(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Bounded replay cache", dns01)
	first, err := f.server.createNonce(f.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.server.consumeNonce(f.ctx, p.ID, first); err != nil {
		t.Fatal(err)
	}
	until := f.server.now().Add(nonceLifetime).UnixMilli()
	for i := 1; i < maxUsedNonces; i++ {
		var key [32]byte
		key[0], key[1] = byte(i), byte(i>>8)
		f.server.nonces.used[key] = until
	}
	fresh, err := f.server.createNonce(f.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t, elliptic.P256())
	target := f.server.base(p.ID) + "/new-account"
	request := signJWS(t, key, fresh, target, "", []byte(`{"onlyReturnExisting":true}`))
	resp, err := f.http.Client().Post(target, "application/jose+json", strings.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body Problem
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest || body.Type != badNonce.Type || resp.Header.Get("Retry-After") != "" {
		t.Fatalf("cache saturation response = %d %s, Retry-After = %s", resp.StatusCode, body.Type, resp.Header.Get("Retry-After"))
	}
	if err := f.server.consumeNonce(f.ctx, p.ID, first); !errors.Is(err, badNonce) {
		t.Fatalf("used nonce at capacity: %v", err)
	}
	next := resp.Header.Get("Replay-Nonce")
	if err := f.server.consumeNonce(f.ctx, p.ID, next); err != nil {
		t.Fatalf("fresh nonce after rotation: %v", err)
	}
}

func TestCSRRequestsGroupByNamesAndRequester(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	sign := func(actor string, names ...string) (CSRPreview, CSRPreview) {
		t.Helper()
		draft, err := f.server.PrepareCSR(f.ctx, actor, CSRInput{CAID: f.caID, ValidityDays: 30,
			PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER(t, newKey(t, elliptic.P256()), names...)}))})
		if err != nil {
			t.Fatal(err)
		}
		result, err := f.server.SignCSR(f.ctx, "signer", draft.CertificateID)
		if err != nil {
			t.Fatal(err)
		}
		return draft, result
	}
	_, first := sign("requester", "node.example.test", "alt.example.test")
	draft, second := sign("requester", "ALT.example.test", "node.example.test")
	if second.CertificateID != first.CertificateID || second.VersionID == first.VersionID {
		t.Fatal("matching CSR signed into a separate inventory entry or reused the first version")
	}
	if _, err := store.GetCertificate(f.ctx, f.server.db(), draft.CertificateID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("renewal draft still in inventory: %v", err)
	}
	retry, err := f.server.SignCSR(f.ctx, "signer", draft.CertificateID)
	if err != nil || retry.VersionID != second.VersionID || retry.CertificateID != second.CertificateID {
		t.Fatalf("repeated signing = %+v, %v", retry, err)
	}
	_, other := sign("another requester", "node.example.test", "alt.example.test")
	_, otherNames := sign("requester", "node.example.test")
	if other.CertificateID == first.CertificateID || otherNames.CertificateID == first.CertificateID {
		t.Fatal("CSR grouping crossed requester or DNS name boundaries")
	}
}

func TestCSRUnsignedRequestExpires(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	f := setup(t, clk, nil)
	draft, err := f.server.PrepareCSR(f.ctx, "requester", CSRInput{CAID: f.caID, ValidityDays: 30,
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER(t, newKey(t, elliptic.P256()), "node.example.test")}))})
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(csrDraftLifetime - time.Second)
	if err := f.server.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.server.CSRRequest(f.ctx, draft.CertificateID); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Second)
	if _, err := f.server.SignCSR(f.ctx, "signer", draft.CertificateID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("signing an expired draft: %v", err)
	}
	if err := f.server.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetCertificate(f.ctx, f.server.db(), draft.CertificateID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired draft remains in inventory: %v", err)
	}
}

// A registration credential is needed until it is revoked or has registered an
// account. After that nothing asks for it, and it must not stay unreadable.
func TestSpentRegistrationCredentialsAreErased(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), nil)
	p := f.profile(t, "Spent credentials", dns01)
	revoked, _ := f.eab(t, p)
	f.enroll(t, p)
	unused, _ := f.eab(t, p)
	if _, err := f.server.db().ExecContext(f.ctx, `UPDATE secrets SET ciphertext=zeroblob(64) WHERE purpose=?`, eabPurpose); err != nil {
		t.Fatal(err)
	}
	unreadable := func() (out []string) {
		t.Helper()
		rows, err := f.server.db().QueryContext(f.ctx, `SELECT id,secret_id FROM acmes_eab ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		refs := map[string]string{}
		for rows.Next() {
			var id, ref string
			if err := rows.Scan(&id, &ref); err != nil {
				t.Fatal(err)
			}
			refs[id] = ref
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
		for id, ref := range refs {
			value, err := f.server.ca.Keys.Get(f.ctx, f.server.db(), ref, id, eabPurpose)
			value.Zero()
			if err != nil {
				out = append(out, id)
			}
		}
		return out
	}
	if got := unreadable(); len(got) != 3 {
		t.Fatalf("prepared %v", got)
	}
	if err := f.server.RevokeEAB(f.ctx, "admin", p.ID, revoked.ID); err != nil {
		t.Fatal(err)
	}
	if got := unreadable(); len(got) != 2 {
		t.Fatalf("revoking left %v", got)
	}
	if err := f.server.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := unreadable(); len(got) != 1 || got[0] != unused.ID {
		t.Fatalf("after the sweep: %v, want only %s", got, unused.ID)
	}
}
