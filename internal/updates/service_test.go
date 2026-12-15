package updates

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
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

func TestCachedUnsignedOfferAndPreparationRequireNoTrust(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	var trust Trust
	var trustErr error
	s.Source = &GitHub{trust: func() (Trust, error) { return trust, trustErr }}
	if v, err := s.View(t.Context()); err != nil || v.Candidate != nil || v.ReleaseVerification != nil {
		t.Fatalf("no release offered: %+v %v", v, err)
	}
	c := &Candidate{Version: "1.2.3", ReleaseID: 3, AssetID: 4, Size: 5, Digest: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40)}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.SQL().ExecContext(t.Context(), `UPDATE platform_updates SET candidate=?,check_repository=? WHERE one=1`, string(raw), s.Repository); err != nil {
		t.Fatal(err)
	}
	v, err := s.View(t.Context())
	if err != nil || v.Candidate == nil || v.ReleaseVerification == nil ||
		v.ReleaseVerification.PublisherFingerprint != "" || !slices.Contains(v.Actions, "prepare") {
		t.Fatalf("unsigned offer without pins: %+v %v", v, err)
	}
	pinned, err := testReleasePins(t).Trust()
	if err != nil {
		t.Fatal(err)
	}
	trust = pinned
	v, err = s.View(t.Context())
	if err != nil || v.Candidate != nil || v.CheckCause != SignatureMissing || slices.Contains(v.Actions, "prepare") {
		t.Fatalf("legacy offer: %+v %v", v, err)
	}
	writeOutcome(t, dir, Status{State: Prepared, Candidate: c})
	s.CanCheck = func(context.Context) error { return nil }
	s.CanInstall = func(context.Context) error { return nil }
	trust = Trust{}
	v, err = s.View(t.Context())
	if err != nil || v.Candidate == nil || v.ReleaseVerification == nil || !slices.Contains(v.Actions, "install") {
		t.Fatalf("unsigned preparation without pins: %+v %v", v, err)
	}
	trust = pinned
	v, err = s.View(t.Context())
	if err != nil || v.Cause != SignatureMissing || v.ReleaseVerification != nil ||
		slices.Contains(v.Actions, "install") || !slices.Contains(v.Actions, "cancel") {
		t.Fatalf("legacy preparation: %+v %v", v, err)
	}
	if err := s.CheckRequest(t.Context(), "install", c.Version, c.ReleaseID); !errors.Is(err, ErrStale) {
		t.Fatalf("install request bypassed publisher gate: %v", err)
	}
	trust, trustErr = Trust{}, ErrTrust
	v, err = s.View(t.Context())
	if err != nil || v.Candidate == nil || v.Cause != SignatureTrustUnavailable || v.ReleaseVerification != nil {
		t.Fatalf("unreadable pins treated as absent: %+v %v", v, err)
	}
}

type catalogFunc func(context.Context, string, vault.Secret) (*Candidate, error)

func (f catalogFunc) Latest(ctx context.Context, v string, token vault.Secret) (*Candidate, error) {
	return f(ctx, v, token)
}

func TestSignatureAlertsStayScopedAndDoNotCloseCheckFailure(t *testing.T) {
	t.Parallel()
	s, clk, dir := holdService(t)
	ctx := t.Context()
	s.CanCheck = func(context.Context) error { return nil }
	c := Candidate{Version: "1.2.3", ReleaseID: 3, AssetID: 4, Size: 5, Digest: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40)}
	result := error(ErrSource)
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) {
		return &c, result
	})
	var observedUpdates int
	s.Audit.Observe(func(_ context.Context, _ *sql.Tx, event audit.Event, _ time.Time) error {
		if event.Action == "alert.updated" && event.ObjectType == "release" && event.ObjectID == s.releaseAlertID(c) {
			observedUpdates++
		}
		return nil
	})
	check := func(err error) {
		t.Helper()
		result = err
		clk.Advance(16 * time.Minute)
		if err := s.Check(ctx, "admin", false); err != nil {
			t.Fatal(err)
		}
	}
	count := func(condition string) int {
		t.Helper()
		var n int
		if err := s.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM alerts WHERE condition=? AND state='open'`, condition).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	check(ErrSource)
	check(releaseSignatureFailure{c, ErrUnsigned})
	check(releaseSignatureFailure{c, ErrSignature})
	check(releaseSignatureFailure{c, ErrSignature})
	if observedUpdates != 1 {
		t.Fatalf("expected one observer update for the changed alert message, got %d", observedUpdates)
	}
	if count(CheckFailed) != 1 || count(SignatureInvalid) != 1 {
		t.Fatal("signature check replaced the source alert or duplicated the release alert")
	}
	var message string
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT message FROM alerts WHERE condition=? AND state='open'`, SignatureInvalid).Scan(&message); err != nil ||
		!strings.Contains(message, c.Version) || !strings.Contains(message, "possible compromise of the release source; do not install") ||
		!strings.Contains(message, "invalid") {
		t.Fatalf("incorrect alert: %q, %v", message, err)
	}
	check(releaseSignatureFailure{c, ErrTrust})
	if count(SignatureTrustUnavailable) != 1 {
		t.Fatal("missing trust alert")
	}
	other := c
	other.ReleaseID++
	other.Version = "1.2.4"
	check(releaseSignatureFailure{other, ErrSignature})
	if count(SignatureInvalid) != 2 {
		t.Fatal("a different release overwrote the first release alert")
	}
	// A root preparation failure carries the request ID, and the original
	// console request event supplies the release identity.
	legacyPrepare(t, s, c.Version)
	writeOutcome(t, dir, Status{State: Failed, RequestID: "update_old", Installed: s.Version, Cause: SignatureInvalid})
	if err := s.RecordOutcome(ctx); err != nil {
		t.Fatal(err)
	}
	if count(SignatureInvalid) != 3 {
		t.Fatal("root preparation failure did not open a release alert")
	}
	check(nil)
	if count(CheckFailed) != 0 || count(SignatureInvalid) != 2 || count(SignatureTrustUnavailable) != 0 {
		t.Fatal("successful check did not close the verified release's alerts alone")
	}
}

func TestCheckPreservesCandidateOnRateLimitAndDoesNotRepeatAlert(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	key := make([]byte, vault.KeySize)
	if _, err = rand.Read(key); err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(1, key)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	tokenBytes := make([]byte, 16)
	if _, err = rand.Read(tokenBytes); err != nil {
		t.Fatal(err)
	}
	text := hex.EncodeToString(tokenBytes)
	clear(tokenBytes)
	secret := vault.SecretString(text)
	defer secret.Zero()
	c := &Candidate{Version: "1.2.3", ReleaseID: 3, AssetID: 4, Size: 5, Digest: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40)}
	calls := 0
	svc := &Service{DB: db, Audit: audit.New(db, clk), Clock: clk, Keys: &keystore.Keystore{Vault: v, Clock: clk}, Dir: dir, Repository: "example/repo", Version: "1.0.0", CanCheck: func(context.Context) error { return nil }}
	svc.Source = catalogFunc(func(_ context.Context, _ string, s vault.Secret) (*Candidate, error) {
		if string(s.Reveal()) != text {
			t.Error("did not recover the sealed token")
		}
		calls++
		if calls == 1 {
			return c, nil
		}
		return nil, RateLimit{Wait: 2 * time.Minute}
	})
	if err = svc.Policy(ctx, "admin", false, &secret, nil); err != nil {
		t.Fatal(err)
	}
	if err = svc.Check(ctx, "system:update", true); err != nil || calls != 0 {
		t.Fatal("disabled daily check ran")
	}
	for range 2 {
		if err = svc.Check(ctx, "admin", false); err != nil {
			t.Fatal(err)
		}
	}
	st, err := svc.View(ctx)
	if err != nil || st.Candidate == nil || *st.Candidate != *c || st.State != Available || st.CheckCause != CheckLimited {
		t.Fatalf("candidate not retained: %+v; %v", st, err)
	}
	if err = svc.Check(ctx, "admin", false); !errors.Is(err, ErrWait) {
		t.Fatal("cooldown did not prevent access")
	}
	clk.Advance(3 * time.Minute)
	if err = svc.Check(ctx, "admin", false); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM alerts WHERE condition=?`, CheckFailed).Scan(&n); err != nil || n != 1 {
		t.Fatalf("expected one alert, got %d: %v", n, err)
	}
	raw, err := json.Marshal(st)
	if err != nil || strings.Contains(string(raw), text) {
		t.Fatal("status disclosed token")
	}
}
