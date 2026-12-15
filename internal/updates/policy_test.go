package updates

import (
	"context"
	"crypto/rand"
	"errors"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestTokenEditDoesNotTurnAFailedCheckIntoSuccess(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	ctx := t.Context()
	s.CanCheck = func(context.Context) error { return nil }
	result := ErrSource
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) {
		return nil, result
	})
	if err := s.Check(ctx, "admin", false); err != nil {
		t.Fatal(err)
	}
	before, err := s.View(ctx)
	if err != nil || before.CheckCause != CheckFailed || before.LastCheck.IsZero() || before.NextCheck.IsZero() {
		t.Fatalf("missing failed check: %+v, %v", before, err)
	}
	if err := s.Policy(ctx, "admin", false, &vault.Secret{}, &before.PolicyRevision); err != nil {
		t.Fatal(err)
	}
	after, err := s.View(ctx)
	if err != nil || after.State != Ready || after.CheckCause != CheckFailed || !after.LastCheck.Equal(before.LastCheck) ||
		!after.NextCheck.IsZero() || !slices.Contains(after.Actions, "check") || openAlerts(t, s)[CheckFailed] != 1 {
		t.Fatalf("token edit must preserve the failure and allow immediate retry: %+v, %v", after, err)
	}
	result = nil
	if err := s.Check(ctx, "admin", false); err != nil {
		t.Fatal(err)
	}
	if v, err := s.View(ctx); err != nil || v.State != Current || v.CheckCause != "" || openAlerts(t, s)[CheckFailed] != 0 {
		t.Fatalf("successful retry: %+v, %v", v, err)
	} else if v.PolicyRevision != after.PolicyRevision {
		t.Fatal("a check invalidated an open policy editor")
	}
}

func TestPreparedReleaseAndTokenStayWithTheirSource(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	ctx := t.Context()
	s.CanCheck = func(context.Context) error { return nil }
	release := &Candidate{Version: "1.2.3", ReleaseID: 3, AssetID: 4, Size: 5, Digest: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40)}
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) { return release, nil })
	key := make([]byte, vault.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	kek, err := vault.New(1, key)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	s.Keys = &keystore.Keystore{Vault: kek, Clock: s.Clock}
	token := vault.SecretString(testToken)
	defer token.Zero()
	if err := s.Policy(ctx, "admin", false, &token, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Check(ctx, "admin", false); err != nil {
		t.Fatal(err)
	}
	writeOutcome(t, dir, Status{State: Prepared, Candidate: release})
	s.Repository = "example/new"
	v, err := s.View(ctx)
	if err != nil || !v.TokenSourceChanged || slices.Contains(v.Actions, "install") || !slices.Contains(v.Actions, "cancel") {
		t.Fatalf("prepared release was not held: %v %v", v.Actions, err)
	}
	if _, err := s.mayRequest(ctx, "install", release.Version, release.ReleaseID); !errors.Is(err, ErrStale) {
		t.Fatalf("install: %v", err)
	}
	if _, err := s.mayRequest(ctx, "cancel", release.Version, release.ReleaseID); err != nil {
		t.Fatal(err)
	}
	writeOutcome(t, dir, Status{State: Failed, Candidate: release})
	if v, err := s.View(ctx); err != nil || v.Candidate != nil || slices.Contains(v.Actions, "prepare") {
		t.Fatalf("old candidate offered again: %v %v", v.Actions, err)
	}
}

func TestChangedReleaseSourceRequiresIndependentCheck(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	ctx := t.Context()
	s.CanCheck = func(context.Context) error { return nil }
	release := &Candidate{Version: "1.2.3", ReleaseID: 3, AssetID: 4, Size: 5, Digest: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40)}
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) {
		return release, nil
	})
	if err := s.Check(ctx, "admin", false); err != nil {
		t.Fatal(err)
	}
	if v, err := s.View(ctx); err != nil || v.Candidate == nil || v.NextCheck.IsZero() {
		t.Fatal("expected a cached offer with a schedule", err)
	}
	s.Repository = "example/new"
	if v, err := s.View(ctx); err != nil || v.State != Ready || v.Candidate != nil || !v.NextCheck.IsZero() || !v.LastCheck.IsZero() {
		t.Fatal("release evidence came from a different repository", err)
	}
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) { return nil, ErrSource })
	if err := s.Check(ctx, "admin", true); err != nil {
		t.Fatal(err)
	}
	if v, err := s.View(ctx); err != nil || v.Candidate != nil || v.CheckCause != CheckFailed {
		t.Fatal("failed check revived a previous source's candidate", err)
	}
}

func TestUpdatePolicyRevisionBindsRepository(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	ctx := t.Context()
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) { return nil, nil })
	v, err := s.View(ctx)
	if err != nil || v.PolicyRevision == "" {
		t.Fatalf("initial policy: %v", err)
	}
	// Older token edits left this ambiguous timestamp, even after failures.
	if _, err := s.DB.SQL().ExecContext(ctx, `UPDATE platform_updates SET checked_ms=123, next_ms=0, failure='' WHERE one=1`); err != nil {
		t.Fatal(err)
	}
	if old, err := s.View(ctx); err != nil || old.PolicyRevision != v.PolicyRevision || old.State != Ready || !old.LastCheck.IsZero() {
		t.Fatalf("legacy check: %+v, %v", old, err)
	}
	s.Repository = "example/another"
	if now, err := s.View(ctx); err != nil || now.PolicyRevision == v.PolicyRevision {
		t.Fatalf("changing repositories did not invalidate the revision: %v", err)
	}
	if err := s.Policy(ctx, "admin", false, nil, &v.PolicyRevision); !errors.Is(err, ErrPolicyChanged) {
		t.Fatalf("accepted policy for another repository: %v", err)
	}
}

func TestUpdatePolicyComparesRevisionAtWrite(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	ctx := t.Context()
	s.CanCheck = func(context.Context) error { return nil }
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) {
		return &Candidate{Version: "1.2.3", ReleaseID: 3, AssetID: 4, Size: 5, Digest: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40)}, nil
	})
	if err := s.Check(ctx, "admin", false); err != nil {
		t.Fatal(err)
	}
	v, err := s.View(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Candidate verification runs after the policy snapshot and before the
	// transaction. Commit another writer in that window without racing timers.
	other := &Service{DB: s.DB, Clock: s.Clock, Audit: s.Audit, Dir: s.Dir, Repository: s.Repository, Version: s.Version, Source: s.Source}
	s.Source = &GitHub{trust: func() (Trust, error) {
		if err := other.Policy(ctx, "other", false, nil, &v.PolicyRevision); err != nil {
			t.Fatal(err)
		}
		return Trust{}, nil
	}}
	if err := s.Policy(ctx, "admin", true, nil, &v.PolicyRevision); !errors.Is(err, ErrPolicyChanged) {
		t.Fatalf("policy raced another writer: %v", err)
	}
	if now, err := other.View(ctx); err != nil || now.Daily || now.PolicyRevision == v.PolicyRevision {
		t.Fatalf("lost the concurrent save: %+v, %v", now, err)
	}
}

func TestCheckRejectsSupersededPolicy(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	ctx := t.Context()
	s.CanCheck = func(context.Context) error { return nil }
	other := &Service{DB: s.DB, Clock: s.Clock, Audit: s.Audit, Dir: s.Dir, Repository: s.Repository, Version: s.Version, CanCheck: s.CanCheck}
	other.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) {
		return nil, ErrSource
	})
	s.Source = catalogFunc(func(ctx context.Context, _ string, _ vault.Secret) (*Candidate, error) {
		if err := s.Policy(ctx, "admin", false, &vault.Secret{}, nil); err != nil {
			t.Fatal(err)
		}
		if err := other.Check(ctx, "admin", false); err != nil {
			t.Fatal(err)
		}
		return nil, nil
	})
	if err := s.Check(ctx, "system:update", true); !errors.Is(err, ErrStale) {
		t.Fatalf("superseded check: %v", err)
	}
	v, err := s.View(ctx)
	if err != nil || v.Daily || v.CheckCause != CheckFailed || v.NextCheck.IsZero() || openAlerts(t, s)[CheckFailed] != 1 {
		t.Fatalf("late result changed the newer evidence: %+v, %v", v, err)
	}
	var conflicts int
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE actor='system:update' AND action='update.check_result'
		AND outcome='failed' AND json_extract(detail,'$.cause')='update_check_conflict'`).Scan(&conflicts); err != nil || conflicts != 1 {
		t.Fatalf("missing conflict for the superseded intent: %d, %v", conflicts, err)
	}
}
