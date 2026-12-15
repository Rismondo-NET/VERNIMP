package updates

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/githubdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestIsPublicRepositoryMatchesOnlyTheCanonicalRepositoryInAnyCase(t *testing.T) {
	t.Parallel()
	for _, repo := range []string{PublicRepository, "rismondo-net/vernimp", "RISMONDO-NET/VERNIMP", "Rismondo-Net/Vernimp"} {
		if !IsPublicRepository(repo) {
			t.Errorf("%q is the public repository", repo)
		}
	}
	for _, repo := range []string{"", "Rismondo-NET/VERNIMP-fork", "example/VERNIMP", "Rismondo-NET/other", " Rismondo-NET/VERNIMP", "Rismondo-NET/VERNIMP/"} {
		if IsPublicRepository(repo) {
			t.Errorf("%q is not the public repository", repo)
		}
	}
	if !ValidRepository(PublicRepository) {
		t.Fatal("the public repository is not a valid repository name")
	}
}

// publicDouble serves one unsigned release of repo and counts requests that
// carried an Authorization header to any host.
func publicDouble(t *testing.T, repo, bearer string) (*GitHub, *atomic.Int32, []byte) {
	t.Helper()
	body := []byte("public release media")
	hash := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
	d := githubdouble.Double{Repo: repo, Bearer: bearer,
		Releases: []githubdouble.Release{{ID: 21, Tag: "v1.10.3", Assets: []githubdouble.Asset{{ID: 41, Name: AssetName("1.10.3"), State: "uploaded", Digest: hash, Size: int64(len(body))}}}},
		Commits:  map[string]string{"v1.10.3": strings.Repeat("e", 40)},
		Assets: map[int64]http.HandlerFunc{41: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+assetHosts[0]+"/fixed?ticket=opaque", http.StatusFound)
		}}}
	var authorized atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			authorized.Add(1)
		}
		if r.Host == apiHost {
			d.ServeHTTP(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	local, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr := routeLocal{local, srv.Client().Transport}
	newClient := func() *http.Client { return &http.Client{Transport: tr, Timeout: 2 * time.Second} }
	g := newGitHub(repo, clock.Real(), newClient(), newClient())
	g.trust = func() (Trust, error) { return Trust{}, nil }
	return g, &authorized, body
}

func TestThePublicRepositoryIsReadAnonymouslyEvenWhenGivenAToken(t *testing.T) {
	t.Parallel()
	token := vault.SecretString(testToken)
	defer token.Zero()
	for _, repo := range []string{PublicRepository, "rismondo-net/vernimp"} {
		t.Run(repo, func(t *testing.T) {
			g, authorized, body := publicDouble(t, repo, "")
			ctx := t.Context()
			got, err := g.Latest(ctx, "1.9.9", token)
			if err != nil || got == nil || got.ReleaseID != 21 || got.Commit != strings.Repeat("e", 40) {
				t.Fatalf("anonymous check with tag commit: %+v %v", got, err)
			}
			released, err := g.Release(ctx, "1.10.3", 21, token)
			if err != nil || released.Identity() != got.Identity() {
				t.Fatalf("anonymous release: %+v %v", released, err)
			}
			var out bytes.Buffer
			if err := g.Download(ctx, released, token, &out); err != nil || !bytes.Equal(out.Bytes(), body) {
				t.Fatalf("anonymous download: %v", err)
			}
			bad := released
			bad.Digest = strings.Repeat("0", 64)
			if err := g.Download(ctx, bad, token, &out); !errors.Is(err, ErrAsset) {
				t.Fatalf("anonymous download skipped the digest: %v", err)
			}
			if n := authorized.Load(); n != 0 {
				t.Fatalf("%d requests to GitHub carried an Authorization header", n)
			}
			if token.IsZero() || string(token.Reveal()) != testToken {
				t.Fatal("the caller's token was altered")
			}
		})
	}
}

func TestAPrivateForkStillSendsItsReadToken(t *testing.T) {
	t.Parallel()
	token := vault.SecretString(testToken)
	defer token.Zero()
	g, authorized, _ := publicDouble(t, "Rismondo-NET/VERNIMP-fork", testToken)
	if got, err := g.Latest(t.Context(), "1.9.9", token); err != nil || got == nil {
		t.Fatalf("private fork with token: %+v %v", got, err)
	}
	if authorized.Load() == 0 {
		t.Fatal("the private fork's token was not sent")
	}
	if _, err := g.Latest(t.Context(), "1.9.9", vault.Secret{}); !errors.Is(err, ErrSource) {
		t.Fatalf("private fork read without its token: %v", err)
	}
}

func testKeystore(t *testing.T, s *Service) {
	t.Helper()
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
}

func TestALegacyTokenIsNeitherUsedNorHandedOnForThePublicRepository(t *testing.T) {
	t.Parallel()
	s, _, dir := holdService(t)
	ctx := t.Context()
	s.CanCheck = func(context.Context) error { return nil }
	s.TokenDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, Inbox), 0o755); err != nil {
		t.Fatal(err)
	}
	testKeystore(t, s)
	// An installation that read the repository while it was private stored a
	// token bound to it (here in another letter case).
	token := vault.SecretString(testToken)
	defer token.Zero()
	if err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		id, err := s.Keys.Put(ctx, tx, "rismondo-net/vernimp", tokenPurpose, token)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE platform_updates SET token_id=? WHERE one=1`, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.Repository = PublicRepository
	// Neither check nor request may load the stored token: a nil keystore
	// would panic if either did.
	s.Keys = nil
	release := &Candidate{Version: "1.2.3", ReleaseID: 3, AssetID: 4, Size: 5, Digest: strings.Repeat("a", 64), Commit: strings.Repeat("b", 40)}
	var checks int
	s.Source = catalogFunc(func(_ context.Context, _ string, tok vault.Secret) (*Candidate, error) {
		checks++
		if !tok.IsZero() {
			t.Error("the public repository was checked with a token")
		}
		return release, nil
	})
	v, err := s.View(ctx)
	if err != nil || !v.PublicSource || !v.TokenConfigured || v.TokenSourceChanged {
		t.Fatalf("public source with a legacy token: %+v %v", v, err)
	}
	if err := s.Check(ctx, "admin", false); err != nil || checks != 1 {
		t.Fatalf("anonymous check (%d calls): %v", checks, err)
	}
	v, err = s.View(ctx)
	if err != nil || v.Candidate == nil || v.CheckCause != "" || !slices.Contains(v.Actions, "prepare") {
		t.Fatalf("anonymous offer: %+v %v", v, err)
	}
	if err := s.Request(ctx, "admin", "prepare", release.Version, release.ReleaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(s.TokenDir, TokenFile)); !os.IsNotExist(err) {
		t.Fatalf("a token was handed to root for the public repository: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, Inbox, RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := ParseRequest(raw); err != nil || r.HasToken || r.Action != "prepare" {
		t.Fatalf("queued request: %+v %v", r, err)
	}
	if strings.Contains(string(raw), testToken) {
		t.Fatal("the token is in the request")
	}
}

func TestThePublicRepositoryRefusesANewTokenAndRemovesAStoredOne(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	ctx := t.Context()
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) { return nil, nil })
	testKeystore(t, s)
	token := vault.SecretString(testToken)
	defer token.Zero()
	if err := s.Policy(ctx, "admin", false, &token, nil); err != nil {
		t.Fatal(err)
	}
	stored, err := loadPolicy(ctx, s.DB.SQL())
	if err != nil || stored.token == "" {
		t.Fatalf("private repository token: %+v %v", stored, err)
	}
	// The repository became the public one. Saving a token is refused and
	// changes nothing, the daily setting included.
	s.Repository = "RISMONDO-NET/vernimp"
	before, err := s.View(ctx)
	if err != nil || !before.PublicSource || !before.TokenConfigured || before.TokenSourceChanged {
		t.Fatalf("public view: %+v %v", before, err)
	}
	if err := s.Policy(ctx, "admin", true, &token, &before.PolicyRevision); !errors.Is(err, ErrPublicToken) {
		t.Fatalf("a new token for the public repository: %v", err)
	}
	if p, err := loadPolicy(ctx, s.DB.SQL()); err != nil || p.token != stored.token || p.daily || p.revision != stored.revision {
		t.Fatalf("a refused token changed the policy: %+v %v", p, err)
	}
	// A policy save without a token still works.
	if err := s.Policy(ctx, "admin", true, nil, &before.PolicyRevision); err != nil {
		t.Fatal(err)
	}
	mid, err := s.View(ctx)
	if err != nil || !mid.Daily || !mid.TokenConfigured {
		t.Fatalf("daily save: %+v %v", mid, err)
	}
	// Removing the stored token is the existing empty-token edit.
	if err := s.Policy(ctx, "admin", true, &vault.Secret{}, &mid.PolicyRevision); err != nil {
		t.Fatal(err)
	}
	after, err := s.View(ctx)
	if err != nil || after.TokenConfigured || after.TokenSourceChanged || !after.PublicSource || !after.Daily {
		t.Fatalf("after removal: %+v %v", after, err)
	}
	var left int
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM secrets WHERE id=?`, stored.token).Scan(&left); err != nil || left != 0 {
		t.Fatalf("the stored token was not deleted: %d %v", left, err)
	}
}

func TestAPrivateRepositoryViewIsUnchangedAndOmitsPublicSource(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	s.Source = catalogFunc(func(context.Context, string, vault.Secret) (*Candidate, error) { return nil, nil })
	v, err := s.View(t.Context())
	if err != nil || v.PublicSource {
		t.Fatalf("private view: %+v %v", v, err)
	}
	if raw := string(viewJSON(t, v)); strings.Contains(raw, "publicSource") {
		t.Fatalf("publicSource is not omitted for a private repository: %s", raw)
	}
	s.Repository = PublicRepository
	v, err = s.View(t.Context())
	if err != nil || !strings.Contains(string(viewJSON(t, v)), `"publicSource":true`) {
		t.Fatalf("public view JSON: %s %v", viewJSON(t, v), err)
	}
	// The off switch: no configured source still refuses every operation.
	s.Source = nil
	token := vault.SecretString(testToken)
	defer token.Zero()
	if err := s.Policy(t.Context(), "admin", false, &token, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("policy without a source: %v", err)
	}
	if err := s.Check(t.Context(), "admin", false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("check without a source: %v", err)
	}
}

func viewJSON(t *testing.T, v View) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
