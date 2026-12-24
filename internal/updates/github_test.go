package updates

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/githubdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type routeLocal struct {
	into      *url.URL
	transport http.RoundTripper
}

func TestGitHubSignatureFailureOpensAlertForRelease(t *testing.T) {
	t.Parallel()
	s, _, _ := holdService(t)
	s.CanCheck = func(context.Context) error { return nil }
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		doc := []release{{ID: 73, Tag: "v1.2.3", Assets: []releaseAsset{{
			ID: 74, Name: AssetName("1.2.3"), Digest: "sha256:" + strings.Repeat("a", 64),
			Size: 64, State: "uploaded",
		}}}}
		if err := json.NewEncoder(w).Encode(doc); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()
	target, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := routeLocal{target, srv.Client().Transport}
	source := newGitHub(s.Repository, s.Clock, &http.Client{Transport: transport}, &http.Client{Transport: transport})
	source.trust = testReleasePins(t).Trust
	s.Source = source
	if err := s.Check(t.Context(), "admin", false); err != nil {
		t.Fatal(err)
	}
	var objectID, message string
	if err := s.DB.SQL().QueryRowContext(t.Context(), `SELECT object_id, message FROM alerts WHERE object_type='release'
		AND condition=? AND state='open'`, SignatureInvalid).Scan(&objectID, &message); err != nil ||
		objectID != s.Repository+":73" || !strings.Contains(message, "Release 1.2.3.") {
		t.Fatalf("release alert lost its catalog identity: %q, %q, %v", objectID, message, err)
	}
}

// The script for new servers may lie beside the archive. Anything else still
// disqualifies a release.
func TestReleaseWithTheSetupScript(t *testing.T) {
	t.Parallel()
	archive := releaseAsset{ID: 2, Name: AssetName("1.2.3"), Size: 512, State: "uploaded", Digest: "sha256:" + strings.Repeat("a", 64)}
	script := releaseAsset{ID: 4, Name: "get-vernimp.sh", Size: 9, State: "uploaded"}
	for name, tc := range map[string]struct {
		assets []releaseAsset
		want   bool
	}{
		"with the script": {[]releaseAsset{script, archive}, true},
		"only the script": {[]releaseAsset{script}, false},
		"script twice":    {[]releaseAsset{archive, script, {ID: 5, Name: script.Name}}, false},
		"unknown file":    {[]releaseAsset{archive, {ID: 5, Name: "other.sh"}}, false},
	} {
		c, _, ok := release{ID: 1, Tag: "v1.2.3", Assets: tc.assets}.candidate()
		if ok != tc.want || ok && c.AssetID != archive.ID {
			t.Errorf("%s: %v, asset %d", name, ok, c.AssetID)
		}
	}
}

func TestGitHubOffersUnsignedReleaseOnlyWithoutTrust(t *testing.T) {
	t.Parallel()
	commit := strings.Repeat("c", 40)
	archive := githubdouble.Asset{ID: 2, Name: AssetName("1.2.3"), Size: 512, State: "uploaded", Digest: "sha256:" + strings.Repeat("a", 64)}
	sidecar := githubdouble.Asset{ID: 3, Name: SignatureName("1.2.3")}
	setup := githubdouble.Asset{ID: 4, Name: "get-vernimp.sh", Size: 9, State: "uploaded"}
	empty := Pins{Schema: 1}
	pinned := testReleasePins(t)
	local, err := json.Marshal(pinned)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		assets []githubdouble.Asset
		commit string
		pins   Pins
		local  []byte
		want   error
	}{
		{"archive only", []githubdouble.Asset{archive}, commit, empty, nil, nil},
		{"ignore optional signature", []githubdouble.Asset{archive, sidecar}, commit, empty, nil, nil},
		{"script for new servers", []githubdouble.Asset{setup, archive, sidecar}, commit, empty, nil, nil},
		{"tag commit required", []githubdouble.Asset{archive}, "invalid", empty, nil, ErrRelease},
		{"embedded pins", []githubdouble.Asset{archive}, commit, pinned, nil, ErrUnsigned},
		{"local pins", []githubdouble.Asset{archive}, commit, empty, local, ErrUnsigned},
		{"pinned invalid signature", []githubdouble.Asset{archive, sidecar}, commit, pinned, nil, ErrSignature},
		{"empty local record is invalid", []githubdouble.Asset{archive}, commit, empty, []byte(`{"schema":1,"publisher":"","recovery":""}`), ErrTrust},
		{"malformed local record is invalid", []githubdouble.Asset{archive}, commit, empty, []byte(`{"schema":1}`), ErrTrust},
		{"ambiguous local record is invalid", []githubdouble.Asset{archive}, commit, empty,
			fmt.Appendf(nil, `{"schema":1,"publisher":"%s","recovery":"%s","unexpected":true}`, pinned.Publisher, pinned.Recovery), ErrTrust},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := githubdouble.Double{
				Repo: "example/repository", Releases: []githubdouble.Release{{ID: 1, Tag: "v1.2.3", Assets: tc.assets}},
				Commits: map[string]string{"v1.2.3": tc.commit},
			}
			var tagLookups atomic.Int32
			api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/commits/") {
					tagLookups.Add(1)
				}
				d.ServeHTTP(w, r)
			}))
			defer api.Close()
			local, err := url.Parse(api.URL)
			if err != nil {
				t.Fatal(err)
			}
			tr := routeLocal{local, api.Client().Transport}
			g := newGitHub(d.Repo, clock.Real(), &http.Client{Transport: tr}, &http.Client{Transport: tr})
			g.trust = func() (Trust, error) { return trustFromRecords(tc.pins, tc.local, nil) }
			offer, err := g.Latest(t.Context(), "1.2.2", vault.Secret{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("catalog: got %v, want %v", err, tc.want)
			}
			download, err := g.Release(t.Context(), "1.2.3", 1, vault.Secret{})
			if !errors.Is(err, tc.want) {
				t.Fatalf("root lookup: got %v, want %v", err, tc.want)
			}
			if tc.want == ErrTrust && tagLookups.Load() != 0 {
				t.Fatal("looked up the tag after release trust failed to load")
			}
			if tc.want == nil && (offer == nil || *offer != download || offer.Commit != commit ||
				offer.Digest != strings.Repeat("a", 64) || offer.Size != 512 || offer.Proof != nil) {
				t.Fatalf("expected the archive pinned to the tag with no proof: catalog %+v, root %+v", offer, download)
			}
		})
	}
}

func testReleasePins(t *testing.T) Pins {
	t.Helper()
	publisher, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Pins{Schema: 1, Publisher: hex.EncodeToString(publisher), Recovery: hex.EncodeToString(recovery)}
}

func TestV0117ReleaseFilterNeedsAnArchiveOnlyBridge(t *testing.T) {
	t.Parallel()
	archive := releaseAsset{ID: 2, Name: "vernimp-0.1.18.tar.gz", Size: 512, State: "uploaded", Digest: "sha256:" + strings.Repeat("a", 64)}
	bridge := release{ID: 1, Tag: "v0.1.18", Assets: []releaseAsset{archive}}
	// Qualification from the v0.1.17 tag. The other rules are unchanged by
	// the bridge, including a stable, strictly newer tag.
	v0117 := func(r release) bool {
		v, tagged := strings.CutPrefix(r.Tag, "v")
		if !tagged || r.Draft || r.Prerelease || len(r.Assets) != 1 {
			return false
		}
		a := r.Assets[0]
		digest, ok := strings.CutPrefix(a.Digest, "sha256:")
		c := Candidate{Version: v, ReleaseID: r.ID, AssetID: a.ID, Size: a.Size, Digest: digest}
		return ok && a.State == "uploaded" && a.Name == AssetName(v) && c.validAsset() && Newer(v, "0.1.17")
	}
	if !v0117(bridge) {
		t.Fatal("the old updater cannot offer the archive-only bridge")
	}
	bridge.Assets = append(bridge.Assets, releaseAsset{ID: 3, Name: SignatureName("0.1.18"), Size: 200, State: "uploaded", Digest: "sha256:" + strings.Repeat("b", 64)})
	if v0117(bridge) {
		t.Fatal("v0.1.17 unexpectedly accepted a second release asset")
	}
}

func (r routeLocal) RoundTrip(req *http.Request) (*http.Response, error) {
	target := *req.URL
	target.Scheme, target.Host = r.into.Scheme, r.into.Host
	clone := req.Clone(req.Context())
	clone.URL = &target
	clone.Host = req.URL.Host
	return r.transport.RoundTrip(clone)
}

func TestGitHubChecksReleaseAndAsset(t *testing.T) {
	t.Parallel()
	body := []byte("release media")
	hash := fmt.Sprintf("sha256:%x", sha256.Sum256(body))
	commit := strings.Repeat("e", 40)
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	secret := vault.SecretString(fmt.Sprintf("%x", raw))
	defer secret.Zero()
	asset := githubdouble.Asset{ID: 41, Name: "vernimp-1.10.3.tar.gz", State: "uploaded", Digest: hash, Size: int64(len(body))}
	publisher, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	recovery, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrust(publisher, recovery)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := SignRelease(ReleaseIdentity{"1.10.3", commit, strings.TrimPrefix(hash, "sha256:"), int64(len(body))}, strings.Repeat("f", 64), private, nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	signature := githubdouble.Asset{ID: 42, Name: SignatureName("1.10.3"), State: "uploaded", Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(wire)), Size: int64(len(wire))}
	release := githubdouble.Release{ID: 21, Tag: "v1.10.3", Assets: []githubdouble.Asset{asset, signature}}
	draft := release
	draft.ID = 30
	draft.Draft = true
	draft.Tag = "v9.0.0"
	unsigned := release
	unsigned.ID, unsigned.Tag = 31, "v1.10.4"
	unsigned.Assets = []githubdouble.Asset{{ID: 43, Name: AssetName("1.10.4"), State: "uploaded", Digest: hash, Size: int64(len(body))}}
	d := githubdouble.Double{Repo: "example/repository", Bearer: string(secret.Reveal()), Releases: []githubdouble.Release{draft, release}, Commits: map[string]string{"v1.10.3": commit}, Assets: map[int64]http.HandlerFunc{41: func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://release-assets.githubusercontent.com/fixed?ticket=opaque", http.StatusFound)
	}, 42: func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(wire)
	}}}
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == apiHost {
			if strings.HasSuffix(r.URL.Path, "/releases/31") {
				copy := d
				copy.Releases = []githubdouble.Release{draft, release, unsigned}
				copy.ServeHTTP(w, r)
				return
			}
			d.ServeHTTP(w, r)
			return
		}
		if r.Host != assetHosts[0] || r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
			t.Error("credential or referrer escaped the API host")
			w.WriteHeader(400)
			return
		}
		_, _ = w.Write(body)
	}))
	defer api.Close()
	local, err := url.Parse(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr := routeLocal{local, api.Client().Transport}
	newClient := func() *http.Client { return &http.Client{Transport: tr, Timeout: 2 * time.Second} }
	g := newGitHub(d.Repo, clock.Real(), newClient(), newClient())
	g.trust = func() (Trust, error) { return trust, nil }
	ctx := t.Context()
	got, err := g.Latest(ctx, "1.9.9", secret)
	if err != nil || got == nil || got.Commit != commit || got.ReleaseID != 21 {
		t.Fatalf("candidate %v; %v", got, err)
	}
	released, err := g.Release(ctx, "1.10.3", 21, secret)
	if err != nil || released.Identity() != got.Identity() || released.Proof == nil || released.Proof.Key != proof.Key {
		t.Fatalf("release: %v; %v", released, err)
	}
	var out bytes.Buffer
	if err = g.Download(ctx, released, secret, &out); err != nil || !bytes.Equal(out.Bytes(), body) {
		t.Fatalf("download: %v", err)
	}
	for name, alter := range map[string]func(*Candidate){"digest": func(c *Candidate) { c.Digest = strings.Repeat("0", 64) }, "size": func(c *Candidate) { c.Size-- }} {
		t.Run(name, func(t *testing.T) {
			bad := released
			alter(&bad)
			if !errors.Is(g.Download(ctx, bad, secret, &out), ErrAsset) {
				t.Fatal("accepted mismatched asset")
			}
		})
	}
	if _, err = g.Release(ctx, "1.10.4", 21, secret); !errors.Is(err, ErrRelease) {
		t.Fatalf("matched the wrong tag: %v", err)
	}
	if _, err = g.Release(ctx, "1.10.4", 31, secret); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("accepted an unsigned release: %v", err)
	}
	if _, err = newGitHub("example/other", clock.Real(), newClient(), newClient()).Release(ctx, "1.10.3", 21, secret); !errors.Is(err, ErrSource) {
		t.Fatalf("matched another repository: %v", err)
	}
	t.Run("development pins block managed updates without an alert", func(t *testing.T) {
		s, _, stateDir := holdService(t)
		s.Repository, s.Source = d.Repo, g
		s.CanCheck = func(context.Context) error { return nil }
		s.CanInstall = s.CanCheck
		key := make([]byte, vault.KeySize)
		if _, err := rand.Read(key); err != nil {
			t.Fatal(err)
		}
		v, err := vault.New(1, key)
		clear(key)
		if err != nil {
			t.Fatal(err)
		}
		s.Keys = &keystore.Keystore{Vault: v, Clock: s.Clock}
		if err := s.Policy(t.Context(), "admin", false, &secret, nil); err != nil {
			t.Fatal(err)
		}
		if err := s.Check(t.Context(), "admin", false); err != nil {
			t.Fatal(err)
		}
		if view, err := s.View(t.Context()); err != nil || view.Candidate == nil ||
			view.ReleaseVerification == nil || view.ReleaseVerification.PublisherFingerprint != proof.Key {
			t.Fatalf("ordinary pins did not offer signed release: %+v, %v", view, err)
		}
		lab := trust
		lab.development = true
		g.trust = func() (Trust, error) { return lab, nil }
		t.Cleanup(func() { g.trust = func() (Trust, error) { return trust, nil } })
		assertBlocked := func() {
			t.Helper()
			view, err := s.View(t.Context())
			if err != nil || view.Candidate != nil || view.CheckCause != "update_development_trust" {
				t.Fatalf("expected a development policy status: %+v, %v", view, err)
			}
			if alerts := openAlerts(t, s); len(alerts) != 0 {
				t.Fatalf("development policy raised an alert: %v", alerts)
			}
		}
		assertBlocked() // Cached signed offer after a pin change.
		if err := s.Check(t.Context(), "admin", false); err != nil {
			t.Fatal(err)
		}
		assertBlocked()
		if p, err := loadPolicy(t.Context(), s.DB.SQL()); err != nil || p.candidate != "" || p.failure != "update_development_trust" {
			t.Fatalf("catalog refresh did not record the policy block: %+v, %v", p, err)
		}
		g.trust = func() (Trust, error) { return trust, nil }
		if err := s.Check(t.Context(), "admin", false); err != nil {
			t.Fatalf("switching to publisher pins could not be checked immediately: %v", err)
		}
		if view, err := s.View(t.Context()); err != nil || view.Candidate == nil || view.CheckCause != "" {
			t.Fatalf("publisher pins did not restore managed updates: %+v, %v", view, err)
		}
		g.trust = func() (Trust, error) { return lab, nil }
		writeOutcome(t, stateDir, Status{State: Prepared, Installed: s.Version, Candidate: got, RequestID: "update_prepared_fixture"})
		if err := s.RecordOutcome(t.Context()); err != nil {
			t.Fatal(err)
		}
		if alerts := openAlerts(t, s); len(alerts) != 0 {
			t.Fatalf("development policy raised an alert for a prepared release: %v", alerts)
		}
		if err := s.CheckRequest(t.Context(), "install", got.Version, got.ReleaseID); !errors.Is(err, ErrStale) {
			t.Fatalf("development pins allowed install of a prepared managed release: %v", err)
		}
		if err := s.CheckRequest(t.Context(), "cancel", got.Version, got.ReleaseID); err != nil {
			t.Fatalf("development policy prevented discarding the prepared release: %v", err)
		}
	})
	t.Run("unpinned and untrusted proof", func(t *testing.T) {
		g.trust = func() (Trust, error) { return Trust{}, nil }
		if got, err := g.Latest(ctx, "1.9.9", secret); err != nil || got == nil || got.Proof != nil {
			t.Fatalf("unpinned offer: %v %v", got, err)
		}
		other, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		wrong, err := NewTrust(other, recovery)
		if err != nil {
			t.Fatal(err)
		}
		g.trust = func() (Trust, error) { return wrong, nil }
		if got, err := g.Latest(ctx, "1.9.9", secret); got != nil || !errors.Is(err, ErrSignature) {
			t.Fatalf("wrongly signed offer: %v %v", got, err)
		}
	})
	t.Run("pins added during unsigned check", func(t *testing.T) {
		first := true
		g.trust = func() (Trust, error) {
			if first {
				first = false
				return Trust{}, nil
			}
			return trust, nil
		}
		if got, err := g.Latest(ctx, "1.9.9", secret); got != nil || !errors.Is(err, ErrUnsigned) {
			t.Fatalf("returned an unsigned offer after publisher pins were configured: %v %v", got, err)
		}
	})
}

func TestGitHubRefusesUnapprovedRedirectAndBoundsBody(t *testing.T) {
	t.Parallel()
	c := Candidate{Version: "1.2.3", ReleaseID: 1, AssetID: 2, Size: 16, Digest: strings.Repeat("0", 64), Commit: strings.Repeat("a", 40)}
	for _, stall := range []bool{false, true} {
		t.Run(fmt.Sprint(stall), func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != apiHost {
					t.Error("redirect followed")
					w.WriteHeader(400)
					return
				}
				if !stall {
					http.Redirect(w, r, "https://other.invalid/asset", http.StatusFound)
					return
				}
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			defer s.Close()
			local, _ := url.Parse(s.URL)
			tr := routeLocal{local, s.Client().Transport}
			g := newGitHub("example/repo", clock.Real(), &http.Client{Transport: tr}, &http.Client{Transport: tr, Timeout: 300 * time.Millisecond})
			if err := g.Download(t.Context(), c, vault.Secret{}, &bytes.Buffer{}); err == nil {
				t.Fatal("accepted refused or incomplete asset")
			}
		})
	}
}
