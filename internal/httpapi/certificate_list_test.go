package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

// Keep the visible list fixed while growing the delivery history behind it.
func certificateListServer(t testing.TB, deployments int) *Server {
	t.Helper()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "list.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		must(store.CreateCAProfile(ctx, tx, store.CAProfile{ID: "ca", Name: "Sample", Environment: "lab", Source: store.CASourceManual}))
		for _, team := range []string{"a", "b"} {
			must(store.CreateTeam(ctx, tx, store.Team{ID: team, Name: team}))
		}
		for i := range 8 {
			id := fmt.Sprint(i)
			team := []string{"a", "b"}[i%2]
			must(store.CreateCertificate(ctx, tx, store.Certificate{ID: id, Name: fmt.Sprintf("Cert %d", 7-i), CAProfileID: "ca", Environment: "lab", OwnerTeamID: team, RenewBeforeDays: 30}))
			must(store.CreateConnectionProfile(ctx, tx, store.ConnectionProfile{ID: id, Name: id, Adapter: "sample", Host: id + ".invalid", Port: 443, Environment: "lab"}))
			must(store.CreateConsumer(ctx, tx, store.Consumer{ID: id, Name: id, Adapter: "sample", ConnectionProfileID: id, OwnerTeamID: team, Environment: "lab"}))
			must(store.CreateBinding(ctx, tx, store.Binding{ID: id, ConsumerID: id, CertificateID: id, ConnectionProfileID: id, Kind: "sample"}))
			for k := range 2 {
				vid := fmt.Sprintf("%d-%d", i, k)
				must(store.CreateVersion(ctx, tx, store.Version{ID: vid, CertificateID: id, OrderID: vid, Fingerprint: vid, Created: now, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour)}))
			}
		}
		for d := range deployments {
			did := fmt.Sprint(d)
			id := fmt.Sprint(d % 8)
			vid := id + "-0"
			if d >= deployments/2 {
				vid = id + "-1"
			}
			must(store.CreateDeployment(ctx, tx, store.Deployment{ID: did, VersionID: vid, ConsumerID: id, CertificateID: id, Stage: "bound", State: "succeeded", Created: now.Add(time.Duration(d) * time.Millisecond)}))
			must(store.CreateDeploymentBinding(ctx, tx, store.DeploymentBinding{DeploymentID: did, Key: "sample", BindingID: id, Kind: "sample", State: store.BindBound}))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Service: &lifecycle.Service{DB: db, Clock: clock.NewFake(now)}}
}

func certificateListCall(ctx context.Context) *call {
	return &call{r: httptest.NewRequestWithContext(ctx, "GET", "/api/v1/certificates", nil)}
}

func TestCertificateListScopeAndHistory(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 80)
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want int
	}{
		{"global", t.Context(), 8},
		{"team", authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}}), 4},
		{"empty", authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped}), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body, err := s.listCertificates(certificateListCall(tc.ctx))
			if err != nil || code != 200 {
				t.Fatalf("list returned %d, %v", code, err)
			}
			list := body.(map[string]any)["certificates"].([]certificateView)
			if list == nil || len(list) != tc.want {
				t.Fatalf("want a list of %d certificates, got %d", tc.want, len(list))
			}
			for i, v := range list {
				if !authz.VisibleOwner(tc.ctx, v.OwnerTeamID) || i > 0 && list[i-1].Name >= v.Name {
					t.Fatalf("unexpected owner or order for %q", v.Name)
				}
				if v.CurrentVersion != 2 || v.TotalBindings != 1 || v.UnprobedBindings != 1 {
					t.Fatalf("%q has version %d and %d/%d unprobed bindings", v.Name, v.CurrentVersion, v.UnprobedBindings, v.TotalBindings)
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, body, err := s.listCertificates(certificateListCall(ctx)); body != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled list returned a body or unexpected error: %v", err)
	}
}

func BenchmarkCertificateListHistory(b *testing.B) {
	for _, n := range []int{0, 80, 800} {
		b.Run(fmt.Sprintf("deployments=%d", n), func(b *testing.B) {
			s := certificateListServer(b, n)
			c := certificateListCall(b.Context())
			b.ReportAllocs()
			for b.Loop() {
				if code, _, err := s.listCertificates(c); err != nil || code != 200 {
					b.Fatalf("list returned %d, %v", code, err)
				}
			}
		})
	}
}
