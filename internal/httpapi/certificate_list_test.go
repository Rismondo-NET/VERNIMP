package httpapi

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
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

// The optional columns of the lists: the owner's name, the serial number of
// the current version and the last delivery, all within the caller's scope.
func TestListColumns(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 16)
	s.Service.Adapters = adapters.NewRegistry()
	team := authz.WithReadScope(t.Context(), authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := s.db().ExecContext(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE versions SET serial='0a'||id`)
	if err := store.CreateCertificate(t.Context(), s.db(), store.Certificate{ID: "new", Name: "New", CAProfileID: "ca", Environment: "lab", OwnerTeamID: "a", RenewBeforeDays: 30}); err != nil {
		t.Fatal(err)
	}
	bound := time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)
	exec(`UPDATE deployments SET bound_ms=NULL`)
	exec(`UPDATE deployments SET bound_ms=? WHERE id IN ('0','1')`, bound.UnixMilli())
	exec(`UPDATE deployments SET bound_ms=? WHERE id='8'`, bound.Add(-time.Hour).UnixMilli())
	exec(`UPDATE deployments SET mode='import',bound_ms=? WHERE id='2'`, bound.UnixMilli())
	// The team may not see a later delivery of another team's certificate to its consumer.
	exec(`INSERT INTO deployments(id,version_id,consumer_id,certificate_id,state,bound_ms,created_ms,updated_ms)
		SELECT 'foreign',d.version_id,'0',d.certificate_id,'succeeded',?,1,1 FROM deployments d JOIN certificates c ON c.id=d.certificate_id WHERE c.owner_team_id<>'a' LIMIT 1`, bound.Add(time.Hour).UnixMilli())

	_, body, err := s.listCertificates(certificateListCall(team))
	if err != nil {
		t.Fatal(err)
	}
	serials := map[string]string{}
	for _, c := range body.(map[string]any)["certificates"].([]certificateView) {
		if c.OwnerTeamName != "a" {
			t.Errorf("certificate %s names the owner %q", c.ID, c.OwnerTeamName)
		}
		serials[c.ID] = c.Serial
	}
	if want := map[string]string{"0": "0a0-1", "2": "0a2-1", "4": "0a4-1", "6": "0a6-1", "new": ""}; !maps.Equal(serials, want) {
		t.Errorf("serial numbers %v, want %v", serials, want)
	}

	_, body, err = s.listConsumers(certificateListCall(team))
	if err != nil {
		t.Fatal(err)
	}
	last := map[string]string{}
	for _, c := range body.(map[string]any)["consumers"].([]consumerView) {
		if c.OwnerTeamName != "a" {
			t.Errorf("consumer %s names the owner %q", c.ID, c.OwnerTeamName)
		}
		last[c.ID] = ""
		if c.LastDeliveryAt != nil {
			last[c.ID] = *c.LastDeliveryAt
		}
	}
	if want := map[string]string{"0": "2026-01-01T10:00:00Z", "2": "", "4": "", "6": ""}; !maps.Equal(last, want) {
		t.Errorf("last deliveries %v, want %v", last, want)
	}
}

func TestCertificateRenewalTimingRange(t *testing.T) {
	t.Parallel()
	s := certificateListServer(t, 0)
	ctx, q, now := t.Context(), s.db(), s.Service.Clock.Now()
	s.Service.Issuer = &acme.Issuer{DB: s.Service.DB, Clock: s.Service.Clock}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "managed", Name: "Managed", Environment: "lab", Source: store.CASourceACME}))
	const day = 24 * time.Hour
	for _, tc := range []struct {
		id       string
		lifetime time.Duration
		min, max int
	}{
		{"unissued", 0, 1, 365}, {"ninety", 90 * day, 15, 81}, {"short", 3 * day, 0, 0},
		{"long", 2190*day + time.Second, 0, 0}, {"fractional", 90*day + time.Second, 16, 81},
	} {
		must(store.CreateCertificate(ctx, q, store.Certificate{ID: tc.id, Name: tc.id, Environment: "lab", CAProfileID: "managed", RenewBeforeDays: 365}))
		if tc.lifetime != 0 {
			must(store.CreateVersion(ctx, q, store.Version{ID: tc.id, CertificateID: tc.id, OrderID: tc.id, Fingerprint: tc.id,
				Created: now, NotBefore: now, NotAfter: now.Add(tc.lifetime)}))
		}
		_, body, err := s.listCertificates(certificateListCall(ctx))
		must(err)
		found := false
		for _, v := range body.(map[string]any)["certificates"].([]certificateView) {
			r := v.RenewalTimingRange
			if v.CAProfileID == "ca" && (r == nil || r.Min != 1 || r.Max != 365 || r.AutomaticOnly) {
				t.Fatalf("manual: %+v", r)
			}
			if v.ID != tc.id {
				continue
			}
			found = true
			if r == nil || r.Min != tc.min || r.Max != tc.max || r.AutomaticOnly != (tc.min == 0) || (r.Reason != "") != r.AutomaticOnly {
				t.Fatalf("%s: %+v", tc.id, r)
			}
			if v.RenewBeforeDays != 365 || v.RenewalOverrideDoesNotFit != (tc.lifetime != 0) || tc.lifetime != 0 && v.RenewalSource != "fraction" {
				t.Fatalf("unexpected stored setting or fallback: %+v", v)
			}
		}
		if !found {
			t.Fatalf("missing %s", tc.id)
		}
	}
}

func TestCertificateListBindingReads(t *testing.T) {
	const n = 16
	s := historyServer(t, n, 8)
	addHistory(t, s, n, 8, 160)
	// Allow one source and one renewal lookup per manual certificate,
	// plus inventory, heads, revocations, shared CA, team names and binding counts.
	if reads := snapshotStatements(t, s, s.listCertificates); reads > 2*n+6 {
		t.Fatalf("%d reads for %d certificates, expected grouped binding counts", reads, n)
	}
}

func TestCertificateListBindingScopeAndErrors(t *testing.T) {
	s := certificateListServer(t, 16)
	ctx := t.Context()
	exec := func(stmt string) {
		t.Helper()
		if _, err := s.db().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE consumers SET paused=1 WHERE id IN ('0','1')`)
	exec(`UPDATE bindings SET certificate_id='0' WHERE id IN ('1','2')`)
	exec(`UPDATE deployments SET version_id='4-0' WHERE id='12'`)
	exec(`UPDATE certificates SET archived=1, paused=1 WHERE id='6'`)
	team := authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped, Teams: []store.TeamGrant{{TeamID: "a", Access: authz.TeamRead}}})
	list := func(ctx context.Context, query, role string) map[string]certificateView {
		t.Helper()
		c := certificateListCall(ctx)
		c.r.URL.RawQuery, c.user.Role = query, role
		code, body, err := s.listCertificates(c)
		if err != nil || code != 200 {
			t.Fatalf("list returned %d, %v", code, err)
		}
		out := map[string]certificateView{}
		for _, v := range body.(map[string]any)["certificates"].([]certificateView) {
			out[v.ID] = v
		}
		return out
	}
	all := list(ctx, "include=archived", "admin")
	if len(all) != 8 || !all["6"].Archived || all["0"].BindingIDs != nil || all["0"].TotalBindings != 3 || all["0"].PausedBindings != 2 {
		t.Fatal("archived inventory or global binding counts changed")
	}
	// Invalid evidence must fail a visible list without returning a partial
	// body. An archived or out-of-scope plan must not break another list.
	exec(`UPDATE deployments SET failure_evidence='invalid' WHERE certificate_id IN ('3','6')`)
	exec(`UPDATE deployments SET certificate_id='0', version_id='0-1', failure_evidence='invalid' WHERE id='9'`)
	visible := list(team, "include=binding_ids", "viewer")
	v := visible["0"]
	if len(visible) != 3 || v.BindingIDs == nil || !slices.Equal(*v.BindingIDs, []string{"0", "2"}) ||
		v.TotalBindings != 2 || v.PausedBindings != 1 || v.UnprobedBindings != 1 || v.NotVerifiedBindings != 1 {
		t.Fatalf("unexpected scoped bindings: %+v", v)
	}
	if ids := visible["2"].BindingIDs; ids == nil || *ids == nil || len(*ids) != 0 {
		t.Fatal("certificate without bindings must include an empty array")
	}
	if visible["4"].NotVerifiedBindings != 1 || visible["4"].UnprobedBindings != 0 {
		t.Fatal("older version counted as current")
	}
	if _, body, err := s.listCertificates(certificateListCall(ctx)); body != nil || err == nil {
		t.Fatalf("expected visible evidence error and no response body, got %v", err)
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
