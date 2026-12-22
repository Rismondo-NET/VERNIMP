package lifecycle

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"ReviseCertificate": authz.Manage})
}

type revisionAdapter struct{ consumerTestAdapter }

func (revisionAdapter) CheckPlaceKey(_ adapters.Binding, key pki.KeyPolicy) error {
	if key != pki.RSA3072 {
		return errors.New("unusable key")
	}
	return nil
}

func (revisionAdapter) CheckPlaceNames(_ adapters.Binding, _ string, names []string) error {
	if !slices.Contains(names, "old.example.test") {
		return errors.New("place requires old name")
	}
	return nil
}

func revisionFixture(t *testing.T) (consumerRemoval, CertificateInput) {
	t.Helper()
	r := newConsumerRemoval(t)
	ctx, q := t.Context(), r.db.SQL()
	r.s.Issuer = &acme.Issuer{DNS: dnsprovider.NewRegistry()}
	r.s.Adapters = adapters.NewRegistry(revisionAdapter{})
	r.must(store.CreateUser(ctx, q, store.User{ID: "usr_admin", Username: "admin", Role: "admin"}))
	for _, env := range environmentOrder {
		r.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: env, Name: env, Environment: env}))
		r.must(store.CreateDNSProfile(ctx, q, store.DNSProfile{ID: "dns-" + env, Name: env, Environment: env, Zones: []string{"example.test"}}))
	}
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "original", Name: "Original", Environment: "staging", CAProfileID: "staging", DNSProfileIDs: []string{"dns-staging"}, Names: []string{"old.example.test"}, KeyPolicy: "rsa-3072", Created: r.clk.Now()}))
	r.must(store.CreateBinding(ctx, q, store.Binding{ID: "binding", CertificateID: "original", ConsumerID: "cns", ConnectionProfileID: "connection", Kind: "listener", Endpoints: []store.Endpoint{{Host: "192.0.2.1", Port: 443, SNI: "old.example.test"}}}))
	return r, CertificateInput{Name: "Revised", Environment: "production", CAProfileID: "production", DNSProfileIDs: []string{"dns-production"}, Names: []string{"NEW.example.test."}, KeyPolicy: "ecdsa-p256", RenewBeforeDays: 12}
}

func TestCertificateRevisionPreservesOriginalAndRejectsStaleReview(t *testing.T) {
	t.Parallel()
	r, draft := revisionFixture(t)
	ctx, q := t.Context(), r.db.SQL()
	admin := r.as(authz.Admin)
	original, err := store.GetCertificate(ctx, q, "original")
	r.must(err)
	r.must(store.CreateVersion(ctx, q, store.Version{ID: "version", CertificateID: original.ID, OrderID: "order", Fingerprint: "first", Created: r.clk.Now(),
		NotBefore: r.clk.Now(), NotAfter: r.clk.Now().Add(47 * testDay)}))
	preview := func() RevisionPlan {
		t.Helper()
		plan, id, err := admin.ReviseCertificate(ctx, original.ID, draft, "")
		r.must(err)
		if id != "" || len(plan.Review) != 64 || plan.IssuerEnvironment != "production" || plan.PreviousIssuerEnvironment != "staging" || len(plan.Bindings) != 1 || !plan.Bindings[0].Production || !plan.Bindings[0].NameProblem || !plan.Bindings[0].KeyProblem {
			t.Fatalf("preview: %+v", plan)
		}
		return plan
	}
	first := preview()
	if !slices.Equal(first.Bindings[0].Uncovered, []string{"old.example.test"}) {
		t.Fatal(first)
	}
	stale := func(review string, in CertificateInput) {
		t.Helper()
		if _, id, err := admin.ReviseCertificate(ctx, original.ID, in, review); !errors.Is(err, ErrConflict) || id != "" {
			t.Fatalf("stale review: %q %v", id, err)
		}
		all, err := store.ListCertificates(ctx, q)
		r.must(err)
		if len(all) != 1 {
			t.Fatalf("unexpected certificate count: %d", len(all))
		}
	}
	changed := draft
	changed.RenewBeforeDays++
	stale(first.Review, changed)
	_, err = q.ExecContext(ctx, `UPDATE ca_profiles SET contact_email='issuer@example.test' WHERE id='production'`)
	r.must(err)
	stale(first.Review, draft)
	first = preview()
	r.must(store.SetBindingEndpoints(ctx, q, "binding", []store.Endpoint{{Host: "new.example.test", Port: 443}}))
	stale(first.Review, draft)
	second := preview()
	hash, _, err := approval.StandingReplacement(ctx, q, original, r.clk.Now())
	r.must(err)
	grants := approval.Service{DB: r.db, Clock: r.clk, Audit: r.s.Audit}
	_, err = grants.Create(ctx, "usr_admin", approval.CreateInput{Kind: approval.Standing, CertificateID: original.ID, ScopeHash: hash, End: r.clk.Now().Add(24 * time.Hour), Actions: []string{approval.ActionRenew}})
	r.must(err)
	stale(second.Review, draft)
	plan := preview()
	if plan.Standing == nil || len(plan.Bindings[0].Uncovered) != 0 {
		t.Fatal(plan)
	}
	_, id, err := admin.ReviseCertificate(ctx, original.ID, draft, plan.Review)
	r.must(err)
	got, err := store.GetCertificate(ctx, q, id)
	r.must(err)
	if !got.Paused || got.CAProfileID != "production" || got.Environment != "production" || got.RenewBeforeDays != 12 || got.KeyPolicy != "ecdsa-p256" || !slices.Equal(got.Names, []string{"new.example.test"}) || !slices.Equal(got.DNSProfileIDs, draft.DNSProfileIDs) {
		t.Fatalf("revision: %+v", got)
	}
	after, err := store.GetCertificate(ctx, q, original.ID)
	r.must(err)
	if !reflect.DeepEqual(original, after) {
		t.Fatalf("original changed: %+v", after)
	}
	for _, cert := range []store.Certificate{original, got} {
		links, err := store.CertificateRevisionLinks(ctx, q, cert.ID)
		r.must(err)
		bindings, err := store.ListCertificateBindings(ctx, q, cert.ID)
		r.must(err)
		versions, err := store.ListVersions(ctx, q, cert.ID)
		r.must(err)
		_, grant, err := approval.StandingReplacement(ctx, q, cert, r.clk.Now())
		r.must(err)
		if len(links) != 1 || links[0].Original != (cert.ID == id) || links[0].ID == cert.ID {
			t.Fatalf("links: %+v", links)
		}
		if cert.ID == id {
			if len(bindings) != 0 || len(versions) != 0 || grant != nil {
				t.Fatal("state transferred")
			}
		} else if len(bindings) != 1 || len(versions) != 1 || !reflect.DeepEqual(grant, plan.Standing) {
			t.Fatal("original lost state")
		}
	}
	var n int
	r.must(q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='certificate.revision_prepared' AND object_id='original' AND json_extract(detail,'$.revision')=?`, id).Scan(&n))
	if n != 1 {
		t.Fatalf("revision events: %d", n)
	}
}

func TestRenewalTimingBeforeAndAfterIssuance(t *testing.T) {
	t.Parallel()
	r, draft := revisionFixture(t)
	ctx, q, admin := t.Context(), r.db.SQL(), r.as(authz.Admin)
	for _, days := range []int{-1, 366} {
		draft.RenewBeforeDays = days
		if _, err := r.s.doCreateCertificate(ctx, "usr_admin", "", draft); !errors.Is(err, ErrInvalid) {
			t.Fatalf("create with %d: %v", days, err)
		}
		if err := admin.SetRenewalTiming(ctx, "original", 0, days); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unissued timing with %d: %v", days, err)
		}
	}
	current := 0
	for _, days := range []int{1, 0, 365} {
		draft.RenewBeforeDays = days
		_, _, err := admin.ReviseCertificate(ctx, "original", draft, "")
		r.must(err)
		r.must(admin.SetRenewalTiming(ctx, "original", current, days))
		current = days
	}
	now := r.clk.Now()
	r.must(store.CreateVersion(ctx, q, store.Version{ID: "first", CertificateID: "original", OrderID: "first", Fingerprint: "first",
		Created: now, NotBefore: now, NotAfter: now.Add(90 * testDay)}))
	if _, _, err := admin.ReviseCertificate(ctx, "original", draft, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("issued revision with 365: %v", err)
	}
	draft.RenewBeforeDays = 75
	_, _, err := admin.ReviseCertificate(ctx, "original", draft, "")
	r.must(err)
	r.must(admin.SetRenewalTiming(ctx, "original", 365, 75))
}

func TestCertificateRevisionValidatesEveryDraft(t *testing.T) {
	t.Parallel()
	r, draft := revisionFixture(t)
	ctx := t.Context()
	if _, _, err := r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage}).ReviseCertificate(ctx, "original", draft, ""); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("team: %v", err)
	}
	admin := r.as(authz.Admin)
	for name, change := range map[string]func(*CertificateInput){
		"owner":                 func(d *CertificateInput) { d.OwnerTeamID = "team" },
		"issuer downgrade":      func(d *CertificateInput) { d.CAProfileID = "lab" },
		"environment downgrade": func(d *CertificateInput) { d.Environment = "lab" },
		"production issuer":     func(d *CertificateInput) { d.Environment = "staging" },
		"production DNS":        func(d *CertificateInput) { d.Environment = "staging"; d.CAProfileID = "staging" },
		"coverage":              func(d *CertificateInput) { d.Names = []string{"other.invalid"} },
		"key":                   func(d *CertificateInput) { d.KeyPolicy = "unsupported" },
		"renewal":               func(d *CertificateInput) { d.RenewBeforeDays = 366 },
		"no proof":              func(d *CertificateInput) { d.DNSProfileIDs = nil },
		"no change": func(d *CertificateInput) {
			*d = CertificateInput{Name: "Duplicate", CAProfileID: "staging", Environment: "staging", Names: []string{"old.example.test"}, KeyPolicy: "rsa-3072", DNSProfileIDs: []string{"dns-staging"}}
		},
	} {
		d := draft
		change(&d)
		if _, _, err := admin.ReviseCertificate(ctx, "original", d, ""); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if !revisionCovers([]string{"*.example.test"}, "a.example.test") || revisionCovers([]string{"*.example.test"}, "a.b.example.test") {
		t.Fatal("wildcard mismatch")
	}
}
