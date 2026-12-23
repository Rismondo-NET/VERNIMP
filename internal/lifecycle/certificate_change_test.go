package lifecycle

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"ReviewCertificateChange": authz.Manage, "ChangeCertificate": authz.Manage})
}

type changeAdapter struct{ consumerTestAdapter }

func (changeAdapter) CheckPlaceKey(_ adapters.Binding, key pki.KeyPolicy) error {
	if key != pki.RSA3072 {
		return errors.New("unusable key")
	}
	return nil
}

func (changeAdapter) CheckPlaceNames(_ adapters.Binding, _ string, names []string) error {
	if !slices.Contains(names, "old.example.test") {
		return errors.New("place requires old name")
	}
	return nil
}

func changeFixture(t *testing.T) (consumerRemoval, CertificateInput) {
	t.Helper()
	r := newConsumerRemoval(t)
	ctx, q := t.Context(), r.db.SQL()
	r.s.Issuer = &acme.Issuer{DNS: dnsprovider.NewRegistry()}
	r.s.Adapters = adapters.NewRegistry(changeAdapter{})
	r.s.Approvals = &approval.Service{DB: r.db, Clock: r.clk, Audit: r.s.Audit}
	r.must(store.CreateUser(ctx, q, store.User{ID: "usr_admin", Username: "admin", Role: "admin"}))
	for _, env := range environmentOrder {
		r.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: env, Name: env, Environment: env}))
		r.must(store.CreateDNSProfile(ctx, q, store.DNSProfile{ID: "dns-" + env, Name: env, Environment: env, Zones: []string{"example.test"}}))
	}
	r.must(store.CreateCertificate(ctx, q, store.Certificate{ID: "original", Name: "Original", Environment: "staging", CAProfileID: "staging", DNSProfileIDs: []string{"dns-staging"}, Names: []string{"old.example.test"}, KeyPolicy: "rsa-3072", Created: r.clk.Now()}))
	r.must(store.CreateBinding(ctx, q, store.Binding{ID: "binding", CertificateID: "original", ConsumerID: "cns", ConnectionProfileID: "connection", Kind: "listener", Endpoints: []store.Endpoint{{Host: "192.0.2.1", Port: 443, SNI: "old.example.test"}}}))
	return r, CertificateInput{CAProfileID: "production", DNSProfileIDs: []string{"dns-production"}, Names: []string{"NEW.example.test."}, KeyPolicy: "ecdsa-p256"}
}

func TestCertificateChangeReviewNamesEveryPlaceAndStoresNothing(t *testing.T) {
	t.Parallel()
	r, change := changeFixture(t)
	ctx, q := t.Context(), r.db.SQL()
	admin := r.as(authz.Admin)
	review := func() ChangePlan {
		t.Helper()
		plan, err := admin.ReviewCertificateChange(ctx, "original", change)
		r.must(err)
		return plan
	}
	first := review()
	if !first.Production || first.Renews || first.Environment != "production" || first.Issuer != "production" || !slices.Equal(first.Names, []string{"new.example.test"}) || len(first.Places) != 1 {
		t.Fatalf("plan: %+v", first)
	}
	if p := first.Places[0]; p.Problem == "" || p.Later || !slices.Equal(p.Uncovered, []string{"old.example.test"}) {
		t.Fatalf("place: %+v", p)
	}
	if again := review(); again.Review != first.Review {
		t.Fatal("the same change has another review")
	}
	last := first.Review
	for name, alter := range map[string]string{
		"contact of the CA":  `UPDATE ca_profiles SET directory_url='https://ca.example.test/directory' WHERE id='production'`,
		"place":              `UPDATE bindings SET endpoints='[{"host":"192.0.2.1","port":443,"sni":"new.example.test"}]' WHERE id='binding'`,
		"paused system":      `UPDATE consumers SET paused=1 WHERE id='cns'`,
		"names in between":   `UPDATE certificates SET names='["old.example.test","other.example.test"]' WHERE id='original'`,
		"renewal in between": `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms) VALUES('v','original','o','','','','f',0,1,'1',1)`,
	} {
		_, err := q.ExecContext(ctx, alter)
		r.must(err)
		if _, _, err := admin.ChangeCertificate(ctx, "original", "", change, last); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: the old review was accepted: %v", name, err)
		}
		last = review().Review
	}
	var jobs, approvals int
	r.must(q.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM jobs),(SELECT count(*) FROM approvals)`).Scan(&jobs, &approvals))
	if jobs+approvals != 0 {
		t.Fatalf("a review left %d jobs and %d approvals", jobs, approvals)
	}
}

func TestCertificateChangeRefusesWhatCannotBeOrdered(t *testing.T) {
	t.Parallel()
	r, draft := changeFixture(t)
	ctx, q := t.Context(), r.db.SQL()
	if _, err := r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage}).ReviewCertificateChange(ctx, "original", draft); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("team: %v", err)
	}
	admin := r.as(authz.Admin)
	for name, change := range map[string]func(*CertificateInput){
		"CA of a lower environment": func(d *CertificateInput) { d.CAProfileID, d.DNSProfileIDs = "lab", []string{"dns-lab"} },
		"no zone for the name":      func(d *CertificateInput) { d.Names = []string{"other.invalid"} },
		"key":                       func(d *CertificateInput) { d.KeyPolicy = "unsupported" },
		"no DNS provider":           func(d *CertificateInput) { d.DNSProfileIDs = nil },
		"no name":                   func(d *CertificateInput) { d.Names = nil },
		"nothing changed": func(d *CertificateInput) {
			*d = CertificateInput{CAProfileID: "staging", Names: []string{"old.example.test"}, KeyPolicy: "rsa-3072", DNSProfileIDs: []string{"dns-staging"}}
		},
	} {
		d := draft
		change(&d)
		if _, err := admin.ReviewCertificateChange(ctx, "original", d); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// What a team may not use is refused for its certificate, whoever asks.
	_, err := q.ExecContext(ctx, `UPDATE certificates SET owner_team_id='team' WHERE id='original'`)
	r.must(err)
	r.must(store.UpdateTeam(ctx, q, store.Team{ID: "team", Name: "team", AllowedNamePatterns: []string{"old.example.test"}}))
	r.must(r.db.Tx(ctx, func(tx *sql.Tx) error {
		return store.ReplaceTeamProfileAccess(ctx, tx, "team", store.TeamProfiles{CA: []string{"staging"}, DNS: []string{"dns-staging"}})
	}))
	own := CertificateInput{CAProfileID: "staging", Names: []string{"new.example.test"}, KeyPolicy: "rsa-3072", DNSProfileIDs: []string{"dns-staging"}}
	if _, err := admin.ReviewCertificateChange(ctx, "original", own); !errors.Is(err, ErrInvalid) {
		t.Fatalf("name outside the team: %v", err)
	}
	own.Names, own.CAProfileID, own.DNSProfileIDs = []string{"old.example.test"}, "production", []string{"dns-production"}
	if _, err := admin.ReviewCertificateChange(ctx, "original", own); !errors.Is(err, ErrInvalid) {
		t.Fatalf("CA outside the team: %v", err)
	}
	_, err = q.ExecContext(ctx, `UPDATE certificates SET owner_team_id=NULL WHERE id='original'`)
	r.must(err)
	for name, alter := range map[string][2]string{
		"Resume":  {`UPDATE certificates SET paused=1 WHERE id='original'`, `UPDATE certificates SET paused=0 WHERE id='original'`},
		"restore": {`UPDATE certificates SET archived=1,paused=1 WHERE id='original'`, `UPDATE certificates SET archived=0,paused=0 WHERE id='original'`},
		"by hand": {`UPDATE ca_profiles SET source='manual' WHERE id='staging'`, `UPDATE ca_profiles SET source='acme' WHERE id='staging'`},
		"new CSR": {`INSERT INTO certificate_public_csrs(certificate_id,der) VALUES('original',x'30')`, `DELETE FROM certificate_public_csrs`},
	} {
		_, err := q.ExecContext(ctx, alter[0])
		r.must(err)
		if _, err := admin.ReviewCertificateChange(ctx, "original", draft); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
		_, err = q.ExecContext(ctx, alter[1])
		r.must(err)
	}
	if !coversHost([]string{"*.example.test"}, "a.example.test") || coversHost([]string{"*.example.test"}, "a.b.example.test") {
		t.Fatal("wildcard mismatch")
	}
}

func TestRenewalTimingBeforeAndAfterIssuance(t *testing.T) {
	t.Parallel()
	r, draft := changeFixture(t)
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
		r.must(admin.SetRenewalTiming(ctx, "original", current, days))
		current = days
	}
	now := r.clk.Now()
	r.must(store.CreateVersion(ctx, q, store.Version{ID: "first", CertificateID: "original", OrderID: "first", Fingerprint: "first",
		Created: now, NotBefore: now, NotAfter: now.Add(90 * testDay)}))
	r.must(admin.SetRenewalTiming(ctx, "original", 365, 75))
}
