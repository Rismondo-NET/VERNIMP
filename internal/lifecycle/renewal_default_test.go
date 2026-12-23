package lifecycle

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"PreviewRenewalDefault": authz.Manage, "SetRenewalDefault": authz.Manage})
}

// defaultFixture has an ACME CA with a renewal window cache and the
// certificate "cert" without a version.
func defaultFixture(t *testing.T) *initFixture {
	f := newInitFixture(t)
	f.exec(`DELETE FROM versions`)
	f.s.Issuer = &acme.Issuer{DB: f.db, Clock: f.clk, Audit: f.s.Audit}
	return f
}

func (f *initFixture) version(id, certificate string, from time.Time, lifetime time.Duration) store.Version {
	f.t.Helper()
	f.must(store.CreateVersion(f.t.Context(), f.db.SQL(), store.Version{ID: id, CertificateID: certificate, OrderID: "order_" + id, LeafPEM: "-", ChainPEM: "-",
		KeySecretID: "key", Fingerprint: "fp_" + id, NotBefore: from, NotAfter: from.Add(lifetime), Serial: id, Created: from}))
	v, err := store.LatestVersion(f.t.Context(), f.db.SQL(), certificate)
	f.must(err)
	return v
}

func (f *initFixture) window(version string, start, end, pick time.Time) {
	f.t.Helper()
	f.exec(`INSERT OR REPLACE INTO renewal_info(version_id,next_read_ms,window_start_ms,window_end_ms,pick_ms) VALUES(?,?,?,?,?)`,
		version, store.Ms(f.clk.Now().Add(time.Hour)), store.Ms(start), store.Ms(end), store.Ms(pick))
}

func TestDefaultRenewalTimeByLifetime(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		days, share int
		left        float64 // days left when renewal starts
		source      string
	}{
		{3650, 20, 730, "default"}, {3650, 50, 1825, "default"}, {3650, 66, 2409, "default"},
		{398, 0, 398.0 / 3, "fraction"}, {398, 20, 79.6, "default"}, {398, 50, 199, "default"}, {398, 66, 262.68, "default"},
		{200, 20, 40, "default"}, {200, 50, 100, "default"},
		{100, 20, 20, "default"}, {100, 50, 50, "default"},
		{47, 20, 9.4, "default"}, {47, 50, 23.5, "default"},
		// Three days always stay for retries.
		{10, 0, 10.0 / 3, "fraction"}, {10, 20, 3, "default"}, {10, 50, 5, "default"}, {10, 66, 6.6, "default"},
	} {
		t.Run(fmt.Sprintf("%d days, %d percent", c.days, c.share), func(t *testing.T) {
			f := defaultFixture(t)
			now := f.clk.Now()
			v := f.version("v", "cert", now, time.Duration(c.days)*testDay)
			f.exec(`UPDATE policy SET renewal_share=NULLIF(?,0)`, c.share)
			cert, err := store.GetCertificate(t.Context(), f.db.SQL(), "cert")
			f.must(err)
			p, err := f.s.RenewalPlan(t.Context(), cert, v)
			f.must(err)
			want := v.NotAfter.Add(-time.Duration(c.left * float64(testDay)))
			if d := p.OrderAt().Sub(want); d > time.Minute || d < -time.Minute || p.Source != c.source || p.Share != c.share {
				t.Fatalf("%s %d%%: ordered at %v, want %v", p.Source, p.Share, p.OrderAt(), want)
			}
		})
	}
}

func TestDefaultRenewalTimeAndTheCA(t *testing.T) {
	t.Parallel()
	const lifetime = 90 * testDay
	for name, c := range map[string]struct {
		start, end, pick int // days after issuance
		at               int
		source           string
	}{
		"earlier window wins":      {40, 44, 42, 42, "ari"},
		"later window is not used": {70, 74, 72, 63, "default"},
		"mass revocation wins":     {-2, -1, -1, -1, "ari"},
		"no window":                {0, 0, 0, 63, "default"},
	} {
		t.Run(name, func(t *testing.T) {
			f := defaultFixture(t)
			issued := f.clk.Now()
			v := f.version("v", "cert", issued, lifetime)
			f.exec(`UPDATE policy SET renewal_share=30`)
			if c.pick != 0 {
				day := func(n int) time.Time { return issued.Add(time.Duration(n) * testDay) }
				f.window("v", day(c.start), day(c.end), day(c.pick))
			}
			cert, err := store.GetCertificate(t.Context(), f.db.SQL(), "cert")
			f.must(err)
			p, err := f.s.RenewalPlan(t.Context(), cert, v)
			f.must(err)
			if want := issued.Add(time.Duration(c.at) * testDay); p.Source != c.source || !p.Starts.Equal(want) {
				t.Fatalf("%s at %v, want %s at %v", p.Source, p.Starts, c.source, want)
			}
			// Days chosen for the certificate win over the default.
			cert.RenewBeforeDays = 20
			if p, err = f.s.RenewalPlan(t.Context(), cert, v); err != nil || p.Source != "override" || p.Share != 0 || !p.Starts.Equal(v.NotAfter.Add(-20*testDay)) {
				t.Fatalf("own days: %+v, %v", p, err)
			}
		})
	}
}

// A change with thousands of certificates says what it does and does exactly
// that: certificates that become due at once are ordered one after another.
func TestSetDefaultRenewalTimeSpreadsOrders(t *testing.T) {
	t.Parallel()
	f := defaultFixture(t)
	ctx, q, admin, now := t.Context(), f.db.SQL(), f.s.As(Actor{ID: "admin", Role: authz.Admin}), f.clk.Now()
	const n = 6000
	f.must(f.db.Tx(ctx, func(tx *sql.Tx) error {
		// 100 days each, issued 0 to 59 days ago. With 60 % of the lifetime left
		// those issued 40 or more days ago are due.
		_, err := tx.ExecContext(ctx, `
			WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<?-1)
			INSERT INTO certificates(id,name,names,ca_profile_id,key_policy,renew_before_days,environment,created_ms)
			SELECT 'c'||i,'cert'||i,json_array('c'||i||'.example.test'),'ca','ecdsa-p256',0,'lab',0 FROM n`, n)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO versions(id,certificate_id,order_id,leaf_pem,chain_pem,key_secret_id,fingerprint,not_before_ms,not_after_ms,serial,created_ms)
			SELECT 'v'||id,id,'o'||id,'-','-','-',id,?1-age*86400000,?1+(100-age)*86400000,id,?1-age*86400000
			FROM (SELECT id,CAST(substr(id,2) AS INTEGER)%60 age FROM certificates WHERE id<>'cert')`, store.Ms(now))
		return err
	}))
	f.exec(`UPDATE certificates SET paused=1 WHERE id='c59'`)
	f.exec(`UPDATE certificates SET renew_before_days=30 WHERE id='c58'`)

	preview, err := admin.PreviewRenewalDefault(ctx, 60)
	f.must(err)
	// "cert" has no version yet and is reached from its first issuance.
	if preview.Certificates != n || preview.OwnDays != 1 || preview.Earlier != n-1 || preview.Later != 0 || preview.DueNow != n/60*20-2 {
		t.Fatalf("preview: %+v", preview)
	}
	if len(preview.Due) != maxRenewalChanges || preview.DueUntil == nil || preview.DueUntil.After(now.Add(renewalSpreadWithin)) {
		t.Fatalf("spread until %v, %d listed", preview.DueUntil, len(preview.Due))
	}
	changed, err := admin.SetRenewalDefault(ctx, 0, 60)
	f.must(err)
	if changed.DueNow != preview.DueNow || !changed.DueUntil.Equal(*preview.DueUntil) {
		t.Fatalf("the change differs from its preview: %+v", changed)
	}
	dueBy := func(at time.Time) (due int) {
		t.Helper()
		certs, err := store.ListCertificates(ctx, q)
		f.must(err)
		for _, c := range certs {
			if c.ID == "cert" || c.Paused {
				continue
			}
			v, err := store.LatestVersion(ctx, q, c.ID)
			f.must(err)
			p, err := f.s.RenewalPlanForReport(ctx, c, v, now)
			f.must(err)
			if !p.OrderAt().After(at) {
				due++
			}
		}
		return due
	}
	if at, hour := dueBy(now), dueBy(now.Add(time.Hour)); at != 1 || hour > 31 {
		t.Fatalf("%d certificates are due at once and %d within an hour", at, hour)
	}
	if due := dueBy(*changed.DueUntil); due < changed.DueNow {
		t.Fatalf("%d of %d are due at the end of the spread", due, changed.DueNow)
	}
	var detail string
	f.must(q.QueryRowContext(ctx, `SELECT detail FROM audit_log WHERE action='policy.renewal_default_changed'`).Scan(&detail))
	if !strings.Contains(detail, `"previousSharePercent":0`) || !strings.Contains(detail, `"sharePercent":60`) {
		t.Fatal(detail)
	}
	// Back to automatic timing nothing of the change stays.
	_, err = admin.SetRenewalDefault(ctx, 60, 0)
	f.must(err)
	var holds int
	f.must(q.QueryRowContext(ctx, `SELECT count(*) FROM versions WHERE renewal_hold_ms IS NOT NULL`).Scan(&holds))
	if holds != 0 {
		t.Fatalf("%d certificates still wait", holds)
	}
}

func TestSetDefaultRenewalTimeRefusals(t *testing.T) {
	t.Parallel()
	f := defaultFixture(t)
	ctx := t.Context()
	as := func(id string, role authz.Role) Acting { return f.s.As(Actor{ID: id, Role: role}) }
	for name, c := range map[string]struct {
		who            Acting
		current, share int
		want           error
	}{
		"viewer":           {as("viewer", authz.Viewer), 0, 30, authz.ErrRole},
		"operator":         {as("demoted", authz.Operator), 0, 30, authz.ErrRole},
		"demoted meantime": {as("demoted", authz.Admin), 0, 30, authz.ErrRole},
		"too late":         {as("admin", authz.Admin), 0, 16, ErrInvalid},
		"too early":        {as("admin", authz.Admin), 0, 67, ErrInvalid},
		"negative":         {as("admin", authz.Admin), 0, -1, ErrInvalid},
	} {
		if _, err := c.who.SetRenewalDefault(ctx, c.current, c.share); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Two administrators open the page. The second one is told what the first
	// one saved.
	_, err := as("admin", authz.Admin).SetRenewalDefault(ctx, 0, 30)
	f.must(err)
	if _, err = as("admin2", authz.Admin).SetRenewalDefault(ctx, 0, 40); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "30%") {
		t.Fatalf("a change by another administrator was overwritten: %v", err)
	}
	p, err := f.s.Policy(ctx)
	f.must(err)
	if p.RenewalShare != 30 {
		t.Fatalf("share %d", p.RenewalShare)
	}
	// Other policy settings leave the default alone.
	p.RenewalAttempts = 5
	f.must(as("admin", authz.Admin).SetPolicy(ctx, func(stored *store.Policy) error { *stored = p; return nil }))
	if p, err = f.s.Policy(ctx); err != nil || p.RenewalShare != 30 || p.RenewalAttempts != 5 {
		t.Fatalf("policy: %+v, %v", p, err)
	}
	var events int
	f.must(f.db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='policy.renewal_default_changed'`).Scan(&events))
	if events != 1 {
		t.Fatalf("%d changes recorded", events)
	}
}
