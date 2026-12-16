package lifecycle

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerActionRoles(map[string]authz.Action{"SetRenewalTiming": authz.Manage})
}

func TestSetRenewalTiming(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, admin := t.Context(), r.db.SQL(), r.as(authz.Admin)
	const day = 24 * time.Hour
	audits := func() (n int, last string) {
		t.Helper()
		r.must(q.QueryRowContext(ctx, `SELECT COUNT(*),COALESCE(MAX(detail),'') FROM audit_log WHERE action='certificate.renewal_timing_set' AND object_id='cert'`).Scan(&n, &last))
		return n, last
	}
	refuse := func(label string, who Acting, current, days int, message string, want error) {
		t.Helper()
		err := who.SetRenewalTiming(ctx, "cert", current, days)
		if !errors.Is(err, want) || !strings.Contains(err.Error(), message) {
			t.Fatalf("%s: %v", label, err)
		}
		if n, _ := audits(); n != 0 || r.certificate().RenewBeforeDays != 12 {
			t.Fatalf("%s: a refused change was kept", label)
		}
	}
	// The newest version is valid for 90 days. Renewal keeps to the part of
	// the lifetime between a third and five sixths.
	at := r.clk.Now()
	r.must(store.CreateVersion(ctx, q, store.Version{ID: "v2", CertificateID: "cert", OrderID: "order2", Fingerprint: "second", Created: at,
		NotBefore: at, NotAfter: at.Add(90 * day)}))
	grant := r.standing()

	refuse("viewer", r.as(authz.Viewer), 12, 30, "", authz.ErrRole)
	refuse("operator", r.as(authz.Operator), 12, 30, "", authz.ErrRole)
	refuse("reader of the owner team", r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamRead}), 12, 30, "", authz.ErrRole)
	refuse("stale", admin, 0, 30, "to 12 days before expiry", ErrConflict)
	refuse("negative", admin, 12, -1, "1 to 60 days", ErrInvalid)
	refuse("over the limit", admin, 12, 61, "1 to 60 days", ErrInvalid)
	refuse("too late in the lifetime", admin, 12, 14, "choose 15 to 60 days before expiry. This certificate is valid for 90 days", ErrInvalid)

	definition := r.certificate()
	r.must(admin.SetRenewalTiming(ctx, "cert", 12, 30))
	definition.RenewBeforeDays = 30
	if got := r.certificate(); !reflect.DeepEqual(got, definition) {
		t.Fatalf("more than the timing changed:\n%+v\n%+v", got, definition)
	}
	if n, detail := audits(); n != 1 || detail != `{"ownerTeamId":"team","previousRenewBeforeDays":12,"renewBeforeDays":30}` {
		t.Fatalf("audit: %d %s", n, detail)
	}
	// The days are the plan the scheduler follows, and a standing approval
	// covers the certificate as before.
	v, err := store.LatestVersion(ctx, q, "cert")
	r.must(err)
	plan, err := r.s.datedPlan(ctx, r.certificate(), v)
	r.must(err)
	if plan.Source != "override" || !plan.Starts.Equal(at.Add(60*day)) || plan.OverrideDoesNotFit {
		t.Fatalf("plan: %+v", plan)
	}
	grants, err := r.s.Approvals.StandingFor(ctx, q, "cert")
	r.must(err)
	if len(grants) != 1 || grants[0].ID != grant {
		t.Fatalf("the standing approval changed: %v", grants)
	}
	// Unchanged days record nothing. A manager of the owner team may return to
	// automatic timing.
	r.must(admin.SetRenewalTiming(ctx, "cert", 30, 30))
	r.must(r.as(authz.Scoped, store.TeamGrant{TeamID: "team", Access: authz.TeamManage}).SetRenewalTiming(ctx, "cert", 30, 0))
	if n, _ := audits(); n != 2 || r.certificate().RenewBeforeDays != 0 {
		t.Fatalf("automatic timing: %d events, %+v", n, r.certificate())
	}

	for _, tt := range []struct{ name, set, undo string }{
		{"external CSR", `INSERT INTO csr_enrollments(certificate_id,source,csr_der) VALUES('cert','csr',x'00')`, `DELETE FROM csr_enrollments`},
		{"archived", `UPDATE certificates SET archived=1 WHERE id='cert'`, `UPDATE certificates SET archived=0 WHERE id='cert'`},
	} {
		_, err := q.ExecContext(ctx, tt.set)
		r.must(err)
		// The cause is named even when the days would not fit either.
		for _, days := range []int{30, 1} {
			if err := admin.SetRenewalTiming(ctx, "cert", 0, days); !errors.Is(err, ErrConflict) {
				t.Fatalf("%s, %d days: %v", tt.name, days, err)
			}
		}
		_, err = q.ExecContext(ctx, tt.undo)
		r.must(err)
	}
	// A year's lifetime ends its renewal period more than 60 days before expiry.
	r.must(store.CreateVersion(ctx, q, store.Version{ID: "long", CertificateID: "cert", OrderID: "order-long", Fingerprint: "long", Created: at,
		NotBefore: at, NotAfter: at.Add(365 * day)}))
	for _, days := range []int{30, 60} {
		err := admin.SetRenewalTiming(ctx, "cert", 0, days)
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "valid for 365 days and renews earlier than 60 days before expiry") {
			t.Fatalf("long lifetime, %d days: %v", days, err)
		}
	}
	r.must(store.CreateVersion(ctx, q, store.Version{ID: "v3", CertificateID: "cert", OrderID: "order3", Fingerprint: "third", Created: at,
		NotBefore: at, NotAfter: at.Add(30 * time.Hour)}))
	if err := admin.SetRenewalTiming(ctx, "cert", 0, 1); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("short lifetime: %v", err)
	}
	r.must(r.s.Audit.RaiseAlert(ctx, q, "system", "restore", "restored", "test"))
	if err := admin.SetRenewalTiming(ctx, "cert", 0, 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("restore hold: %v", err)
	}
}

// A certificate signed by hand has no automatic timing. Its days say when the
// next CSR is prepared, up to a year ahead.
func TestSetRenewalTimingOfAManualCertificate(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, admin := t.Context(), r.as(authz.Admin)
	_, err := r.db.SQL().ExecContext(ctx, `UPDATE ca_profiles SET source=? WHERE id='ca'`, store.CASourceManual)
	r.must(err)
	for _, bad := range []int{0, 366} {
		if err := admin.SetRenewalTiming(ctx, "cert", 12, bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%d days: %v", bad, err)
		}
	}
	r.must(admin.SetRenewalTiming(ctx, "cert", 12, 120))
	if got := r.certificate().RenewBeforeDays; got != 120 {
		t.Fatalf("days: %d", got)
	}
}

// Public lifetimes shrink to 200, 100 and 47 days. The days stay configurable
// for each, within the part of the lifetime the scheduler follows.
func TestSetRenewalTimingFollowsShorterLifetimes(t *testing.T) {
	t.Parallel()
	r := certificateRename(t)
	ctx, q, admin := t.Context(), r.db.SQL(), r.as(authz.Admin)
	const day = 24 * time.Hour
	at, current := r.clk.Now(), 12
	for _, tt := range []struct {
		valid, low, high int
		below            string
	}{
		{200, 34, 60, "choose 34 to 60 days before expiry. This certificate is valid for 200 days"},
		{100, 17, 60, "choose 17 to 60 days before expiry. This certificate is valid for 100 days"},
		{47, 8, 31, "choose 8 to 31 days before expiry. This certificate is valid for 47 days"},
		{6, 3, 4, "choose 3 to 4 days before expiry. This certificate is valid for 6 days"},
	} {
		id := "valid-" + time.Duration(tt.valid).String()
		r.must(store.CreateVersion(ctx, q, store.Version{ID: id, CertificateID: "cert", OrderID: "order-" + id, Fingerprint: id, Created: at,
			NotBefore: at, NotAfter: at.Add(time.Duration(tt.valid) * day)}))
		for _, bad := range []int{tt.low - 1, tt.high + 1} {
			if err := admin.SetRenewalTiming(ctx, "cert", current, bad); !errors.Is(err, ErrInvalid) || (bad < tt.low && !strings.Contains(err.Error(), tt.below)) {
				t.Fatalf("%d days valid, %d days before expiry: %v", tt.valid, bad, err)
			}
		}
		for _, days := range []int{tt.low, tt.high} {
			r.must(admin.SetRenewalTiming(ctx, "cert", current, days))
			current = days
			v, err := store.LatestVersion(ctx, q, "cert")
			r.must(err)
			plan, err := r.s.datedPlan(ctx, r.certificate(), v)
			r.must(err)
			if want := v.NotAfter.Add(-time.Duration(days) * day); plan.Source != "override" || !plan.Starts.Equal(want) || plan.OverrideDoesNotFit {
				t.Fatalf("%d days valid, %d days before expiry: plan %+v", tt.valid, days, plan)
			}
		}
	}
}
