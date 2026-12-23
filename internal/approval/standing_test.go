package approval

import (
	"errors"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestStandingConfirmationRechecksEffectiveGlobalAccess(t *testing.T) {
	f := newInitFixture(t)
	a, err := f.service.Create(f.confirmed(), "admin", CreateInput{Kind: Standing, CertificateID: "cert", Actions: []string{ActionRenew}})
	if err != nil {
		t.Fatal(err)
	}
	f.exec("UPDATE users SET role='admin' WHERE id='operator'")
	for _, flags := range []struct{ team, request bool }{{true, false}, {false, true}} {
		// Either restriction takes precedence even if the stored role still says admin.
		f.exec("UPDATE users SET team_only=?,request_only=? WHERE id='admin'", flags.team, flags.request)
		expected, err := f.service.CheckStandingConfirmation(f.ctx, f.db.SQL(), a.ID, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.ConfirmStanding(f.confirmed(), "admin", expected); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("restricted account could take responsibility: %v", err)
		}
		// Restoring the previous approver's access invalidates an in-flight takeover.
		f.exec("UPDATE users SET team_only=0,request_only=0 WHERE id='admin'")
		if _, err := f.service.ConfirmStanding(f.confirmed(), "operator", expected); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted stale re-confirmation after access was restored: %v", err)
		}
	}
}

func TestNoEndDateIsOnlyForCertificateRenewal(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	renewal := Approval{Kind: Standing, State: StateActive, CertificateID: "certificate"}
	if got := renewal.Status(now); got != StateActive {
		t.Fatalf("open-ended renewal approval is %s", got)
	}
	enrollment := Approval{Kind: Standing, State: StateActive, Action: ActionACMEEnroll}
	if got := enrollment.Status(now); got != StateExpired {
		t.Fatalf("an enrollment grant without an end date must be expired, got %s", got)
	}
}

// The query and the code agree on what has no end date.
func TestLiveApprovalsAreTheSameInTheDatabase(t *testing.T) {
	f := newInitFixture(t)
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	for _, kind := range []string{Standing, SingleUse} {
		for _, action := range append([]string{"", ActionRetention, ActionACMEEnroll}, allActions...) {
			a := Approval{Kind: kind, State: StateActive, Action: action}
			if action == ActionReissueDeliver { // stored without an end date only within a CA reissue
				a.Objects = []Ref{{Type: reissueItemType, ID: "item"}}
			}
			var live bool
			if err := f.db.SQL().QueryRowContext(f.ctx, `SELECT `+liveExpiry+` FROM (SELECT ? AS kind,? AS action,0 AS expires_ms)`, store.Ms(now), kind, action).Scan(&live); err != nil {
				t.Fatal(err)
			}
			if live != a.liveAt(now) {
				t.Errorf("%s %q without an end date: the database says %v", kind, action, live)
			}
		}
	}
}

func TestReissueCertificateBindsTemplateVersion(t *testing.T) {
	t.Parallel()
	cert := store.Certificate{ID: "crt", TemplateVersionID: "first"}
	approved := reissueCertificate(cert)
	cert.TemplateVersionID = "second"
	if reissueCertificate(cert) == approved {
		t.Fatal("a combined reissue approval must change when the certificate is re-pinned")
	}
}
