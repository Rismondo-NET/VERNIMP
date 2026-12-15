package approval

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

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

func TestReissueCertificateBindsTemplateVersion(t *testing.T) {
	t.Parallel()
	cert := store.Certificate{ID: "crt", TemplateVersionID: "first"}
	approved := reissueCertificate(cert)
	cert.TemplateVersionID = "second"
	if reissueCertificate(cert) == approved {
		t.Fatal("a combined reissue approval must change when the certificate is re-pinned")
	}
}
