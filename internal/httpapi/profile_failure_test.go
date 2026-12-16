package httpapi

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuanceAlertProfileRouting(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		code, key, summary string
	}{
		{cause.CredentialRejected, "dnsProfileId", "DNS provider"},
		{cause.IssuanceAddressRefused, "caProfileId", "VERNIMP blocked"},
		{cause.DNSProviderAuth, "dnsProfileId", "DNS profile"},
	} {
		ev := map[string]any{tc.key: "profile"}
		a := store.Alert{ObjectType: "certificate", Condition: cause.IssuanceFailed, Message: "raw engine text",
			RenewalEvidence: map[string]any{"profileCause": tc.code, "profileEvidence": ev}}
		got, _, _ := s.alertCause(t.Context(), nil, a)
		if got.Code != tc.code || got.Evidence[tc.key] != "profile" || got.Summary != jobCause(tc.code, ev).Summary || !strings.Contains(got.Summary, tc.summary) {
			t.Fatalf("issuance alert: %+v", got)
		}
	}
	got, _, _ := s.alertCause(t.Context(), nil, store.Alert{ObjectType: "dns_profile", ObjectID: "dns", Condition: cause.CredentialRejected})
	if got.Evidence["dnsProfileId"] != "dns" {
		t.Fatal("lost DNS profile on its own alert")
	}
	got, _, _ = s.alertCause(t.Context(), nil, store.Alert{ObjectType: "certificate", Condition: cause.IssuanceFailed, Message: "older alert"})
	if got.Code != cause.IssuanceFailed || got.Evidence["detail"] != "older alert" {
		t.Fatal("legacy alert incorrectly assigned to a profile")
	}
}
