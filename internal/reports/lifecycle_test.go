package reports

import (
	"strings"
	"testing"
	"time"
)

func TestCertificateLifecycleState(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	before, after := now.Add(-time.Hour), now.Add(time.Hour)
	for _, tt := range []struct {
		want            string
		expiry, renewal *time.Time
		paused, client  bool
	}{
		{"valid", &after, nil, false, false},
		{"renewal_due", &after, &now, false, false},
		{"not_issued", nil, nil, false, false},
		{"paused", &after, &before, true, false},
		{"expired", &now, &before, false, false},
		{"expired", &before, &before, true, false},
		{"paused", nil, nil, true, false},
		{"client_renewed", &after, nil, true, true},
		{"not_issued", nil, nil, true, true},
		{"expired", &before, nil, true, true},
	} {
		if got := CertificateState(now, tt.expiry, tt.renewal, tt.paused, tt.client, false); got != tt.want {
			t.Errorf("state = %q, want %q (expiry %v, renewal %v, paused %t, client renewal %t)", got, tt.want, tt.expiry, tt.renewal, tt.paused, tt.client)
		}
		if tt.expiry != nil && CertificateState(now, tt.expiry, tt.renewal, tt.paused, tt.client, true) != StateRevoked {
			t.Errorf("revoked leaf was masked by %q", tt.want)
		}
	}
}

func TestCalendarKeepsPausedExpiryAndLabelsManualRenewal(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	start, expiry := now.AddDate(0, 0, 3), now.AddDate(0, 0, 20)
	var out strings.Builder
	err := WriteCalendar(&out, []Certificate{
		{ID: "paused", Name: "Paused production", State: "paused", NotAfter: &expiry, RenewalStart: &start},
		{ID: "manual", Name: "Manual CA", State: "valid", RenewalSource: "manual", NotAfter: &expiry, RenewalStart: &start},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"UID:paused-expiry@vernimp", "UID:manual-renewal@vernimp", "SUMMARY:CSR preparation: Manual CA", "DTSTART:20261214T120000Z"} {
		if !strings.Contains(out.String(), value) {
			t.Errorf("missing %q in calendar", value)
		}
	}
	if strings.Contains(out.String(), "UID:paused-renewal@vernimp") {
		t.Error("calendar scheduled a paused renewal")
	}
}
