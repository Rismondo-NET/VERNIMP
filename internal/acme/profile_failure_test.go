package acme

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuanceAddressRefusalReachesJobAndAlert(t *testing.T) {
	ctx := t.Context()
	s, job := recoveryIssuer(t, store.CAProfile{DirectoryURL: "https://ca.example.test/directory"})
	s.Guard.Resolver = labAnswers{netip.MustParseAddr("127.0.0.2")}
	if _, err := s.DB.SQL().ExecContext(ctx, "UPDATE ca_profiles SET allow_loopback=0 WHERE id='ca'"); err != nil {
		t.Fatal(err)
	}
	eng := engine.New(s.DB, s.Clock, s.Audit, s.Log)
	eng.Concurrency = 1
	eng.Register(Kind, s)
	if _, err := eng.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := eng.Job(ctx, job.ID)
	if err != nil || got.CauseCode != cause.IssuanceAddressRefused || got.CauseEvidence["reason"] != "loopback" || got.CauseEvidence["caProfileId"] != "ca" {
		t.Fatalf("unexpected job cause %s %v (%s): %v", got.CauseCode, got.CauseEvidence, got.LastError, err)
	}
	check := func(code, key, id string) {
		t.Helper()
		alerts, err := store.ListAlerts(ctx, s.DB.SQL())
		if err != nil || len(alerts) != 1 || alerts[0].Condition != ConditionIssuance {
			t.Fatalf("expected one issuance alert: %v %v", alerts, err)
		}
		a := alerts[0]
		if strings.Contains(got.LastError+store.JSONString(a), "127.0.0.2") {
			t.Fatal("job or alert exposed the DNS answer")
		}
		if code == "" {
			if a.RenewalEvidence["profileCause"] != nil || a.RenewalEvidence["profileEvidence"] != nil || a.RenewalEvidence["orderJob"] != job.ID {
				t.Fatal("an unrelated failure retained the previous profile")
			}
			return
		}
		ev, _ := a.RenewalEvidence["profileEvidence"].(map[string]any)
		if a.RenewalEvidence["profileCause"] != code || ev[key] != id || strings.Contains(a.Message, "step ") || strings.Contains(a.Message, "netguard") {
			t.Fatalf("wrong alert message or evidence: %v", a)
		}
	}
	check(cause.IssuanceAddressRefused, "caProfileId", "ca")
	got.CauseCode, got.CauseEvidence = cause.CredentialRejected, map[string]any{"dnsProfileId": "dns-2", "endpoint": "unused"}
	if err := s.Finished(ctx, got, stepAuthorize, errors.New("DNS refusal")); err != nil {
		t.Fatal(err)
	}
	check(cause.CredentialRejected, "dnsProfileId", "dns-2")
	got.CauseCode, got.CauseEvidence = cause.DeviceRefused, nil
	if err := s.Finished(ctx, got, stepAuthorize, errors.New("other refusal")); err != nil {
		t.Fatal(err)
	}
	check("", "", "")
}

func TestIssuanceAddressReasonsAndRemoteRefusals(t *testing.T) {
	c := client{caProfileID: "ca"}
	for _, tc := range []struct {
		policy     netguard.Policy
		ip, reason string
	}{
		{netguard.Policy{Within: &netguard.AddressList{}}, "10.8.1.1", "lab_networks"},
		{netguard.Policy{PublicOnly: true}, "10.8.1.1", "public_only"},
		{netguard.Policy{PrivateOnly: true}, "203.0.113.1", "private_only"},
		{netguard.Policy{ExactIP: netip.MustParseAddr("10.8.1.2")}, "10.8.1.1", "private_directory"},
		{netguard.Policy{}, "169.254.1.1", "blocked"},
	} {
		guardErr := tc.policy.Check("service.example.test", netip.MustParseAddr(tc.ip))
		ca := c.classify("test", guardErr, true)
		dns := (&Issuer{}).providerFailure(t.Context(), store.DNSProfile{ID: "dns"}, remote.New(remote.Terminal, "provider", guardErr))
		for key, err := range map[string]error{"caProfileId": ca, "dnsProfileId": dns} {
			why := cause.Of(err)
			if !errors.Is(err, netguard.ErrRefused) || remote.KindOf(err) != remote.Terminal || why.Code != cause.IssuanceAddressRefused ||
				why.Evidence["reason"] != tc.reason || why.Evidence[key] == nil || strings.Contains(err.Error()+store.JSONString(why), tc.ip) {
				t.Errorf("%s: wrong %s refusal: %v %v", tc.reason, key, why, err)
			}
		}
	}
	if got := c.classify("write", errors.New("netguard: refused"), true); remote.KindOf(got) != remote.Unknown || cause.Of(got).Code == cause.IssuanceAddressRefused {
		t.Fatal("untrusted text reclassified a write with unknown outcome")
	}
	s, _ := recoveryIssuer(t, store.CAProfile{})
	_, err := s.connect(t.Context(), store.CAProfile{ID: "ca", DirectoryURL: "https://ca.example.test/directory", PrivateDirectory: true}, "", nil)
	if why := cause.Of(err); why.Code != cause.IssuanceAddressRefused || why.Evidence["reason"] != "private_configuration" {
		t.Fatal("a missing directory pin must be identified as a local configuration problem")
	}
	auth := cause.With(remote.Errorf(remote.Retryable, "token unavailable"), cause.DNSProviderAuth, nil)
	got := s.providerFailure(t.Context(), store.DNSProfile{ID: "dns"}, auth)
	if remote.KindOf(got) != remote.Retryable || cause.Of(got).Evidence["dnsProfileId"] != "dns" {
		t.Fatal("a transient authentication failure should name its provider and stay retryable")
	}
	// A provider that did not answer, or refused, is named as well: the CA is called in the same step.
	for kind, code := range map[remote.Kind]string{remote.Retryable: cause.DNSProviderUnreachable, remote.Terminal: cause.DeviceRefused} {
		got := s.providerFailure(t.Context(), store.DNSProfile{ID: "dns", Name: "Zone edge"}, remote.Errorf(kind, "no answer"))
		if why := cause.Of(got); remote.KindOf(got) != kind || why.Code != code || why.Evidence["dnsProfileId"] != "dns" || !strings.Contains(cause.Sentence(why, false), "Zone edge") {
			t.Errorf("%v: %v", kind, why)
		}
	}
}

// A provider that does not answer is the cause of the failed order, by name.
func TestSilentDNSProviderIsNamedInJobAndAlert(t *testing.T) {
	ctx := t.Context()
	s, job := recoveryIssuer(t, store.CAProfile{})
	profile := store.DNSProfile{ID: "dns-2", Name: "Example DNS"}
	for _, kind := range []remote.Kind{remote.Retryable, remote.Unknown} {
		got := s.providerFailure(ctx, profile, remote.Errorf(kind, "connection timed out"))
		why := cause.Of(got)
		if remote.KindOf(got) != kind || why.Code != cause.DNSProviderUnreachable || why.Evidence["dnsProfileId"] != "dns-2" || why.Evidence["dnsProfile"] != "Example DNS" {
			t.Fatalf("%v: %v %v", kind, got, why)
		}
	}
	// What the provider answered stays the cause.
	if why := cause.Of(s.providerFailure(ctx, profile, remote.Errorf(remote.Terminal, "no such zone"))); why.Code == cause.DNSProviderUnreachable {
		t.Fatal("an answer counts as silence")
	}
	throttled := cause.With(remote.Errorf(remote.Retryable, "slow down"), cause.DNSProviderThrottled, nil)
	if why := cause.Of(s.providerFailure(ctx, profile, throttled)); why.Code != cause.DNSProviderThrottled {
		t.Fatalf("a throttled call became %s", why.Code)
	}

	why := cause.Of(s.providerFailure(ctx, profile, remote.Errorf(remote.Retryable, "connection timed out")))
	job.CauseCode, job.CauseEvidence = why.Code, why.Evidence
	if err := s.Finished(ctx, job, stepAuthorize, errors.New("connection timed out")); err != nil {
		t.Fatal(err)
	}
	alerts, err := store.ListAlerts(ctx, s.DB.SQL())
	if err != nil || len(alerts) != 1 {
		t.Fatalf("alerts = %v, %v", alerts, err)
	}
	ev, _ := alerts[0].RenewalEvidence["profileEvidence"].(map[string]any)
	if alerts[0].RenewalEvidence["profileCause"] != cause.DNSProviderUnreachable || ev["dnsProfileId"] != "dns-2" ||
		!strings.Contains(alerts[0].Message, "DNS provider Example DNS did not answer") {
		t.Fatalf("the alert does not name the provider: %+v", alerts[0])
	}
}
