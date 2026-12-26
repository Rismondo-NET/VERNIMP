package cause

import (
	"strings"
	"testing"
)

// What the agent read about a place of AD FS is for the console. A sentence, which
// also goes into mails and alerts, names the place alone.
func TestAFarmSentenceNamesItsPlacesAlone(t *testing.T) {
	thumb := strings.Repeat("a1", 20)
	got := Sentence(Cause{Code: federationModeUnclear, Evidence: map[string]any{
		"hostReason": federationModeUnclear,
		"hostDetail": "certauth.sts.example.test:443=" + thumb + "=20270321+sts.example.test:49443=" + thumb + "+clientport=443",
	}}, false)
	for _, place := range []string{"certauth.sts.example.test:443", "sts.example.test:49443"} {
		if !strings.Contains(got, place) {
			t.Errorf("%q does not name %s", got, place)
		}
	}
	if strings.Contains(got, thumb) || strings.Contains(got, "20270321") || strings.Contains(got, "clientport") {
		t.Errorf("%q carries what only the console shows", got)
	}
}

func TestAgentFailureSentencesExplainWhatToCheck(t *testing.T) {
	for _, tc := range []struct {
		code, words string
		evidence    map[string]any
	}{
		{"binding_exchange_unreadable", "nothing to release", nil},
		{"binding_exchange_unreadable", "An unfinished change stays on hold. The agent checks it again automatically.", nil},
		{AgentBindingSSLFlags, "Inspect sslFlags in IIS", nil},
		{AgentBindingPreviousMismatch, "Read the computer again before retrying", nil},
		{AgentHoldStateUnreadable, "could not read holds.json", nil},
		{InitializeTargetUnusable, "is missing or cannot be used. The certificate must be valid", nil},
		{AgentBindingReadbackMismatch, "certificate served on the wire", nil},
		{AgentBindingClearRequiresOperator, "could not restore the previous certificate", map[string]any{"restore": true}},
		{AgentBindingReadbackMismatch, "holds further IIS writes", map[string]any{"held": true}},
		{AgentOperationFailed, "the first certificate in the file at this place is a CA, so the agent does not replace it (linux_first_certificate_is_ca). Put the certificate of the service first",
			map[string]any{"hostReason": "linux_first_certificate_is_ca"}},
		{AgentOperationFailed, "is not marked for signing certificates", map[string]any{"hostReason": "linux_first_certificate_is_ca"}},
		{AgentOperationFailed, "Check the reason and the computer before retrying.", map[string]any{"hostReason": "linux_activation_unknown"}},
		{WorkerImportRefused, "System.Security.Cryptography.CryptographicException", map[string]any{
			"hostReason": "pfx_failed", "hostDetail": "System.Security.Cryptography.CryptographicException",
		}},
	} {
		got := Sentence(Cause{Code: tc.code, Evidence: tc.evidence}, false)
		if !strings.Contains(got, tc.words) {
			t.Errorf("%s: %q lacks %q", tc.code, got, tc.words)
		}
	}
}

// VERNIMP never continues a delivery to Network Policy Server by itself, and
// names the policy whose change holds the others.
func TestNetworkPolicyServerWaitsForAPerson(t *testing.T) {
	t.Parallel()
	for _, code := range HeldServices() {
		if strings.HasPrefix(code, "binding_nps_") {
			t.Errorf("%s is continued by itself", code)
		}
	}
	said := Sentence(Cause{Code: "binding_nps_held", Evidence: map[string]any{"hostDetail": "Büro =a & Gast"}}, false)
	// The open change can be the one of this very policy, so no other delivery is named.
	if !strings.HasPrefix(said, "A change of the network policy “Büro =a & Gast” on this computer is not settled.") ||
		!strings.Contains(said, HostScript("Status-Worker")) || !strings.Contains(said, HostScript("Clear-WorkerHold", "-ServiceChange")) || strings.Contains(said, "delivery") {
		t.Error(said)
	}
	said = Sentence(Cause{Code: NetworkPolicyServerReplaced, Evidence: map[string]any{"restore": true}}, false)
	if strings.Contains(said, "could not restore") || strings.Contains(said, "20 seconds") {
		t.Error(said)
	}
}
