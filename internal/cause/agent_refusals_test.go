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
		{AgentBindingSSLFlags, "Inspect sslFlags in IIS", nil},
		{AgentBindingPreviousMismatch, "Read the computer again before retrying", nil},
		{AgentHoldStateUnreadable, "could not read holds.json", nil},
		{AgentBindingReadbackMismatch, "certificate served on the wire", nil},
		{AgentBindingClearRequiresOperator, "could not restore the previous certificate", map[string]any{"restore": true}},
		{AgentBindingReadbackMismatch, "holds further IIS writes", map[string]any{"held": true}},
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
