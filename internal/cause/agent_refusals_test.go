package cause

import (
	"strings"
	"testing"
)

func TestAgentFailureSentencesExplainWhatToCheck(t *testing.T) {
	for _, tc := range []struct {
		code, words string
		evidence    map[string]any
	}{
		{AgentBindingSSLFlags, "Inspect sslFlags in IIS", nil},
		{AgentBindingPreviousMismatch, "Read the host again before retrying", nil},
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
