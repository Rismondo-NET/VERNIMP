package deploy

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestWorkerWriteFailureUsesCurrentHostReason(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, fallback, reason, want, words string
		restore, current                    bool
	}{
		{"bind", cause.WorkerBindRefused, "binding_ssl_flags", "binding_ssl_flags", "IIS SSL flags", false, true},
		{"unconfirmed IIS bind", cause.WorkerBindRefused, "binding_iis_not_applied", cause.AgentBindingIISNotApplied, "HTTP.sys did not confirm", false, true},
		{"unreadable IIS holds", cause.WorkerBindRefused, "hold_state_unreadable", cause.AgentHoldStateUnreadable, "could not read holds.json", false, true},
		{"RDP key ACL read", cause.WorkerBindRefused, "binding_rdp_key_acl_read_not_found", cause.AgentBindingRDPKeyACLReadNotFound, "while reading its permissions", false, true},
		{"RDP key ACL write", cause.WorkerBindRefused, "binding_rdp_key_acl_write_not_found", cause.AgentBindingRDPKeyACLWriteNotFound, "while granting Network Service access", false, true},
		{"RDP listener missing", cause.WorkerBindRefused, "binding_rdp_listener_not_found", cause.AgentBindingRDPListenerNotFound, "read the current selection", false, true},
		{"import", cause.WorkerImportRefused, "pfx_unexpected_leaf", "pfx_unexpected_leaf", "leaf", false, true},
		{"restore", cause.WorkerBindRefused, "binding_clear_requires_operator", "binding_clear_requires_operator", "restore the previous", true, true},
		{"old report", cause.WorkerBindRefused, "binding_ssl_flags", cause.WorkerBindRefused, "binding did not complete", false, false},
		{"legacy refusal", cause.WorkerBindRefused, "binding_http_sys_rdgw", cause.WorkerRefusedByHost, "rdgw binding", false, true},
		{"changed extended settings", cause.WorkerBindRefused, "binding_http_sys_extended_changed", "binding_http_sys_extended_changed", "Clear-WorkerHold.ps1", false, true},
		{"unreadable extended settings", cause.WorkerBindRefused, "binding_http_sys_extended_unreadable", cause.WorkerRefusedByHost, "HTTP/2 limits", false, true},
		{"unsettled HTTP.sys application", cause.WorkerBindRefused, "binding_http_sys_app_unsettled", "binding_http_sys_app_unsettled", "-HttpSysApp", false, true},
		{"platform exception", cause.WorkerBindRefused, "binding_failed", cause.WorkerBindRefused, "System.UnauthorizedAccessException", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := workerchan.FailureReason{Reason: tc.reason}
			if tc.reason == "binding_failed" {
				report.Detail = "System.UnauthorizedAccessException"
			}
			got := workerWriteFailure(tc.fallback, 1, tc.restore, []workerchan.BindOutcome{{
				Failed: true, Current: tc.current, FailureReason: report,
			}})
			if got.Code != tc.want || !strings.Contains(cause.Sentence(got, false), tc.words) {
				t.Fatalf("got %+v (%s), want %q with %q", got, cause.Sentence(got, false), tc.want, tc.words)
			}
		})
	}
}
