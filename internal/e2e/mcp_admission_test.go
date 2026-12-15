package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

const revokeRequestedMCPToken = `UPDATE mcp_tokens SET revoked_ms=1, revoked_reason='manual' WHERE id=NEW.object_id`
const demoteRequestedMCPUser = `UPDATE users SET role='operator' WHERE id=NEW.actor`

// changeMCPAtIntent commits a fixture change at the intent audit, after
// transport authentication and before the service starts its admission transaction.
func changeMCPAtIntent(t *testing.T, w *world, change string) {
	t.Helper()
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER test_mcp_admission AFTER INSERT ON audit_log
		WHEN NEW.action='mcp.tool_requested' BEGIN `+change+`; END`)
	backupOK(t, err)
}

func TestMCPAdmissionUsesCurrentPolicy(t *testing.T) {
	for _, step := range []struct{ name, change, refusal string }{
		{"unchanged", "SELECT 1", ""},
		{"revoked", revokeRequestedMCPToken, "conflict"},
		{"demoted", demoteRequestedMCPUser, "conflict"},
		{"disabled", "UPDATE mcp_settings SET mcp_enabled=0", "conflict"},
		{"confirmation-required", "UPDATE mcp_settings SET production_approval_required=1", "approval_required"},
	} {
		t.Run(step.name, func(t *testing.T) {
			w := productionWorld(t, options{noBinding: true})
			admin := w.admin()
			w.singleUse(admin, "issue", [2]string{"certificate", w.certID})
			w.issue()
			w.drive()
			setMCPModes(admin, map[string]any{"enabled": true, "productionApprovalRequired": false})
			token, _ := createMCPToken(t, admin, map[string]any{})
			changeMCPAtIntent(t, w, step.change)
			jobs := w.count(`SELECT COUNT(*) FROM jobs`)
			grants := w.count(`SELECT COUNT(*) FROM approvals`)
			out, failed := mcpTool(t, w.newClient(), token, "renew_certificate", map[string]any{"certificateId": w.certID})
			newJobs := w.count(`SELECT COUNT(*) FROM jobs`) - jobs
			newGrants := w.count(`SELECT COUNT(*) FROM approvals`) - grants
			if step.refusal == "" {
				if failed || out["approvalMode"] != "approved_automatically" || newJobs != 1 || newGrants != 1 {
					t.Fatal("an unchanged MCP request did not admit its renewal with one automatic grant")
				}
				return
			}
			if !failed || out["code"] != step.refusal || newJobs != 0 || newGrants != 0 {
				t.Fatalf("the admission change did not stop the renewal: refused=%t code=%v jobs=%d grants=%d",
					failed, out["code"], newJobs, newGrants)
			}
		})
	}
}

func TestMCPEnrolmentUsesCurrentPolicy(t *testing.T) {
	for _, step := range []struct {
		name, change string
		directory    bool
	}{
		{"revoked", revokeRequestedMCPToken, false},
		{"demoted", demoteRequestedMCPUser, false},
		{"disabled", "UPDATE mcp_settings SET mcp_enabled=0", false},
		{"directory-verification-lost", "UPDATE users SET directory_verified_ms=NULL WHERE id=NEW.actor", true},
	} {
		t.Run(step.name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
			admin := w.admin()
			setMCP(admin, true)
			fields := map[string]any{}
			if step.directory {
				d := activateDirectory(w)
				w.directorySignIn(d, entradouble.Admin)
				fields["userId"] = w.userID(entradouble.Admin.Name)
			}
			token, _ := createMCPToken(t, admin, fields)
			changeMCPAtIntent(t, w, step.change)
			out, failed := mcpTool(t, w.newClient(), token, "add_host", map[string]any{
				"hostname": "mcp-worker.lab.test", "address": "127.0.0.1", "environment": "lab",
			})
			if !failed || out["code"] != "conflict" || out["enrolmentCode"] != nil ||
				w.count(`SELECT COUNT(*) FROM worker_enrolments`) != 0 ||
				w.count(`SELECT COUNT(*) FROM audit_log WHERE action='worker.enrolment_created'`) != 0 {
				t.Fatal("the admission change did not stop enrolment code creation")
			}
		})
	}
}
