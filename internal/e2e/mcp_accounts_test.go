package e2e_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

func checkMCPAccountStatus(t *testing.T, w *world, token string, want int) []byte {
	t.Helper()
	got, _, data := mcpRequest(t, w.newClient(), "POST", token, mcpRPC("ping", 1, nil), nil)
	if got != want {
		t.Fatalf("MCP account request: %d, want %d", got, want)
	}
	return data
}

func requireAccountRevoked(t *testing.T, w *world, token, id string) {
	t.Helper()
	if n := w.count(`SELECT COUNT(*) FROM mcp_tokens WHERE id=? AND revoked_ms IS NOT NULL AND revoked_reason='account'`, id); n != 1 {
		t.Error("the account event left its token unrevoked")
	}
	checkMCPAccountStatus(t, w, token, 401)
}

func TestMCPAccountDisableAndEnable(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	setMCP(admin, true)
	viewer := w.user("viewer")
	token, tokenID := createMCPToken(t, viewer, map[string]any{})
	checkMCPAccountStatus(t, w, token, 200)
	path := "/api/v1/users/" + w.userID("viewer-user")
	admin.must(200, "POST", path+"/disable", confirmed(nil))
	requireAccountRevoked(t, w, token, tokenID)
	admin.must(200, "POST", path+"/enable", confirmed(nil))
	requireAccountRevoked(t, w, token, tokenID)
}

func TestMCPAccountRequesterCannotUsePreviouslyIssuedToken_M26(t *testing.T) {
	w := newWorld(t)
	setMCP(w.admin(), true)
	token, _ := createMCPToken(t, w.user("viewer"), map[string]any{})
	checkMCPAccountStatus(t, w, token, 200)
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE users SET request_only=1 WHERE id=?", w.userID("viewer-user")); err != nil {
		t.Fatal(err)
	}
	checkMCPAccountStatus(t, w, token, 401)
}

func TestMCPAccountTokenIntersectsCurrentGlobalRole(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	setMCP(admin, true)
	for _, tt := range []struct{ old, current string }{{"viewer", "admin"}, {"admin", "viewer"}} {
		t.Run(tt.old+"_to_"+tt.current, func(t *testing.T) {
			user := w.user(tt.old)
			token, _ := createMCPToken(t, user, map[string]any{})
			if _, err := w.app.DB.SQL().ExecContext(w.ctx, "UPDATE users SET role=? WHERE id=?", tt.current, w.userID(tt.old+"-user")); err != nil {
				t.Fatal(err)
			}
			out, failed := mcpTool(t, w.newClient(), token, "renew_certificate", map[string]any{"certificateId": w.certID})
			if !failed || out["code"] != "role_forbidden" {
				t.Fatalf("token exceeded the intersection of created and current roles: %v", out)
			}
		})
	}
}

func TestMCPAccountLocalSignInRestriction(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, w.user("operator"), map[string]any{})
	checkMCPAccountStatus(t, w, token, 200)
	activateDirectory(w)
	requireAccountRevoked(t, w, token, tokenID)
	// Simulate token metadata from before the restriction took effect.
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE mcp_tokens SET revoked_ms=NULL,revoked_reason='' WHERE id=?`, tokenID)
	backupOK(t, err)
	checkMCPAccountStatus(t, w, token, 401)
}

func TestMCPAccountDirectoryDeactivation(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	w.directorySignIn(d, entradouble.Operator)
	admin := w.admin()
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, admin, map[string]any{"userId": w.userID(entradouble.Operator.Name)})
	checkMCPAccountStatus(t, w, token, 200)
	admin.must(200, "POST", authn.SignInRoot+"/deactivate", confirmed(nil))
	requireAccountRevoked(t, w, token, tokenID)
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE mcp_tokens SET revoked_ms=NULL,revoked_reason='' WHERE id=?`, tokenID)
	backupOK(t, err)
	checkMCPAccountStatus(t, w, token, 401)
}

func TestMCPAccountDirectoryConfigurationChange(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	w.directorySignIn(d, entradouble.Operator)
	admin := w.admin()
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, admin, map[string]any{"userId": w.userID(entradouble.Operator.Name)})
	checkMCPAccountStatus(t, w, token, 200)
	admin.must(200, "PUT", signInConfig, confirmed(map[string]any{
		"tenantId": entradouble.Tenant, "clientId": "00000000-0000-4000-8000-000000000022",
	}))
	requireAccountRevoked(t, w, token, tokenID)
}

func TestMCPAccountDirectoryRoleLoss(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	operator, _ := w.directorySignIn(d, entradouble.Operator)
	admin := w.admin()
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, admin, map[string]any{"userId": w.userID(entradouble.Operator.Name)})
	checkMCPAccountStatus(t, w, token, 200)
	unassigned := entradouble.Operator
	unassigned.Roles = nil
	if location, _ := operator.comeBack(d, operator.leave(), unassigned); problemOf(location) != "no_role" {
		t.Fatal("the directory sign-in did not detect the missing role")
	}
	requireAccountRevoked(t, w, token, tokenID)
	w.directorySignIn(d, entradouble.Operator)
	requireAccountRevoked(t, w, token, tokenID)
}

func TestMCPAccountDirectoryVerificationWindow(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	operator, _ := w.directorySignIn(d, entradouble.Operator)
	admin := w.admin()
	setMCP(admin, true)
	token, tokenID := createMCPToken(t, admin, map[string]any{"userId": w.userID(entradouble.Operator.Name)})
	checkMCPAccountStatus(t, w, token, 200)
	tokens := objects(operator.must(200, "GET", mcpTokensPath, nil)["tokens"])
	if len(tokens) != 1 || tokens[0]["directoryVerifiedUntil"] == nil {
		t.Fatal("the token metadata omitted the directory verification date")
	}
	w.clk.Advance(7*24*time.Hour - time.Second)
	checkMCPAccountStatus(t, w, token, 200)
	w.clk.Advance(time.Second)
	body := checkMCPAccountStatus(t, w, token, 401)
	if !bytes.Contains(body, []byte(`"code":"directory_reverification_required"`)) {
		t.Fatal("the expired directory verification did not ask for a fresh sign-in")
	}
	if n := w.count(`SELECT COUNT(*) FROM mcp_tokens WHERE id=? AND revoked_ms IS NULL AND expires_ms IS NULL`, tokenID); n != 1 {
		t.Fatal("the directory verification deadline revoked the token")
	}
	w.directorySignIn(d, entradouble.Operator)
	checkMCPAccountStatus(t, w, token, 200)
}

func TestMCPAccountDirectoryNeedsFirstSignIn(t *testing.T) {
	w := newWorld(t)
	activateDirectory(w)
	admin := w.admin()
	setMCP(admin, true)
	user := store.User{
		ID: store.NewID("usr"), Username: "new-directory-user", Role: "operator",
		IDPTenant: entradouble.Tenant, IDPSubject: entradouble.Operator.ObjectID, Created: w.clk.Now(),
	}
	backupOK(t, store.CreateUser(w.ctx, w.app.DB.SQL(), user))
	token, _ := createMCPToken(t, admin, map[string]any{"userId": user.ID})
	body := checkMCPAccountStatus(t, w, token, 401)
	if !bytes.Contains(body, []byte(`"code":"directory_reverification_required"`)) {
		t.Fatal("the token of an unverified directory account did not ask for a sign-in")
	}
}

func TestMCPAccountFutureDirectoryVerification(t *testing.T) {
	w := newWorld(t)
	d := activateDirectory(w)
	w.directorySignIn(d, entradouble.Operator)
	admin := w.admin()
	setMCP(admin, true)
	userID := w.userID(entradouble.Operator.Name)
	token, _ := createMCPToken(t, admin, map[string]any{"userId": userID})
	now := w.clk.Now()
	backupOK(t, store.RecordDirectoryVerification(w.ctx, w.app.DB.SQL(), userID, now.Add(30*24*time.Hour)))
	checkMCPAccountStatus(t, w, token, 200)
	tokens := objects(admin.must(200, "GET", mcpTokensPath, nil)["tokens"])
	if len(tokens) != 1 {
		t.Fatal("the directory token was missing from the list")
	}
	stamp, _ := tokens[0]["directoryVerifiedUntil"].(string)
	deadline, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || !deadline.Equal(now.Add(7*24*time.Hour)) {
		t.Fatal("future directory verification extended the deadline beyond the configured window")
	}
}

func TestMCPAccountDirectoryWindowSetting(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	if out := admin.must(200, "GET", mcpSettingsPath, nil); out["directoryVerificationDays"] != float64(7) {
		t.Fatal("directory re-verification does not default to seven days")
	}
	admin.must(400, "PUT", mcpSettingsPath, map[string]any{"directoryVerificationDays": 10})
	for _, days := range []int{0, 31} {
		for _, route := range []struct{ method, path string }{{"PUT", mcpSettingsPath}, {"POST", mcpSettingsPath + "/reauth"}} {
			change := map[string]any{"directoryVerificationDays": days}
			if route.method == "PUT" {
				confirmed(change)
			}
			out := admin.must(400, route.method, route.path, change)
			if message, _ := out["error"].(string); !strings.Contains(message, "between 1 and 30 days") {
				t.Fatal("invalid re-verification window response did not explain its allowed range")
			}
		}
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.settings_changed'`); n != 0 {
		t.Fatal("an invalid change was audited as a changed MCP setting")
	}
	for _, step := range []struct{ old, updated int }{{7, 1}, {1, 30}} {
		if out := setMCPModes(admin, map[string]any{"directoryVerificationDays": step.updated}); out["directoryVerificationDays"] != float64(step.updated) {
			t.Errorf("directory re-verification setting did not save %d days", step.updated)
		}
		if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='mcp.settings_changed'
			AND json_extract(detail,'$.old.directoryVerificationDays')=?
			AND json_extract(detail,'$.new.directoryVerificationDays')=?`, step.old, step.updated); n != 1 {
			t.Error("directory re-verification setting did not audit its change")
		}
	}
}
