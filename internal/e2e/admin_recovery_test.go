package e2e_test

import (
	"bytes"
	"regexp"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
)

const recoverPath = "/api/v1/session/recover"

var recoveryCode = regexp.MustCompile(`Recovery code: ([A-Z2-7-]+)`)

// recoveryOrder runs what the root command on the server runs.
func recoveryOrder(w *world) string {
	w.t.Helper()
	var shown bytes.Buffer
	if err := app.IssueAdminRecovery(w.cfg, w.clk, "cli:operator", &shown); err != nil {
		w.t.Fatal(err)
	}
	m := recoveryCode.FindStringSubmatch(shown.String())
	if m == nil {
		w.t.Fatal("no code was shown")
	}
	return m[1]
}

func init() {
	registerEndpointChecks(afterSignOut, "administrator recovery", func(w *world, _ *client) {
		w.newClient().must(200, "POST", recoverPath, map[string]any{"code": recoveryOrder(w), "username": "admin", "password": adminPassword})
	})
}

// An administrator who lost the password gets in again over the public address,
// while everyone who has no code is refused.
func TestAdministratorRecovery(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin, viewer, guest := w.admin(), w.user("viewer"), w.newClient()
	body := func(code, name string) map[string]any {
		return map[string]any{"code": code, "username": name, "password": changedPassword}
	}
	guest.must(403, "POST", recoverPath, body("AAAA-BBBB", "admin")) // no order
	code := recoveryOrder(w)
	guest.must(403, "POST", recoverPath, body("AAAA-BBBB", "admin"))
	guest.must(400, "POST", recoverPath, body(code, "viewer-user"))
	admin.must(200, "GET", "/api/v1/session", nil)
	guest.must(200, "POST", recoverPath, body(code, "admin"))
	guest.must(401, "GET", "/api/v1/session", nil) // it opens no session
	admin.must(401, "GET", "/api/v1/session", nil)
	viewer.must(200, "GET", "/api/v1/session", nil)
	guest.must(403, "POST", recoverPath, body(code, "admin"))
	guest.signIn("admin", changedPassword)

	late := recoveryOrder(w)
	w.clk.Advance(16 * time.Minute)
	w.newClient().must(403, "POST", recoverPath, body(late, "admin"))
}
