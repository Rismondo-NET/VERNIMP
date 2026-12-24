package e2e_test

import (
	"net/http"
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const setupGuidePath = "/api/v1/setup-guide"

func setupChange(state map[string]any, action string) map[string]any {
	return map[string]any{"version": state["version"], "action": action}
}

func init() {
	registerEndpointChecks(beforeSignOut, "setup guide", func(_ *world, c *client) {
		state := c.must(200, http.MethodGet, setupGuidePath, nil)
		for _, action := range []string{"continue", "defer", "defer", "defer", "defer", "defer"} {
			state = c.must(200, http.MethodPut, setupGuidePath, setupChange(state, action))
		}
		c.must(200, http.MethodPost, setupGuidePath+"/finish", map[string]any{"version": state["version"]})
	})
}

func TestSetupGuideAdministratorOnly(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	w.newClient().must(401, http.MethodGet, setupGuidePath, nil)
	for _, role := range []string{"viewer", "operator"} {
		admin.must(201, http.MethodPost, "/api/v1/users", map[string]any{
			"username": role, "role": role, "password": adminPassword, "ownPassword": adminPassword,
		})
		client := w.newClient()
		client.signIn(role, adminPassword)
		client.must(403, http.MethodGet, setupGuidePath, nil)
		client.must(403, http.MethodPut, setupGuidePath, map[string]any{"version": 0, "action": "save"})
		client.must(403, http.MethodPost, setupGuidePath+"/finish", map[string]any{"version": 0})
	}
	status, _ := admin.do(http.MethodPut, setupGuidePath, map[string]any{"version": 0, "action": "save"},
		map[string]string{"X-CSRF-Token": ""})
	if status != 403 {
		t.Fatalf("save without CSRF token answered %d", status)
	}
}

func TestSetupGuideConflictReturnsCurrentState(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	first, second := w.admin(), w.newClient()
	first.must(201, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "setup-second", "role": "admin", "password": adminPassword, "ownPassword": adminPassword,
	})
	second.signIn("setup-second", adminPassword)
	state := first.must(200, http.MethodGet, setupGuidePath, nil)
	if second.must(200, http.MethodGet, setupGuidePath, nil)["autoOpen"] != false {
		t.Fatal("the guide was offered to an administrator other than the bootstrap administrator")
	}
	current := first.must(200, http.MethodPut, setupGuidePath, setupChange(state, "continue"))
	conflict := second.must(409, http.MethodPut, setupGuidePath, setupChange(state, "back"))
	if !reflect.DeepEqual(conflict["current"], current) {
		t.Fatalf("409 returned %v, want current state %v", conflict, current)
	}
	conflict = second.must(409, http.MethodPost, setupGuidePath+"/finish", map[string]any{"version": state["version"]})
	if !reflect.DeepEqual(conflict["current"], current) {
		t.Fatalf("finish conflict returned %v, want current state %v", conflict, current)
	}
	if got := second.must(200, http.MethodGet, setupGuidePath, nil); !reflect.DeepEqual(got, current) {
		t.Fatalf("stale writes changed progress: %v", got)
	}
}

func TestSetupGuideAutoOpenOnce(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	first, second := w.admin(), w.admin()
	initial := first.must(200, http.MethodGet, setupGuidePath, nil)
	if initial["autoOpen"] != true {
		t.Fatal("fresh installation did not offer automatic setup")
	}
	shown := first.must(200, http.MethodPut, setupGuidePath, setupChange(initial, "show"))
	if shown["autoOpen"] != false || shown["step"] != "platform" || shown["finished"] != false {
		t.Fatalf("show changed setup progress or left automatic setup available: %v", shown)
	}
	assertSetupAudit(t, w, "show", shown)
	second.must(409, http.MethodPut, setupGuidePath, setupChange(initial, "show"))
	second.must(400, http.MethodPut, setupGuidePath, setupChange(shown, "show"))
	w.restart()
	if got := w.admin().must(200, http.MethodGet, setupGuidePath, nil); !reflect.DeepEqual(got, shown) {
		t.Fatalf("automatic setup was offered again after restart: %v", got)
	}
}

func TestSetupGuideSaveDeferResumeAndFinish(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	admin.must(204, http.MethodPut, "/api/v1/policy", map[string]any{
		"autoRollback": false, "renewalAttempts": 4, "renewalSpacingMinutes": 60,
		"dnsFixedDelaySeconds": 90, "approvalNoticeDays": 10, "backupMaxAgeDays": 5,
	})
	before := admin.must(200, http.MethodGet, "/api/v1/policy", nil)
	state := admin.must(200, http.MethodGet, setupGuidePath, nil)
	if state["step"] != "platform" || state["autoOpen"] != true {
		t.Fatalf("first administrator was not offered setup: %v", state)
	}
	admin.must(400, http.MethodPut, setupGuidePath, setupChange(state, "back"))
	admin.must(400, http.MethodPost, setupGuidePath+"/finish", map[string]any{"version": state["version"]})
	admin.must(400, http.MethodPut, setupGuidePath, map[string]any{"action": "continue"})
	admin.must(400, http.MethodPut, setupGuidePath, map[string]any{"version": state["version"], "action": "save", "configuration": "unexpected"})
	move := func(action string) {
		t.Helper()
		state = admin.must(200, http.MethodPut, setupGuidePath, setupChange(state, action))
	}
	move("save")
	if state["step"] != "platform" || state["steps"].(map[string]any)["platform"] != "saved" {
		t.Fatalf("save did not record the step in place: %v", state)
	}
	for _, step := range []string{"platform", "sources", "dns", "targets", "notifications", "signin"} {
		if state["step"] != step {
			t.Fatalf("expected %s, got %v", step, state)
		}
		move("defer")
		if state["steps"].(map[string]any)[step] != "deferred" {
			t.Fatalf("the %s step was not deferred: %v", step, state)
		}
	}
	admin.must(400, http.MethodPut, setupGuidePath, setupChange(state, "defer"))
	if got := admin.must(200, http.MethodGet, "/api/v1/policy", nil); !reflect.DeepEqual(got, before) {
		t.Fatalf("deferral changed settings: before %v, after %v", before, got)
	}
	move("pause")
	w.restart()
	admin = w.admin()
	if got := admin.must(200, http.MethodGet, setupGuidePath, nil); !reflect.DeepEqual(got, state) || got["autoOpen"] != false {
		t.Fatalf("progress did not resume after restart: %v, want %v", got, state)
	}
	finished := admin.must(200, http.MethodPost, setupGuidePath+"/finish", map[string]any{"version": state["version"]})
	if finished["finished"] != true || finished["steps"].(map[string]any)["policies"] != "saved" {
		t.Fatalf("finish did not record the last step: %v", finished)
	}
	assertSetupAudit(t, w, "finish", finished)
	if got := admin.must(200, http.MethodGet, "/api/v1/policy", nil); !reflect.DeepEqual(got, before) {
		t.Fatalf("finish changed settings: before %v, after %v", before, got)
	}
}

// A guide that an earlier version left on a step that no longer exists continues.
func TestSetupGuideContinuesFromDroppedSteps(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	for old, want := range map[string]string{"welcome": "platform", "administrator": "platform", "review": "policies"} {
		if _, err := w.app.Service.DB.SQL().ExecContext(w.ctx, `UPDATE setup_guide SET step=?, steps_json=?`,
			old, `{"welcome":"saved","administrator":"saved","dns":"deferred"}`); err != nil {
			t.Fatal(err)
		}
		state := admin.must(200, http.MethodGet, setupGuidePath, nil)
		steps := state["steps"].(map[string]any)
		if state["step"] != want || len(steps) != 7 || steps["dns"] != "deferred" {
			t.Errorf("a guide on %s continues as %v", old, state)
		}
		if saved := admin.must(200, http.MethodPut, setupGuidePath, setupChange(state, "pause")); saved["step"] != want {
			t.Errorf("pausing on %s led to %v", old, saved)
		}
	}
}

func TestSetupGuideAuditsEveryChange(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	state := admin.must(200, http.MethodGet, setupGuidePath, nil)
	for _, action := range []string{"continue", "save", "continue", "defer", "back", "pause"} {
		state = admin.must(200, http.MethodPut, setupGuidePath, setupChange(state, action))
		assertSetupAudit(t, w, action, state)
	}
}

func assertSetupAudit(t *testing.T, w *world, action string, state map[string]any) {
	t.Helper()
	var count int
	err := w.app.Service.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM audit_log
			WHERE action='setup_guide.changed' AND actor=? AND json_extract(detail,'$.version')=?
			AND json_extract(detail,'$.action')=?`, state["updatedBy"], int(state["version"].(float64)), action).Scan(&count)
	if err != nil || count != 1 || state["updatedAt"] == nil {
		t.Fatalf("audit row for %s: count %d, error %v, updated at %v", action, count, err, state["updatedAt"])
	}
}

func TestSetupGuideAuditFailureRollsBackProgress(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	before := admin.must(200, http.MethodGet, setupGuidePath, nil)
	_, err := w.app.Service.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_setup_audit
		BEFORE INSERT ON audit_log WHEN NEW.action = 'setup_guide.changed'
		BEGIN SELECT RAISE(ABORT, 'fixture refuses setup audit'); END`)
	if err != nil {
		t.Fatal(err)
	}
	admin.must(500, http.MethodPut, setupGuidePath, setupChange(before, "continue"))
	if after := admin.must(200, http.MethodGet, setupGuidePath, nil); !reflect.DeepEqual(before, after) {
		t.Fatalf("progress changed without its audit event: before %v, after %v", before, after)
	}
}

func TestSetupGuideUpgradeRemainsOptIn(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.admin()
	w.close()
	db, err := store.OpenExisting(w.ctx, w.cfg.Database)
	if err != nil {
		t.Fatal(err)
	}
	// Reconstruct the disposable fixture's pre-guide schema, keeping its users
	// and bootstrap audit history intact so migration 32 sees an upgrade.
	_, err = db.SQL().ExecContext(w.ctx, "DROP TABLE IF EXISTS setup_guide; DELETE FROM schema_migrations WHERE version=32")
	closeErr := db.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("prepare upgrade fixture: exec %v, close %v", err, closeErr)
	}
	w.open()
	state := w.admin().must(200, http.MethodGet, setupGuidePath, nil)
	if state["autoOpen"] != false || state["step"] != "platform" || state["version"] != float64(0) {
		t.Fatalf("existing installation was forced into setup: %v", state)
	}
}
