package e2e_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func TestConsoleBackupCreatesOneVerifiedArchiveAndRestores(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	status := func() map[string]any { return c.must(200, "GET", "/api/v1/backup-status", nil) }
	manual := status()["manualBackup"].(map[string]any)
	if manual["state"] != "ready" || manual["revision"] == nil || manual["lastResult"] != nil {
		t.Fatal("administrator was not offered a backup")
	}
	request := map[string]any{"revision": manual["revision"]}
	for _, role := range []string{"viewer", "operator"} {
		other := w.user(role)
		if _, ok := other.must(200, "GET", "/api/v1/backup-status", nil)["manualBackup"]; ok {
			t.Fatal("privileged backup controls in read-only status")
		}
		other.must(403, "POST", "/api/v1/backups", request)
	}
	c.must(400, "POST", "/api/v1/backups", map[string]any{"revision": manual["revision"], "out": "another-folder"})
	c.must(400, "POST", "/api/v1/backups", map[string]any{"revision": manual["revision"], "keep": 1})
	c.must(400, "POST", "/api/v1/backups", map[string]any{})
	c.must(409, "POST", "/api/v1/backups", map[string]any{"revision": "stale"})
	dir := filepath.Join(filepath.Dir(w.cfg.Database), "backups")
	record := c.must(201, "POST", "/api/v1/backups", request)
	name := record["name"].(string)
	if name != filepath.Base(name) || !strings.HasSuffix(name, ".vbackup") || record["authenticated"] != true {
		t.Fatal("expected a verified archive basename")
	}
	current := status()
	if !reflect.DeepEqual(current["lastBackup"], record) || current["manualBackup"].(map[string]any)["state"] != "recent" {
		t.Fatal("backup status does not match the created archive")
	}
	result, _ := current["manualBackup"].(map[string]any)["lastResult"].(map[string]any)
	if result["outcome"] != "created" || result["name"] != name || result["recordedAt"] == nil {
		t.Fatal("the latest console result must identify the recorded archive")
	}
	w.clk.Advance(time.Minute)
	c.must(409, "POST", "/api/v1/backups", request)
	entries, err := os.ReadDir(dir)
	backupOK(t, err)
	if len(entries) != 1 || entries[0].Name() != name {
		t.Fatal("repeat changed the set of published archives")
	}
	var actor, requester string
	var before bool
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT r.actor,c.actor,r.seq<c.seq FROM audit_log r,audit_log c
		WHERE r.action='backup.requested' AND c.action='backup.created'`).Scan(&requester, &actor, &before))
	if !before || actor == "" || actor == "cli" || requester != actor {
		t.Fatal("backup intent and completion lack the same administrator")
	}
	w.restoreFrom(filepath.Join(dir, name))
	c = w.admin()
	if m := status()["manualBackup"].(map[string]any); m["state"] != "restore" || m["lastResult"] != nil {
		t.Fatal("restore must quarantine without treating the snapshot's own request as unfinished")
	}
	c.must(409, "POST", "/api/v1/backups", request)
}

func TestConsoleBackupFailsClosedWithoutExposingPaths(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	manual := func() map[string]any {
		return c.must(200, "GET", "/api/v1/backup-status", nil)["manualBackup"].(map[string]any)
	}
	req := map[string]any{"revision": manual()["revision"]}
	refused := func(state string) {
		t.Helper()
		m := manual()
		if m["state"] != state || m["revision"] != nil {
			t.Fatalf("expected backup block %s", state)
		}
		c.must(409, "POST", "/api/v1/backups", req)
	}
	w.app.Service.UpdateHold = func() (bool, error) { return true, nil }
	refused("update")
	w.app.Service.UpdateHold = func() (bool, error) { return false, errors.New("unreadable") }
	refused("update")
	w.app.Service.UpdateHold = nil
	dir := t.TempDir()
	w.app.Service.Updates.Dir = dir
	for _, raw := range []string{`{"state":"Recovery required"}`, `{"state":"Installing"}`, `{"state":"Preparing"}`, `{}`, `{broken`} {
		backupOK(t, os.WriteFile(filepath.Join(dir, updates.StatusFile), []byte(raw), 0o600))
		refused("update")
	}
	w.app.Service.Updates.Dir = ""
	out := filepath.Join(filepath.Dir(w.cfg.Database), "backups")
	backupOK(t, os.WriteFile(out, []byte("occupied"), 0o600))
	refused("storage")
	backupOK(t, os.Remove(out))
	// Force verification to fail before publication, without changing any key.
	anchor := w.cfg.Database + ".audit-anchor"
	backupOK(t, os.Rename(anchor, anchor+".saved"))
	response := c.must(409, "POST", "/api/v1/backups", req)
	backupOK(t, os.Rename(anchor+".saved", anchor))
	raw, err := json.Marshal(response)
	backupOK(t, err)
	if !strings.Contains(string(raw), "anchor") || strings.Contains(string(raw), filepath.Base(w.cfg.Database)) || strings.Contains(string(raw), ".saved") {
		t.Fatal("expected safe audit-anchor guidance")
	}
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused backups wrote to the destination")
	}
	failed, _ := manual()["lastResult"].(map[string]any)
	if failed["outcome"] != "failed" || failed["name"] != nil {
		t.Fatal("expected a failed attempt without an archive")
	}
	c.must(409, "POST", "/api/v1/backups", req)
	c.must(201, "POST", "/api/v1/backups", map[string]any{"revision": manual()["revision"]})
	// A missing anchor at startup opens the persistent audit alert.
	w.close()
	backupOK(t, os.Rename(anchor, anchor+".saved"))
	w.open()
	c = w.admin()
	refused("audit")
	w.close()
	backupOK(t, os.Rename(anchor+".saved", anchor))
}

func TestConsoleBackupRequiresAuditAndSerializesAdministrators(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	for _, id := range []string{"test-admin", "other-admin"} {
		backupOK(t, store.CreateUser(w.ctx, w.app.DB.SQL(), store.User{ID: id, Username: id, Role: "admin", Created: w.clk.Now()}))
	}
	actor := w.app.Service.As(lifecycle.Actor{ID: "test-admin", Role: authz.Admin})
	status, err := actor.ConsoleBackupStatus(w.ctx)
	backupOK(t, err)
	token := approval.WithMCPToken(w.ctx, "test", "admin")
	if _, err := actor.CreateBackup(token, status.Revision); !errors.Is(err, authz.ErrRole) {
		t.Fatal("an MCP call could create a console backup")
	}
	w.app.Audit.Observe(func(_ context.Context, _ *sql.Tx, e audit.Event, _ time.Time) error {
		if e.Action == "backup.requested" && e.Actor != "test-admin" && e.Actor != "other-admin" {
			return errors.New("fixture refuses audit intent")
		}
		return nil
	})
	c.must(409, "POST", "/api/v1/backups", map[string]any{"revision": status.Revision})
	dir := filepath.Join(filepath.Dir(w.cfg.Database), "backups")
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an archive was attempted without an audit intent")
	}
	fresh, err := actor.ConsoleBackupStatus(w.ctx)
	backupOK(t, err)
	results := make(chan error, 2)
	for _, id := range []string{"test-admin", "other-admin"} {
		go func() {
			_, err := w.app.Service.As(lifecycle.Actor{ID: id, Role: authz.Admin}).CreateBackup(w.ctx, fresh.Revision)
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first == nil {
		first, second = second, first
	}
	if !errors.Is(first, lifecycle.ErrConflict) || second != nil {
		t.Fatalf("want one backup and one conflict, got %v and %v", first, second)
	}
	entries, err := os.ReadDir(dir)
	backupOK(t, err)
	if len(entries) != 1 {
		t.Fatal("concurrent requests did not leave exactly one archive")
	}
}

func TestConsoleBackupRechecksAdministratorBeforeIntent(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.admin()
	q := w.app.DB.SQL()
	for _, change := range []string{"disabled", "demoted", "missing"} {
		id := "former-" + change
		backupOK(t, store.CreateUser(w.ctx, q, store.User{ID: id, Username: id, Role: "admin", Created: w.clk.Now()}))
		actor := w.app.Service.As(lifecycle.Actor{ID: id, Role: authz.Admin})
		view, err := actor.ConsoleBackupStatus(w.ctx)
		backupOK(t, err)
		switch change {
		case "disabled":
			_, err = q.ExecContext(w.ctx, `UPDATE users SET disabled=1 WHERE id=?`, id)
		case "demoted":
			_, err = q.ExecContext(w.ctx, `UPDATE users SET role='viewer' WHERE id=?`, id)
		case "missing":
			_, err = q.ExecContext(w.ctx, `DELETE FROM users WHERE id=?`, id)
		}
		backupOK(t, err)
		if _, err := actor.CreateBackup(w.ctx, view.Revision); !errors.Is(err, authz.ErrRole) {
			t.Fatalf("%s administrator was not refused at admission: %v", change, err)
		}
	}
	if w.count(`SELECT count(*) FROM audit_log WHERE action='backup.requested'`) != 0 {
		t.Fatal("stale administrator recorded an intent")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(w.cfg.Database), "backups")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("stale administrator reached the backup folder")
	}
}

func TestConsoleBackupRecoversUnconfirmedAttemptSeparatelyFromScheduledHistory(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	user, err := store.GetUserByName(w.ctx, w.app.DB.SQL(), "admin")
	backupOK(t, err)
	instance := w.app.InstanceID(w.ctx)
	name := "vernimp-" + instance + "-20261214T120000.000000000Z-" + strings.Repeat("a", 24) + ".vbackup"
	event := audit.Event{Actor: user.ID, Action: "backup.requested", ObjectType: "instance", ObjectID: instance}
	backupOK(t, w.app.Audit.Append(w.ctx, event))
	event.Action, event.Outcome = "backup.unconfirmed", audit.OutcomeFailed
	event.Detail = map[string]any{"name": name}
	backupOK(t, w.app.Audit.Append(w.ctx, event))
	// A later CLI success on the same clock tick must not replace the warning.
	scheduled, _ := w.copyBackup()
	read := func() map[string]any { return c.must(200, "GET", "/api/v1/backup-status", nil) }
	check := func(state string) map[string]any {
		t.Helper()
		status := read()
		m := status["manualBackup"].(map[string]any)
		result, _ := m["lastResult"].(map[string]any)
		if m["state"] != state || (m["revision"] != nil) != (state == "ready") || len(result) != 3 ||
			result["outcome"] != "unconfirmed" || result["name"] != name || result["recordedAt"] == nil {
			t.Fatal("missing or misleading manual status")
		}
		if status["lastBackup"].(map[string]any)["name"] != scheduled.Name {
			t.Fatal("uncertainty changed recorded history")
		}
		return m
	}
	check("unconfirmed")
	w.restart()
	c = w.admin()
	check("unconfirmed")
	for _, role := range []string{"viewer", "operator"} {
		body, err := json.Marshal(w.user(role).must(200, "GET", "/api/v1/backup-status", nil))
		backupOK(t, err)
		if strings.Contains(string(body), name) || strings.Contains(string(body), "manualBackup") {
			t.Fatal("manual result was disclosed to a non-administrator")
		}
	}
	w.clk.Advance(time.Minute)
	w.app.Service.UpdateHold = func() (bool, error) { return true, nil }
	check("update")
	w.app.Service.UpdateHold = nil
	m := check("ready")
	record := c.must(201, "POST", "/api/v1/backups", map[string]any{"revision": m["revision"]})
	w.restart()
	c = w.admin()
	m = read()["manualBackup"].(map[string]any)
	result := m["lastResult"].(map[string]any)
	if m["state"] != "recent" || result["outcome"] != "created" || result["name"] != record["name"] {
		t.Fatal("a later recorded console success did not supersede the warning")
	}
}

func TestConsoleBackupDoesNotGuessOrExposeMissingArchiveNames(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	event := audit.Event{Actor: "admin", Action: "backup.requested", ObjectType: "instance", ObjectID: w.app.InstanceID(w.ctx)}
	backupOK(t, w.app.Audit.Append(w.ctx, event))
	for _, value := range []string{"", "../private-value.vbackup", `C:\private-value.vbackup`,
		"vernimp-inst_" + strings.Repeat("a", 24) + "-20261214T120000.000000000Z-" + strings.Repeat("b", 24) + ".vbackup"} {
		if value != "" {
			event.Action, event.Outcome = "backup.unconfirmed", audit.OutcomeFailed
			event.Detail = map[string]any{"name": value}
			backupOK(t, w.app.Audit.Append(w.ctx, event))
			w.restart()
			c = w.admin()
		}
		status := c.must(200, "GET", "/api/v1/backup-status", nil)
		result, _ := status["manualBackup"].(map[string]any)["lastResult"].(map[string]any)
		if result["outcome"] != "unconfirmed" || result["name"] != nil || status["lastBackup"] != nil || status["ageSeconds"] != nil {
			t.Fatal("interrupted or invalid result was hidden, exposed a path, or implied success")
		}
	}
}
