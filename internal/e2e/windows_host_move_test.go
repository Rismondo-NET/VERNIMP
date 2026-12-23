package e2e_test

import (
	"reflect"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
)

func TestWindowsHostMove(t *testing.T) {
	w, s := deviceWorld(t)
	w.askAgain("always")
	admin := w.admin()
	a := activeDevice(t, w, s, "one.lab.test")
	b := activeDevice(t, w, s, "two.lab.test")
	pollCode(t, w, a)
	pollCode(t, w, b)
	state := func() map[string]any { return admin.must(200, "GET", accountPolicy, nil) }
	create := func(name, choice string, ids []string) string {
		t.Helper()
		view := admin.must(200, "PUT", accountPolicy, confirmed(map[string]any{
			"feature": "windowsGroup", "revision": state()["revision"],
			"group": map[string]any{"name": name, "choice": choice, "hostIds": ids},
		}))
		for _, group := range objects(view["windowsGroups"]) {
			if group["name"] == name {
				return group["id"].(string)
			}
		}
		t.Fatal("group missing")
		return ""
	}
	west := create("West", "host", []string{a.ID, b.ID})
	east := create("East", "admin", []string{})
	north := create("North", "host", []string{})
	move := func(from, to string) map[string]any {
		return map[string]any{"hostId": a.ID, "fromGroupId": from, "toGroupId": to}
	}
	change := func(from, to string) map[string]any {
		return map[string]any{"feature": "moveWindowsHost", "revision": state()["revision"], "move": move(from, to)}
	}
	override := func(choice string) {
		admin.must(200, "PUT", accountPolicy, confirmed(map[string]any{"feature": "hostDestination", "revision": state()["revision"],
			"hostId": a.ID, "choice": choice}))
	}
	check := func(group, choice, offer string) {
		t.Helper()
		p := admin.must(200, "GET", "/api/v1/hosts/"+a.ID, nil)["destinationPolicy"].(map[string]any)
		pollCode(t, w, a)
		if p["groupId"] != group || p["choice"] != choice || a.RequestDestinations != offer {
			t.Fatalf("unexpected policy %+v or offer %q", p, a.RequestDestinations)
		}
	}
	before := state()
	draft := change(west, east)
	w.user("operator").must(403, "PUT", accountPolicy, confirmed(change(west, east)))
	admin.must(400, "PUT", accountPolicy, draft)
	admin.must(403, "PUT", accountPolicy, with(draft, "ownPassword", "wrong"))
	admin.must(400, "PUT", accountPolicy, confirmed(change(west, west)))
	admin.must(400, "PUT", accountPolicy, confirmed(change("", east)))
	admin.must(400, "PUT", accountPolicy, confirmed(with(draft, "choice", "host")))
	admin.must(400, "PUT", accountPolicy, confirmed(with(draft, "group", map[string]any{"id": west})))
	admin.must(400, "PUT", accountPolicy, confirmed(map[string]any{"feature": "requests", "enabled": false,
		"revision": before["revision"], "move": move(west, east)}))
	admin.must(409, "PUT", accountPolicy, confirmed(change(north, east)))
	admin.must(409, "PUT", accountPolicy, confirmed(change(west, "missing")))
	if !reflect.DeepEqual(before, state()) {
		t.Fatal("rejected move changed policy")
	}
	changeOption(admin, "requests", false, 200)
	admin.must(409, "PUT", accountPolicy, confirmed(change(west, east)))
	changeOption(admin, "requests", true, 200)
	admin.must(409, "PUT", accountPolicy, confirmed(draft))
	check(west, "inherit", "auto,windows_store")

	// Refuse any intermediate removal, even one invisible outside the transaction.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER no_gap BEFORE UPDATE OF destination_group_id ON worker_hosts
 WHEN NEW.destination_group_id IS NULL BEGIN SELECT RAISE(ABORT,'membership gap'); END`); err != nil {
		t.Fatal(err)
	}
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	draft = change(west, east)
	proof, _ := confirm(w, d, c, adminReauth, map[string]any{"action": "access.configure", "policy": draft}, entradouble.Admin)
	request := with(draft, "reauthId", proof)
	c.must(403, "PUT", accountPolicy, with(request, "move", with(move(west, east), "hostId", b.ID)))
	c.must(403, "PUT", accountPolicy, with(request, "move", move(west, north)))
	saved := c.must(200, "PUT", accountPolicy, request)
	if saved["revision"] != draft["revision"].(float64)+1 ||
		w.count(`SELECT count(*) FROM audit_log WHERE action='access.configure' AND object_type='worker_host' AND object_id=?
		AND json_extract(detail,'$.feature')='moveWindowsHost' AND json_extract(detail,'$.fromGroupId')=?
		AND json_extract(detail,'$.toGroupId')=? AND json_extract(detail,'$.revision')=?`, a.ID, west, east, saved["revision"]) != 1 {
		t.Fatal("missing move audit or wrong revision")
	}
	check(east, "inherit", "auto")
	admin.must(409, "PUT", accountPolicy, confirmed(change(west, north)))
	override("admin")
	admin.must(200, "PUT", accountPolicy, confirmed(change(east, west)))
	check(west, "admin", "auto")
	override("host")
	admin.must(200, "PUT", accountPolicy, confirmed(change(west, east)))
	check(east, "host", "auto,windows_store")
	if w.count("SELECT count(*) FROM worker_hosts WHERE id=? AND destination_group_id=?", b.ID, west) != 1 {
		t.Fatal("other enrollment moved")
	}
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_move_audit BEFORE INSERT ON audit_log
 WHEN NEW.action='access.configure' BEGIN SELECT RAISE(ABORT,'audit failure fixture'); END`); err != nil {
		t.Fatal(err)
	}
	before = state()
	admin.must(500, "PUT", accountPolicy, confirmed(change(east, west)))
	if !reflect.DeepEqual(before, state()) {
		t.Fatal("audit failure did not roll back move and revision")
	}
	check(east, "host", "auto,windows_store")
}
