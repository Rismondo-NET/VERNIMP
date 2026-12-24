package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestWindowsDestinationGroupConfirmationScope(t *testing.T) {
	w, s := deviceWorld(t)
	a := activeDevice(t, w, s, "one.lab.test")
	b := activeDevice(t, w, s, "two.lab.test")
	pollCode(t, w, a)
	pollCode(t, w, b)
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	group := map[string]any{"name": "West", "choice": "host", "hostIds": []string{a.ID}}
	policy := map[string]any{"feature": "windowsGroup", "group": group, "revision": c.must(200, "GET", accountPolicy, nil)["revision"]}
	proof, _ := confirm(w, d, c, adminReauth, map[string]any{"action": "access.configure", "policy": policy}, entradouble.Admin)
	request := with(policy, "reauthId", proof)
	c.must(403, "PUT", accountPolicy, with(request, "group", with(group, "hostIds", []string{b.ID})))
	c.must(403, "PUT", accountPolicy, with(request, "group", with(group, "choice", "admin")))
	c.must(200, "PUT", accountPolicy, request)
}

func TestWindowsDestinationGroups(t *testing.T) {
	w, s := deviceWorld(t)
	w.askAgain("always")
	admin := w.admin()
	changeOption(admin, "windowsDestinations", false, 200) // The group has to make the difference.
	a := activeDevice(t, w, s, "one.lab.test")
	b := activeDevice(t, w, s, "two.lab.test")
	linux := activeDevice(t, w, s, "linux.lab.test")
	linux.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{}}
	pollCode(t, w, linux)
	pollCode(t, w, a)
	state := func() map[string]any { return admin.must(200, "GET", accountPolicy, nil) }
	group := func(name, choice string, ids ...string) map[string]any {
		return map[string]any{"name": name, "choice": choice, "hostIds": append([]string{}, ids...)}
	}
	change := func(feature string, g map[string]any) map[string]any {
		return map[string]any{"feature": feature, "group": g, "revision": state()["revision"]}
	}
	put := func(want int, g map[string]any) map[string]any {
		return admin.must(want, "PUT", accountPolicy, confirmed(change("windowsGroup", g)))
	}
	check := func(d *workerdouble.Double, offer string) {
		t.Helper()
		pollCode(t, w, d)
		if d.RequestDestinations != offer {
			t.Fatalf("%s offered %q, want %q", d.Name, d.RequestDestinations, offer)
		}
	}
	if len(objects(state()["windowsHosts"])) != 1 || len(objects(state()["windowsGroups"])) != 0 {
		t.Fatal("only the checked-in Windows host is eligible")
	}
	first := group("West", "host", a.ID)
	draft := change("windowsGroup", first)
	w.user("operator").must(403, "PUT", accountPolicy, confirmed(draft))
	admin.must(400, "PUT", accountPolicy, change("windowsGroup", first))
	admin.must(403, "PUT", accountPolicy, with(change("windowsGroup", first), "ownPassword", "wrong"))
	admin.must(400, "PUT", accountPolicy, confirmed(with(change("windowsGroup", first), "hostId", a.ID)))
	put(409, group("No platform", "host", b.ID))
	put(409, group("Linux", "host", linux.ID))
	put(400, group("Duplicate", "admin", a.ID, a.ID))
	put(400, group("Bad choice", "inherit"))
	put(400, map[string]any{"name": "Missing members", "choice": "host"})
	id := objects(put(200, first)["windowsGroups"])[0]["id"].(string)
	admin.must(409, "PUT", accountPolicy, draft)
	put(409, group("Other", "admin", a.ID))
	put(409, group("WEST", "host"))
	deleteGroup := func(want int) {
		admin.must(want, "PUT", accountPolicy, confirmed(change("removeWindowsGroup", map[string]any{"id": id})))
	}
	deleteGroup(409)
	check(a, "auto,windows_store")
	check(b, "auto")
	p := admin.must(200, "GET", "/api/v1/hosts/"+a.ID, nil)["destinationPolicy"].(map[string]any)
	if p["groupName"] != "West" || p["groupId"] != id || p["default"] != "admin" || p["choice"] != "inherit" || p["groupChoice"] != "host" {
		t.Fatalf("unexpected group policy %+v", p)
	}
	changeOption(admin, "windowsDestinations", true, 200)
	update := func(want int, choice string, ids ...string) {
		put(want, with(group("West coast", choice, ids...), "id", id))
	}
	update(200, "admin", a.ID, b.ID)
	status, _, err := a.RequestCertificate(w.ctx, "windows_store")
	wantWorkerStatus(t, 409, status, err)
	wantNoPending(t, w)
	check(a, "auto")
	check(b, "auto")
	admin.must(200, "PUT", accountPolicy, confirmed(map[string]any{"feature": "hostDestination", "hostId": a.ID, "choice": "host", "revision": state()["revision"]}))
	check(a, "auto,windows_store")
	changeOption(admin, "requests", false, 200)
	update(409, "host", a.ID)
	changeOption(admin, "requests", true, 200)
	check(b, "auto")
	update(200, "admin")
	check(b, "auto,windows_store")
	deleteGroup(200)
	if len(objects(state()["windowsGroups"])) != 0 || w.count(`SELECT count(*) FROM audit_log WHERE action='access.configure' AND object_type='windows_destination_group' AND object_id=?`, id) != 4 {
		t.Fatal("group deletion or audit incomplete")
	}
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_group_audit BEFORE INSERT ON audit_log WHEN NEW.object_type='windows_destination_group'
 BEGIN SELECT RAISE(ABORT,'audit failure fixture'); END`); err != nil {
		t.Fatal(err)
	}
	rev := state()["revision"]
	put(500, group("Rollback", "admin", b.ID))
	if state()["revision"] != rev || len(objects(state()["windowsGroups"])) != 0 {
		t.Fatal("audit rollback failed to restore membership and revision")
	}
	check(b, "auto,windows_store")
}

func TestWindowsDestinationPolicy(t *testing.T) {
	w, s := deviceWorld(t)
	w.askAgain("always")
	admin, viewer := w.admin(), w.user("viewer")
	changeOption(admin, "windowsDestinations", false, 200) // The host setting has to make the difference.
	first := activeDevice(t, w, s, "first.lab.test")
	second := activeDevice(t, w, s, "second.lab.test")
	linux := activeDevice(t, w, s, "linux.lab.test")
	linux.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{}}
	pollCode(t, w, linux)
	check := func(d *workerdouble.Double, offer, choice, def string) any {
		t.Helper()
		pollCode(t, w, d)
		if d.RequestDestinations != offer {
			t.Fatalf("%s offered %q, want %q", d.Name, d.RequestDestinations, offer)
		}
		p := admin.must(200, "GET", "/api/v1/hosts/"+d.ID, nil)["destinationPolicy"].(map[string]any)
		if p["choice"] != choice || p["default"] != def || p["locked"] != false {
			t.Fatalf("unexpected host policy %+v", p)
		}
		return p["revision"]
	}
	change := func(d *workerdouble.Double, choice string, revision any) map[string]any {
		return map[string]any{"feature": "hostDestination", "hostId": d.ID, "choice": choice, "revision": revision}
	}
	rev := check(first, "auto", "inherit", "admin")
	if viewer.must(200, "GET", "/api/v1/hosts/"+first.ID, nil)["destinationPolicy"] != nil {
		t.Fatal("viewer received host override controls")
	}
	draft := change(first, "host", rev)
	admin.must(400, "PUT", accountPolicy, confirmed(change(first, "unknown", rev)))
	admin.must(400, "PUT", accountPolicy, confirmed(with(change(first, "host", rev), "enabled", true)))
	admin.must(400, "PUT", accountPolicy, confirmed(map[string]any{"feature": "windowsDestinations", "revision": rev, "enabled": true, "hostId": first.ID}))
	admin.must(409, "PUT", accountPolicy, confirmed(change(first, "inherit", rev)))
	viewer.must(403, "PUT", accountPolicy, with(draft, "ownPassword", userPassword))
	admin.must(400, "PUT", accountPolicy, draft)
	admin.must(403, "PUT", accountPolicy, with(draft, "ownPassword", "wrong"))
	admin.must(409, "PUT", accountPolicy, confirmed(change(linux, "host", rev)))
	admin.must(409, "PUT", accountPolicy, confirmed(change(second, "host", rev))) // no platform yet
	admin.must(200, "PUT", accountPolicy, confirmed(draft))
	check(first, "auto,windows_store", "host", "admin")
	check(second, "auto", "inherit", "admin")
	admin.must(409, "PUT", accountPolicy, confirmed(change(first, "admin", rev)))
	changeOption(admin, "windowsDestinations", true, 200)
	rev = check(second, "auto,windows_store", "inherit", "host")
	admin.must(200, "PUT", accountPolicy, confirmed(change(second, "admin", rev)))
	// A previous poll cannot override the newly restricted policy.
	status, _, err := second.RequestCertificate(w.ctx, "windows_store")
	wantWorkerStatus(t, 409, status, err)
	wantNoPending(t, w)
	rev = check(second, "auto", "admin", "host")
	admin.must(200, "PUT", accountPolicy, confirmed(change(second, "inherit", rev)))
	check(second, "auto,windows_store", "inherit", "host")
	changeOption(admin, "windowsDestinations", false, 200)
	check(second, "auto", "inherit", "admin")
	check(first, "auto,windows_store", "host", "admin")
	paused := changeOption(admin, "requests", false, 200)
	admin.must(409, "PUT", accountPolicy, confirmed(change(first, "inherit", paused["revision"])))
	changeOption(admin, "windowsDestinations", true, 409)
	changeOption(admin, "requests", true, 200)
	rev = check(first, "auto,windows_store", "host", "admin")
	if w.count(`SELECT count(*) FROM audit_log WHERE action='access.configure' AND object_type='worker_host' AND object_id=? AND json_extract(detail,'$.choice')='host'`, first.ID) != 1 {
		t.Fatal("host choice audit missing")
	}
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_destination_audit BEFORE INSERT ON audit_log WHEN NEW.action='access.configure'
 BEGIN SELECT RAISE(ABORT,'audit failure fixture'); END`); err != nil {
		t.Fatal(err)
	}
	admin.must(500, "PUT", accountPolicy, confirmed(change(first, "admin", rev)))
	if got := check(first, "auto,windows_store", "host", "admin"); got != rev {
		t.Fatal("audit rollback failed to restore revision")
	}
}
