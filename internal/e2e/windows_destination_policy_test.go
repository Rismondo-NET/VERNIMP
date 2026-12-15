package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestWindowsDestinationPolicy(t *testing.T) {
	w, s := deviceWorld(t)
	admin, viewer := w.admin(), w.user("viewer")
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
