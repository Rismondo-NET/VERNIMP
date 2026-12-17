package e2e_test

import (
	"net/http"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
)

// A new installation offers local Windows administrators the store and what
// the last inspection found, without any setting. The tray reads the reason
// for an empty list from this answer: only "auto" means that suggestions are
// off, and an offer without services that no inspection found one.
func TestWindowsDestinationsAreSuggestedByDefault(t *testing.T) {
	w, s := deviceWorld(t)
	admin := w.admin()
	state := admin.must(200, "GET", accountPolicy, nil)
	if option := state["windowsDestinations"].(map[string]any); option["enabled"] != true || option["locked"] != false {
		t.Fatalf("a new installation starts with %+v", option)
	}
	d := activeDevice(t, w, s, "web.lab.test")
	kept := activeDevice(t, w, s, "kept.lab.test")
	offered := func(d *workerdouble.Double, want string) {
		t.Helper()
		pollCode(t, w, d)
		if d.RequestDestinations != want {
			t.Fatalf("%s offered %q, want %q", d.Name, d.RequestDestinations, want)
		}
	}
	offered(d, "auto,windows_store")
	inspectWindows(t, w, s, d, "read")
	offered(d, "auto,windows_store,windows_ldaps")
	offered(kept, "auto,windows_store")

	// One computer can still be told to leave the choice to the console.
	admin.must(200, "PUT", accountPolicy, confirmed(map[string]any{"feature": "hostDestination", "hostId": kept.ID, "choice": "admin",
		"revision": admin.must(200, "GET", accountPolicy, nil)["revision"]}))
	offered(kept, "auto")
	offered(d, "auto,windows_store,windows_ldaps")

	// A suggestion waits for review like any request and permits nothing.
	mode := admin.must(200, "GET", "/api/v1/hosts/"+d.ID, nil)["mode"]
	before := w.count(`SELECT (SELECT COUNT(*) FROM approvals)+(SELECT COUNT(*) FROM jobs)`)
	status, _, err := d.RequestCertificate(w.ctx, "windows_ldaps")
	wantWorkerStatus(t, http.StatusAccepted, status, err)
	onlyPending(t, w, d, "windows_ldaps")
	if admin.must(200, "GET", "/api/v1/hosts/"+d.ID, nil)["mode"] != mode || w.count(`SELECT (SELECT COUNT(*) FROM approvals)+(SELECT COUNT(*) FROM jobs)`) != before {
		t.Fatal("a suggestion changed the delivery mode, approved something or started work")
	}

	changeOption(admin, "windowsDestinations", false, 200)
	offered(d, "auto")
}

// The server configuration stays the ceiling for the new default.
func TestWindowsDestinationsStayLockedByServerPolicy(t *testing.T) {
	w, s := deviceWorld(t)
	d := activeDevice(t, w, s, "locked.lab.test")
	pollCode(t, w, d)
	w.app.Service.RequestPolicy.Disabled = true
	option := w.admin().must(200, "GET", accountPolicy, nil)["windowsDestinations"].(map[string]any)
	if option["enabled"] != false || option["locked"] != true {
		t.Fatalf("server policy left %+v", option)
	}
	code, _, err := d.PollRequestCode(w.ctx)
	if err != nil || code != "" || d.RequestDestinations != "" {
		t.Fatalf("a locked server offered %q, %v", d.RequestDestinations, err)
	}
	status, _, err := d.RequestCertificate(w.ctx, "windows_store")
	wantWorkerStatus(t, http.StatusForbidden, status, err)
	wantNoPending(t, w)
}
