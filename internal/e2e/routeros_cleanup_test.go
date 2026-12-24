package e2e_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/routerosdouble"
)

// routerVersions delivers three versions to the router, one after the other,
// and turns cleanup on. It returns the names on the router, oldest first.
func routerVersions(t *testing.T) (*world, *routerosdouble.Double, []string) {
	t.Helper()
	w, d, c := routerWorld(t, false)
	names := []string{deliverRouter(w, c).ObjectName}
	for range 2 {
		c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.drive()
		names = append(names, w.deploymentFor(w.consumerID).ObjectName)
	}
	c.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
	if d.Selected("api-ssl") != names[2] || names[0] == names[1] || names[1] == names[2] {
		t.Fatalf("deliveries: %v, selected %s\n%s", names, d.Selected("api-ssl"), w.jobs())
	}
	return w, d, names
}

func onRouter(d *routerosdouble.Double) []string {
	var out []string
	for _, c := range d.Certificates() {
		out = append(out, c.Name)
	}
	return out
}

func oldestImport(w *world) map[string]any {
	w.t.Helper()
	items := objects(w.admin().must(200, "GET", retentionPath, nil)["items"])
	return items[len(items)-1]
}

func TestRouterOSCleanupRemovesOnlyTheOldest(t *testing.T) {
	w, d, names := routerVersions(t)
	w.clk.Advance(time.Hour)
	w.drive()
	if row := oldestImport(w); d.Counts().Deletes != 0 || row["state"] != "grace" || row["cleanupSupported"] != true || !strings.Contains(fmt.Sprint(row["cleanupNotChecked"]), "few seconds before the removal") || row["objectName"] != names[0] {
		t.Fatalf("before the period ended: %v", row)
	}
	before := onRouter(d)
	d.SetFaults(routerosdouble.Faults{LostDelete: true})
	w.clk.Advance(24 * time.Hour)
	w.drive()
	if row := oldestImport(w); d.Counts().Deletes != 1 || row["cleanupState"] != "succeeded" {
		t.Fatalf("%+v %v\n%s", d.Counts(), row, w.jobs())
	}
	if want := slices.DeleteFunc(before, func(n string) bool { return n == names[0] }); !slices.Equal(onRouter(d), want) {
		t.Fatalf("on the router %v, want %v", onRouter(d), want)
	}
	registry := w.app.Service.Adapters
	w.restart()
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	w.clk.Advance(24 * time.Hour)
	w.drive()
	if d.Counts().Deletes != 1 {
		t.Fatal("something else was removed")
	}
	// The certificate before this one is still there to go back to.
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
	w.drive()
	if d.Selected("api-ssl") != names[1] {
		t.Fatalf("roll back selected %s, want %s\n%s", d.Selected("api-ssl"), names[1], w.jobs())
	}
}

// Roll back could not select a certificate without its key, so then the older
// one stays too.
func TestRouterOSCleanupNeedsTheKeyToRollBackTo(t *testing.T) {
	w, d, names := routerVersions(t)
	i := slices.IndexFunc(d.Certificates(), func(c routerosdouble.Certificate) bool { return c.Name == names[1] })
	previous := d.Certificates()[i]
	d.Replace(names[1], previous.Leaf, nil)
	w.clk.Advance(25 * time.Hour)
	w.drive()
	row := oldestImport(w)
	if d.Counts().Deletes != 0 || row["cleanupState"] != "needs_attention" {
		t.Fatalf("%+v %v\n%s", d.Counts(), row, w.jobs())
	}
	d.Replace(names[1], previous.Leaf, previous.Key)
	w.admin().must(202, "POST", "/api/v1/jobs/"+row["cleanupJobId"].(string)+"/retry", nil)
	w.drive()
	if d.Counts().Deletes != 1 || slices.Contains(onRouter(d), names[0]) {
		t.Fatalf("%+v %v\n%s", d.Counts(), onRouter(d), w.jobs())
	}
}

// A selection in a menu that was read already is not seen. A router that
// answers slowly leaves time for one, so the job gives up and tries again.
func TestRouterOSCleanupRepeatsAfterASlowCheck(t *testing.T) {
	w, d, names := routerVersions(t)
	w.clk.Advance(25 * time.Hour)
	rule := func(certificate string) {
		d.SetMenu("/ip/reverse-proxy", map[string]string{".id": "*1", "certificate": certificate})
	}
	rule("none")
	d.SetMenu("/radius")
	slow := 0
	d.Before(func(_, path string) {
		if path == "/radius" && slow == 0 {
			slow++
			rule(names[0])
			w.clk.Advance(time.Minute)
		}
	})
	w.drive()
	row := oldestImport(w)
	why, _ := w.jobByID(row["cleanupJobId"].(string))["cause"].(map[string]any)
	// The repetition found the selection.
	if slow != 1 || d.Counts().Deletes != 0 || row["cleanupState"] != "failed" || why["code"] != cause.RouterOSCertificateUsed {
		t.Fatalf("slow %d, %+v, %v, %v\n%s", slow, d.Counts(), row, why, w.jobs())
	}
}

// What changes while the menus of the router are read still counts.
func TestRouterOSCleanupStopsAtALateChange(t *testing.T) {
	for _, mode := range []string{"selected again", "cleanup turned off", "menu that cannot be read"} {
		t.Run(mode, func(t *testing.T) {
			w, d, names := routerVersions(t)
			w.clk.Advance(25 * time.Hour)
			c, happened := w.admin(), false
			d.SetMenu("/radius")
			if mode == "menu that cannot be read" {
				happened = true
				d.SetFaults(routerosdouble.Faults{NotFoundMenu: "/radius"})
			}
			d.Before(func(_, path string) {
				if path != "/radius" || happened {
					return
				}
				happened = true
				if mode == "selected again" {
					d.SetService("reverse-proxy", "certificate", names[0])
				} else {
					c.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": false})
				}
			})
			w.drive()
			row := oldestImport(w)
			state := "failed" // neither passes by itself
			if mode == "cleanup turned off" {
				state = "needs_attention"
			}
			if !happened || d.Counts().Deletes != 0 || row["cleanupState"] != state {
				t.Fatalf("happened %v, %+v, %v\n%s", happened, d.Counts(), row, w.jobs())
			}
			job := w.jobByID(row["cleanupJobId"].(string))
			why, _ := job["cause"].(map[string]any)
			want := map[string]string{"selected again": cause.RouterOSCertificateUsed, "menu that cannot be read": cause.RouterOSUseUnread}[mode]
			if want != "" && why["code"] != want {
				t.Fatalf("cause %v, want %s", why, want)
			}
			// Once it is put right, a retry removes it.
			d.SetFaults(routerosdouble.Faults{})
			d.SetService("reverse-proxy", "certificate", "none")
			c = w.admin()
			c.must(200, "PUT", retentionPath, map[string]any{"graceDays": 1, "automatic": true})
			c.must(202, "POST", "/api/v1/jobs/"+row["cleanupJobId"].(string)+"/retry", nil)
			w.drive()
			if d.Counts().Deletes != 1 || slices.Contains(onRouter(d), names[0]) || oldestImport(w)["cleanupState"] != "succeeded" {
				t.Fatalf("%+v %v\n%s", d.Counts(), onRouter(d), w.jobs())
			}
		})
	}
}
