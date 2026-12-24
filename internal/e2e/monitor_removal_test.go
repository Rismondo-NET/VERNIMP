package e2e_test

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

// The whole way of an administrator: an address outside the networks is
// refused with its reason, allowed in the same form, and an endpoint that is
// gone for good leaves no alert open.
func TestMonitoredEndpointIsAllowedPausedAndRemoved(t *testing.T) { exerciseMonitorRemoval(t) }

func exerciseMonitorRemoval(t *testing.T) *world {
	t.Helper()
	w := newWorldWith(t, worldOptions{loopback: true})
	hook := notifydouble.StartWebhook(t, w.clk.Now(), nil)
	resolved(w, hook)
	admin := setScanAllowlist(w, "127.0.0.1/32", "10.30.0.0/24")
	networks := func(in map[string]any) {
		t.Helper()
		in["networkRevision"] = admin.must(200, "GET", discoveryAPI+"/sources", nil)["networkRevision"]
		admin.must(200, "PUT", discoveryAPI+"/networks", in)
	}
	networks(map[string]any{"scanAllowlist": []string{"10.30.0.8/32"}})
	path := discoveryAPI + "/monitored-endpoints"

	// 10.30.0.9 is never contacted: the endpoint stays paused.
	in := map[string]any{"name": "Intranet", "address": "10.30.0.9:443", "paused": true}
	refused := admin.must(400, "POST", path, in)
	why, _ := refused["cause"].(map[string]any)
	facts, _ := why["evidence"].(map[string]any)
	if why["code"] != "monitor_address_refused" || facts["reason"] != "networks" || facts["address"] != "10.30.0.9" || refused["error"] == "" {
		t.Fatalf("the refusal has no cause: %v", refused)
	}
	networks(map[string]any{"scanAllowlist": []string{"10.30.0.8/32", "10.30.0.9/32"}})
	admin.must(201, "POST", path, in)
	networks(map[string]any{"useDefault": true}) // loopback, for this test only

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	endpoint := id(w, admin.must(201, "POST", path, map[string]any{"name": "Old printer", "address": address}))
	w.drive()
	alert := func() map[string]any {
		t.Helper()
		for _, a := range objects(admin.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
			if a["objectId"] == endpoint {
				return a
			}
		}
		t.Fatal("no alert for the endpoint")
		return nil
	}
	if a := alert(); a["state"] != "open" || a["objectName"] != "Old printer" || a["page"] != "discovery/monitored-endpoints/"+endpoint || a["nextStep"] == "" {
		t.Fatalf("the alert does not lead to the endpoint: %v", a)
	}
	admin.must(200, "PUT", path+"/"+endpoint, map[string]any{"name": "Old printer", "address": address, "paused": true})
	if a := alert(); a["state"] != "closed" {
		t.Fatalf("a paused endpoint keeps its alert: %v", a)
	}
	notifyTick(w)
	// It is removed while its alert is open. The message about that must not
	// lead to the page that is gone.
	admin.must(200, "PUT", path+"/"+endpoint, map[string]any{"name": "Old printer", "address": address})
	w.clk.Advance(2 * time.Hour) // the pause of an hour between two messages about one alert
	admin = w.admin()
	admin.must(202, "POST", path+"/"+endpoint+"/probe", nil)
	w.drive()
	if a := alert(); a["state"] != "open" {
		t.Fatalf("the endpoint is not checked again: %v", a)
	}
	admin.must(204, "DELETE", path+"/"+endpoint, nil)
	admin.must(404, "GET", path+"/"+endpoint, nil)
	if a := alert(); a["state"] != "closed" || a["objectName"] != "Old printer" || a["objectRemoved"] != true || a["page"] != "" {
		t.Fatalf("the closed alert of a removed endpoint: %v", a)
	}
	notifyTick(w)
	requests := hook.Requests()
	if len(requests) != 2 {
		t.Fatalf("%d messages, want one for the pause and one for the removal", len(requests))
	}
	for n, page := range []string{"discovery/monitored-endpoints/" + endpoint, "alerts"} {
		var m notify.Message
		if err := json.Unmarshal(requests[n].Body, &m); err != nil {
			t.Fatal(err)
		}
		if m.Event != notify.Resolved || m.Object.Name != "Old printer" || m.URL != w.cfg.PublicURL+"/#"+page {
			t.Errorf("message %d about %q leads to %s, want %s", n, m.Object.Name, m.URL, page)
		}
	}
	return w
}

// Whatever is removed takes its alerts along, all of them. The message about
// that must not lead to the page that is gone.
func TestRemovedObjectsLeadToTheAlerts(t *testing.T) {
	w := newWorld(t)
	c := setScanAllowlist(w, "127.0.0.1/32")
	resolved(w, notifydouble.StartWebhook(t, w.clk.Now(), nil))
	connection := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "Removed", "adapter": fortios.Type,
		"host": w.dev.Host, "port": w.dev.Port, "environment": "lab", "allowLoopback": true, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token}))
	base, roots := discoveryCTServer(w, func(http.ResponseWriter, *http.Request) {})
	source := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	scan := scanInput(443, "127.0.0.1")
	scan["name"] = "Removed"
	add := func(path string, in map[string]any) string { t.Helper(); return id(w, c.must(201, "POST", path, in)) }
	for _, o := range []struct{ kind, path, id, name string }{
		{"consumer", "/api/v1/consumers", add("/api/v1/consumers", map[string]any{"name": "Removed", "adapter": fortios.Type, "connectionProfileId": connection, "environment": "lab"}), "Removed"},
		{"connection_profile", "/api/v1/connection-profiles", connection, "Removed"},
		{"ca_profile", "/api/v1/ca-profiles", add("/api/v1/ca-profiles", map[string]any{"name": "Removed", "directoryUrl": w.ca.DirectoryURL, "tlsRootsPem": w.ca.TLSRootsPEM}), "Removed"},
		{"dns_profile", "/api/v1/dns-profiles", w.labDNS("Removed", "removed.example.test"), "Removed"},
		{"discovery_scan_job", discoveryAPI + "/scan-jobs", add(discoveryAPI+"/scan-jobs", scan), "Removed"},
		{"discovery_ct_watch", discoveryAPI + "/ct-watches", add(discoveryAPI+"/ct-watches", ctWatch(source, "removed.example.test")), "removed.example.test"},
	} {
		// One condition that the removal knows and one that it does not.
		for _, condition := range []string{store.StatusCredentialRejected, "clock_offset"} {
			if err := w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), o.kind, o.id, condition, "Test"); err != nil {
				t.Fatal(err)
			}
		}
		c.must(204, "DELETE", o.path+"/"+o.id, map[string]any{"confirmName": o.name})
		if n := w.count(`SELECT COUNT(*) FROM alerts WHERE object_id=? AND state='open'`, o.id); n != 0 {
			t.Errorf("%s: %d alerts stay open", o.kind, n)
		}
		if n := w.count(`SELECT COUNT(*) FROM notification_outbox WHERE json_extract(payload,'$.object.id')=? AND json_extract(payload,'$.object.name')=? AND json_extract(payload,'$.url')=?`,
			o.id, o.name, w.cfg.PublicURL+"/#alerts"); n != 2 {
			t.Errorf("%s: %d of 2 messages lead to the alerts", o.kind, n)
		}
		for _, a := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
			if a["objectId"] == o.id && (a["objectName"] != o.name || a["objectRemoved"] != true || a["page"] != "") {
				t.Errorf("%s: the closed alert %v", o.kind, a)
			}
		}
	}
}

// resolved sends every resolution, and nothing else, to the hook.
func resolved(w *world, hook *notifydouble.Webhook) {
	w.t.Helper()
	c := w.admin()
	ch := id(w, c.must(201, "POST", channelPath, webhookInput("Resolutions", hook, "")))
	for _, r := range objects(c.must(200, "GET", rulePath, nil)["rules"]) {
		c.must(204, "DELETE", rulePath+"/"+r["id"].(string), nil)
	}
	c.must(201, "POST", rulePath, map[string]any{"name": "Resolutions", "events": []string{notify.Resolved}, "installation_wide": true,
		"channel_ids": []string{ch}, "delivery": notify.Immediately})
}
