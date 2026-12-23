package e2e_test

import (
	"context"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/notifydouble"
)

const brokenName = "broken.example.test"

// brokenResolver stands for data from outside that VERNIMP fails on.
type brokenResolver struct{ asked atomic.Int32 }

func (r *brokenResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == brokenName {
		r.asked.Add(1)
		panic("a value nobody expected")
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func TestScanGoesOnAfterAProbePanics(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	l := listenForDiscovery(t, discoveryCertificate(t, w.clk.Now()), nil, nil)
	broken := &brokenResolver{}
	w.app.Service.Discovery.Guard.Resolver = broken
	in := scanInput(l.port, brokenName)
	in["targets"] = []string{brokenName, "scan.example.test"}
	id := c.must(201, "POST", discoveryAPI+"/scan-jobs", in)["id"].(string)
	job := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id+"/run", nil)["id"].(string)
	if got := drivePacedDiscovery(w, job); got.State != engine.JobFailed || got.CauseCode != cause.DiscoveryScanInternal {
		t.Fatalf("the scan ended as %s: %s", got.State, w.jobs())
	}
	out := c.must(200, "GET", discoveryAPI+"/scan-runs/"+job, nil)
	got := map[any]any{}
	for _, item := range objects(out["items"]) {
		got[item["host"]] = item["outcome"]
		if item["host"] == brokenName {
			got["why"] = objectOf(item["cause"])["summary"]
		}
	}
	if broken.asked.Load() != 1 || got[brokenName] != "unknown" || got["why"] != "Not checked. VERNIMP had an internal error." || got["scan.example.test"] != "observed" || l.hits.Load() != 1 {
		t.Fatalf("asked %d times, %d contacts: %v", broken.asked.Load(), l.hits.Load(), out)
	}
}

func TestNotificationPanicLeavesTheOutcomeUnknown(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	h := notifydouble.StartWebhook(t, w.clk.Now(), func(r http.ResponseWriter, _ *http.Request, _ int) { r.WriteHeader(204) })
	c := w.admin()
	in := webhookInput("Broken receiver", h, newNotificationSecret())
	in["secrets"] = map[string]any{"url": "https://" + brokenName + "/hook", "secret": newNotificationSecret()}
	bad := id(w, c.must(201, "POST", channelPath, in))
	good := id(w, c.must(201, "POST", channelPath, webhookInput("Working receiver", h, newNotificationSecret())))
	m14KeepImmediateRules(c)
	c.must(201, "POST", rulePath, map[string]any{"name": "Failures", "events": []string{notify.Failure}, "channel_ids": []string{good}, "delivery": notify.Immediately})
	broken := &brokenResolver{}
	w.app.Service.Guard.Resolver = broken
	raiseNotify(w, "test-panic", "issuance_failed")
	notifyTick(w)
	state := map[string]notify.OutboxEntry{}
	for _, row := range notificationOutbox(w) {
		state[row.ChannelID] = row
	}
	if broken.asked.Load() == 0 || state[bad].State != notify.Unknown || state[bad].NextAt == nil || state[good].State != notify.Sent || len(h.Requests()) != 1 {
		t.Fatalf("asked %d times, %d requests: %+v", broken.asked.Load(), len(h.Requests()), state)
	}
}

// slowResolver lets every lookup take longer than one pass of a scan.
type slowResolver struct{ clk *clock.Fake }

func (r slowResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.clk.Advance(2 * time.Minute)
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func TestScanGivesWayAndGoesOn(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	l := listenForDiscovery(t, discoveryCertificate(t, w.clk.Now()), nil, nil)
	w.app.Service.Discovery.Guard.Resolver = slowResolver{w.clk}
	in := scanInput(l.port, "one.example.test")
	in["targets"] = []string{"one.example.test", "two.example.test", "three.example.test"}
	id := c.must(201, "POST", discoveryAPI+"/scan-jobs", in)["id"].(string)
	run := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id+"/run", nil)["id"].(string)
	passes := 0
	for ; passes < 10; passes++ {
		job := jobState(w, run)
		if job.State != engine.JobQueued {
			break
		}
		if job.NextRun.After(w.clk.Now()) {
			w.clk.Set(job.NextRun)
		}
		if _, err := w.app.Engine.Tick(w.ctx); err != nil {
			t.Fatal(err)
		}
	}
	items := objects(c.must(200, "GET", discoveryAPI+"/scan-runs/"+run, nil)["items"])
	if job := jobState(w, run); job.State != engine.JobSucceeded || passes < 2 || len(items) != 3 {
		t.Fatalf("%s after %d passes, %d results: %s", job.State, passes, len(items), w.jobs())
	}
}
