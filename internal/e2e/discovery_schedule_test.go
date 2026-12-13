package e2e_test

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
)

func TestDiscoveryScanSilentEndpointDoesNotStopSchedule(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	cert := discoveryCertificate(t, w.clk.Now())
	var silent atomic.Bool
	prior := listenForDiscovery(t, cert, func(conn net.Conn) error {
		if silent.Load() {
			_, _ = io.Copy(io.Discard, conn)
			return errTestEndpointSilent
		}
		return nil
	}, nil)
	responsive := listenForDiscovery(t, cert, nil, nil)
	in := scanInput(prior.port, "127.0.0.1")
	id := c.must(201, "POST", discoveryAPI+"/scan-jobs", in)["id"].(string)
	c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id+"/run", nil)
	w.drive()
	initial := objects(c.must(200, "GET", discoveryAPI+"/sightings", nil)["items"])[0]
	silent.Store(true)
	in["ports"] = []map[string]any{{"port": prior.port, "protocol": "tls"}, {"port": responsive.port, "protocol": "tls"}}
	in["intervalSeconds"], in["concurrency"] = 60, 2
	c.must(200, "PUT", discoveryAPI+"/scan-jobs/"+id, in)
	for run := 0; run < 2; run++ {
		w.clk.Advance(time.Minute)
		backupOK(t, w.app.Service.Schedule(w.ctx))
		jobs, err := w.app.Engine.Active(w.ctx)
		backupOK(t, err)
		if len(jobs) != 1 || jobs[0].SubjectID != id {
			t.Fatalf("scheduled run %d: %+v", run, jobs)
		}
		job := jobs[0].ID
		got := drivePacedDiscovery(w, job)
		out := c.must(200, "GET", discoveryAPI+"/scan-runs/"+job, nil)
		if got.State != engine.JobSucceeded {
			t.Fatalf("a silent endpoint failed the run: %s (%v)", got.State, out["items"])
		}
		counts := out["counts"].(map[string]any)
		if counts["no_answer"] != float64(1) || counts["observed"] != float64(1) {
			t.Fatalf("endpoint counts: %v", counts)
		}
		for _, x := range objects(out["items"]) {
			if x["port"] == float64(prior.port) &&
				(x["outcome"] != "no_answer" || x["cause"].(map[string]any)["code"] != "discovery_scan_no_answer") {
				t.Fatalf("silent endpoint result: %v", x)
			}
		}
	}
	sighting := c.must(200, "GET", discoveryAPI+"/sightings/"+initial["id"].(string), nil)
	if sighting["lastSeen"] != initial["lastSeen"] || responsive.hits.Load() != 2 {
		t.Fatalf("silence changed last-seen or the responsive port was missed: %v", sighting["lastSeen"])
	}
	for _, a := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
		if a["objectId"] == id {
			t.Fatal("silence opened a scan alert")
		}
	}
}

func awaitDiscovery(t *testing.T, what string, ready func() bool) {
	t.Helper()
	ctx, cancel := clock.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for !ready() {
		if err := clock.Real().Sleep(ctx, time.Millisecond); err != nil {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestDiscoveryScanScheduleRateAndConcurrency(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	cert := discoveryCertificate(t, w.clk.Now())
	blockListener := func() (*discoveryListener, func()) {
		release := make(chan struct{})
		l := listenForDiscovery(t, cert, func(net.Conn) error { <-release; return nil }, nil)
		return l, sync.OnceFunc(func() { close(release) })
	}
	first, releaseFirst := blockListener()
	defer releaseFirst()
	second, releaseSecond := blockListener()
	defer releaseSecond()
	third := listenForDiscovery(t, cert, nil, nil)

	body := scanInput(first.port, "127.0.0.1/32")
	body["ports"] = []map[string]any{
		{"port": first.port, "protocol": "tls"},
		{"port": second.port, "protocol": "tls"},
		{"port": third.port, "protocol": "tls"},
	}
	body["intervalSeconds"], body["concurrency"], body["ratePerSecond"] = 60, 2, 2
	id := c.must(201, "POST", discoveryAPI+"/scan-jobs", body)["id"].(string)
	schedule := func() []engine.Job {
		t.Helper()
		if err := w.app.Service.Schedule(w.ctx); err != nil {
			t.Fatal(err)
		}
		jobs, err := w.app.Engine.Active(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return jobs
	}
	w.clk.Advance(59 * time.Second)
	if jobs := schedule(); len(jobs) != 0 {
		t.Fatalf("queued before due: %+v", jobs)
	}
	w.clk.Advance(time.Second)
	due := w.clk.Now()
	jobs := schedule()
	if len(jobs) != 1 || jobs[0].SubjectID != id {
		t.Fatalf("scheduled work: %+v", jobs)
	}
	job := jobs[0].ID
	if again := schedule(); len(again) != 1 || again[0].ID != job {
		t.Fatalf("schedule queued another run: %+v", again)
	}
	w.app.Engine.Concurrency = 2
	ctx, cancel := clock.WithTimeout(w.ctx, 12*time.Second)
	defer cancel()
	if n, err := w.app.Engine.Tick(ctx); err != nil || n != 1 {
		t.Fatalf("start scheduled run: %d %v", n, err)
	}
	awaitDiscovery(t, "the first TLS connection and the rate wait", func() bool {
		return first.hits.Load() == 1 && w.clk.Waiters() == 1
	})
	w.clk.Advance(499 * time.Millisecond)
	if second.hits.Load() != 0 {
		t.Fatal("second endpoint was contacted before the rate limit allowed it")
	}
	w.clk.Advance(time.Millisecond)
	awaitDiscovery(t, "the second TLS connection while the first is blocked", func() bool {
		return second.hits.Load() == 1
	})
	w.clk.Advance(time.Second)
	if third.hits.Load() != 0 {
		t.Fatal("more than two endpoints were contacted concurrently")
	}
	releaseFirst()
	awaitDiscovery(t, "the third TLS connection after the first released its slot", func() bool {
		return third.hits.Load() == 1
	})
	releaseSecond()
	w.app.Engine.Wait()
	out := c.must(200, "GET", discoveryAPI+"/scan-runs/"+job, nil)
	results := objects(out["items"])
	if len(results) != 3 || out["job"].(map[string]any)["state"] != "succeeded" {
		t.Fatalf("scan run: %v", out)
	}
	at := map[int]time.Time{first.port: due, second.port: due.Add(500 * time.Millisecond), third.port: due.Add(1500 * time.Millisecond)}
	for _, row := range results {
		port := int(row["port"].(float64))
		if row["outcome"] != "observed" || row["intentAt"] != at[port].UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano) {
			t.Fatalf("port %d has unexpected outcome or intent time: %v", port, row)
		}
	}
}

func TestDiscoveryScanEditStopsQueuedRunAndKeepsSchedule(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	cert := discoveryCertificate(t, w.clk.Now())
	old := listenForDiscovery(t, cert, nil, nil)
	replacement := listenForDiscovery(t, cert, nil, nil)
	in := scanInput(old.port, "127.0.0.1/32")
	id := c.must(201, "POST", discoveryAPI+"/scan-jobs", in)["id"].(string)
	run := discoveryAPI + "/scan-jobs/" + id + "/run"
	status, started := c.do("POST", run, nil, map[string]string{"Idempotency-Key": "old-plan"})
	if status != 202 {
		t.Fatalf("start run: %d %v", status, started)
	}
	job := started["id"].(string)
	status, duplicate := c.do("POST", run, nil, map[string]string{"Idempotency-Key": "old-plan"})
	if status != 202 || duplicate["id"] != job {
		t.Fatalf("repeat run: %d %v", status, duplicate)
	}
	in = scanInput(replacement.port, "127.0.0.1/32")
	in["intervalSeconds"] = 60
	c.must(200, "PUT", discoveryAPI+"/scan-jobs/"+id, in)
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	got, err := w.app.Engine.Job(w.ctx, job)
	if err != nil || got.State != engine.JobNeedsAttention || got.CauseCode != cause.DiscoveryScanStopped || old.hits.Load() != 0 {
		t.Fatalf("obsolete run: %+v %v, contacted old endpoint %d times", got, err, old.hits.Load())
	}
	c.must(409, "POST", "/api/v1/jobs/"+job+"/retry", nil)
	w.clk.Advance(time.Minute)
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.drive()
	sightings := objects(c.must(200, "GET", discoveryAPI+"/sightings", nil)["items"])
	if len(sightings) != 1 || old.hits.Load() != 0 || replacement.hits.Load() != 1 {
		t.Fatalf("edited schedule: %v, old=%d replacement=%d", sightings, old.hits.Load(), replacement.hits.Load())
	}
}
