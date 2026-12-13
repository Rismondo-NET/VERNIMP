package e2e_test

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// deleteChecks covers the shared refusals and the empty 204 answer of a discovery DELETE.
func deleteChecks(w *world, c *client, collection, id string) {
	w.t.Helper()
	path := discoveryAPI + "/" + collection + "/"
	w.user("operator").must(403, "DELETE", path+id, nil)
	c.must(404, "DELETE", path+"missing-"+id, nil)
	if status, out := c.do("DELETE", path+id, nil, nil); status != 204 || out != nil {
		w.t.Fatalf("delete %s: %d %v", id, status, out)
	}
	c.must(404, "DELETE", path+id, nil)
	for _, x := range objects(c.must(200, "GET", discoveryAPI+"/"+collection, nil)["items"]) {
		if x["id"] == id {
			w.t.Fatalf("deleted %s still listed", id)
		}
	}
	audited := false
	for _, e := range objects(w.get("/api/v1/audit")["entries"]) {
		audited = audited || e["objectId"] == id && strings.Contains(e["action"].(string), "delete")
	}
	if !audited {
		w.t.Fatalf("no audit entry records the deletion of %s", id)
	}
}

func jobState(w *world, id string) engine.Job {
	w.t.Helper()
	job, err := w.app.Engine.Job(w.ctx, id)
	backupOK(w.t, err)
	return job
}

func noScheduledWork(w *world, subject string) {
	w.t.Helper()
	w.clk.Advance(2 * time.Minute)
	backupOK(w.t, w.app.Service.Schedule(w.ctx))
	jobs, err := w.app.Engine.Active(w.ctx)
	backupOK(w.t, err)
	for _, j := range jobs {
		if j.SubjectID == subject {
			w.t.Fatalf("deleted %s was scheduled again: %+v", subject, j)
		}
	}
}

func TestDiscoveryScanJobDelete(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1/32")
	cert := discoveryCertificate(t, w.clk.Now())
	var block atomic.Bool
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	l := listenForDiscovery(t, cert, func(net.Conn) error {
		if block.Load() {
			<-release
		}
		return nil
	}, nil)
	in := scanInput(l.port, "127.0.0.1/32")
	in["intervalSeconds"] = 60
	id := c.must(201, "POST", discoveryAPI+"/scan-jobs", in)["id"].(string)
	run := discoveryAPI + "/scan-jobs/" + id + "/run"

	first := c.must(202, "POST", run, nil)["id"].(string)
	w.drive()
	items := objects(c.must(200, "GET", discoveryAPI+"/scan-runs/"+first, nil)["items"])
	if len(items) != 1 {
		t.Fatalf("scan run items: %v", items)
	}
	got, _ := items[0]["certificate"].(map[string]any)
	names, _ := got["names"].([]any)
	wantAfter := cert.Leaf.NotAfter.UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano)
	if got == nil || len(names) != 2 || names[0] != "127.0.0.1" || names[1] != "scan.example.test" || got["issuer"] != cert.Leaf.Issuer.String() ||
		got["notAfter"] != wantAfter || got["fingerprint"] != pki.Fingerprint(cert.Leaf) {
		t.Fatalf("scan run certificate: %v", items[0])
	}
	sightings := objects(c.must(200, "GET", discoveryAPI+"/sightings", nil)["items"])
	if len(sightings) != 1 {
		t.Fatalf("sightings: %v", sightings)
	}

	// A running scan cannot be deleted.
	block.Store(true)
	running := c.must(202, "POST", run, nil)["id"].(string)
	w.app.Engine.Concurrency = 2
	if n, err := w.app.Engine.Tick(w.ctx); err != nil || n != 1 {
		t.Fatalf("start run: %d %v", n, err)
	}
	awaitDiscovery(t, "the blocked TLS connection", func() bool { return l.hits.Load() == 2 })
	c.must(409, "DELETE", discoveryAPI+"/scan-jobs/"+id, nil)
	releaseOnce()
	w.app.Engine.Wait()
	if s := jobState(w, running).State; s != engine.JobSucceeded {
		t.Fatalf("refused delete disturbed the running scan: %s", s)
	}

	// A queued run is cancelled and never contacts the endpoint.
	block.Store(false)
	queued := c.must(202, "POST", run, nil)["id"].(string)
	deleteChecks(w, c, "scan-jobs", id)
	if s := jobState(w, queued).State; s != engine.JobCancelled {
		t.Fatalf("queued run after delete: %s", s)
	}
	w.drive()
	if l.hits.Load() != 2 {
		t.Fatalf("deleted scan contacted the endpoint: %d", l.hits.Load())
	}
	noScheduledWork(w, id)
	c.must(200, "GET", discoveryAPI+"/scan-runs/"+first, nil)
	c.must(200, "GET", discoveryAPI+"/sightings/"+sightings[0]["id"].(string), nil)
}

func TestDiscoveryCTWatchDelete(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	var block atomic.Bool
	var hits atomic.Int32
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if block.Load() {
			<-release
		}
		if r.URL.Query().Get("d") == "1" {
			_, _ = out.Write(leaf.Raw)
		} else {
			_, _ = out.Write([]byte("[{\"id\":1}]"))
		}
	})
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	watch := ctWatch(src, "example.test")
	id := c.must(201, "POST", discoveryAPI+"/ct-watches", watch)["id"].(string)
	poll := discoveryAPI + "/ct-watches/" + id + "/poll"

	first := c.must(202, "POST", poll, nil)["id"].(string)
	if j := driveCT(w, first); j.State != engine.JobSucceeded {
		t.Fatalf("CT poll: %+v", j)
	}
	issuances := objects(c.must(200, "GET", discoveryAPI+"/ct-watches/"+id+"/issuances", nil)["items"])
	if len(issuances) == 0 {
		t.Fatal("CT poll found no issuance")
	}

	// Advance past the per-provider spacing between requests.
	w.clk.Advance(time.Second)
	// A running poll cannot be deleted.
	block.Store(true)
	before := hits.Load()
	running := c.must(202, "POST", poll, nil)["id"].(string)
	w.app.Engine.Concurrency = 2
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	awaitDiscovery(t, "the blocked CT request", func() bool { return hits.Load() > before })
	c.must(409, "DELETE", discoveryAPI+"/ct-watches/"+id, nil)
	block.Store(false)
	releaseOnce()
	w.app.Engine.Wait()
	if j := driveCT(w, running); j.State != engine.JobSucceeded {
		t.Fatalf("refused delete disturbed the running poll: %+v", j)
	}

	// A queued poll is cancelled and never reaches the source.
	queued := c.must(202, "POST", poll, nil)["id"].(string)
	before = hits.Load()
	deleteChecks(w, c, "ct-watches", id)
	if s := jobState(w, queued).State; s != engine.JobCancelled {
		t.Fatalf("queued poll after delete: %s", s)
	}
	w.drive()
	if hits.Load() != before {
		t.Fatal("deleted watch reached the CT source")
	}
	noScheduledWork(w, id)
	c.must(200, "GET", discoveryAPI+"/sightings/"+issuances[0]["sighting"].(string), nil)
	c.must(404, "GET", discoveryAPI+"/ct-watches/"+id+"/issuances", nil)

	again := c.must(201, "POST", discoveryAPI+"/ct-watches", watch)["id"].(string)
	if again == id {
		t.Fatal("re-created watch reused the deleted id")
	}
}
