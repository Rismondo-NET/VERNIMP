package e2e_test

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
)

func TestCTHTTPFailureDoesNotReplaceFindings(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	var fail atomic.Bool
	var alternate atomic.Int32
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(out, "private provider error body", http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("d") == "1" {
			_, _ = out.Write(leaf.Raw)
			return
		}
		_, _ = out.Write([]byte("[{\"id\":1}]"))
	})
	primary := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	other, _ := ctAlternate(w, c, func(out http.ResponseWriter, r *http.Request) { alternate.Add(1); out.WriteHeader(503) })
	input := ctWatch(primary, "example.test")
	input["fallbackSourceId"] = other
	id := c.must(201, "POST", discoveryAPI+"/ct-watches", input)["id"].(string)
	path := discoveryAPI + "/ct-watches/" + id
	poll := func() engine.Job { return driveCT(w, c.must(202, "POST", path+"/poll", nil)["id"].(string)) }
	if j := poll(); j.State != engine.JobSucceeded {
		t.Fatalf("first poll: %s %s", j.State, j.LastError)
	}
	found := func() string {
		rows := objects(c.must(200, "GET", path+"/issuances", nil)["items"])
		if len(rows) != 1 {
			t.Fatalf("unexpected findings: %d", len(rows))
		}
		return rows[0]["sighting"].(string)
	}
	before := found()
	fail.Store(true)
	j := poll()
	if j.State != engine.JobFailed || j.CauseCode != "discovery_ct_http_error" {
		t.Fatalf("404 classified as %s %s", j.State, j.CauseCode)
	}
	if found() != before || alternate.Load() != 0 {
		t.Fatal("404 changed the prior findings or switched providers")
	}
	if strings.Contains(w.logs.String()+w.answers.String(), "private provider error body") {
		t.Fatal("provider error body surfaced")
	}
	for _, row := range objects(c.must(200, "GET", "/api/v1/alerts?state=open", nil)["alerts"]) {
		if row["objectId"] == id && strings.Contains(row["message"].(string), "HTTP 404") {
			return
		}
	}
	t.Fatal("missing HTTP status on CT alert")
}
