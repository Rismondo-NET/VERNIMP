package e2e_test

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	spotter "github.com/Rismondo-NET/VERNIMP/internal/testutil/certspotterdouble"
)

func ctAlternate(w *world, c *client, handler http.HandlerFunc) (string, map[string]any) {
	base, roots := discoveryCTServer(w, handler)
	input := ctProfile(base+"/v1/issuances", roots)
	input["provider"], input["name"] = "cert_spotter", "Alternate CT"
	return c.must(201, "POST", discoveryAPI+"/ct-sources", input)["id"].(string), input
}

func TestCTFallbackRetryAfterSurvivesCrashBeforeOutcome(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var main, other atomic.Int32
	c, primary, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, _ *http.Request) {
		main.Add(1)
		out.Header().Set("Retry-After", "120")
		out.WriteHeader(http.StatusTooManyRequests)
	}, 60)
	fallback, input := ctAlternate(w, c, func(out http.ResponseWriter, _ *http.Request) {
		other.Add(1)
		spotter.Respond(out, http.StatusOK)
	})
	// Use independent host pacing keys even though both TLS doubles are local.
	resolve := func() {
		w.app.Service.Discovery.Guard.Resolver = discoveryResolver{[]netip.Addr{netip.MustParseAddr("127.0.0.1")}}
	}
	resolve()
	input["baseUrl"] = strings.Replace(input["baseUrl"].(string), "127.0.0.1", "scan.example.test", 1)
	c.must(200, "PUT", discoveryAPI+"/ct-sources/"+fallback, input)
	path := discoveryAPI + "/ct-watches/" + id
	in := ctWatch(primary, "example.test")
	in["fallbackSourceId"] = fallback
	c.must(200, "PUT", path, in)
	job := c.must(202, "POST", path+"/poll", nil)["id"].(string)
	w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
		return kind == "discovery_ct_poll" && step == "poll" && point == engine.BeforeOutcome
	}
	until := w.clk.Now().Truncate(time.Millisecond).Add(120 * time.Second)
	if _, err := w.app.Engine.Tick(w.ctx); !errors.Is(err, engine.ErrCrashed) || main.Load() != 1 || other.Load() != 0 {
		t.Fatalf("stop after primary reply, before engine outcome: %v, calls %d %d", err, main.Load(), other.Load())
	}
	w.restart()
	resolve()
	w.clk.Advance(2 * time.Second) // Past CT's ordinary one-second spacing.
	got := drivePacedDiscovery(w, job)
	if got.State != engine.JobQueued || got.NextRun.Before(until) || other.Load() != 0 || main.Load() != 1 {
		t.Fatalf("retry deadline lost: state %s, next %s, want at least %s, calls %d %d", got.State, got.NextRun, until, main.Load(), other.Load())
	}
	if pause, err := w.app.Engine.PausedUntil(w.ctx, "127.0.0.1"); err != nil || pause.Before(until) {
		t.Fatalf("primary not paused across restart: %s %v", pause, err)
	}
	if pause, err := w.app.Engine.PausedUntil(w.ctx, "scan.example.test"); err != nil || !pause.IsZero() {
		t.Fatalf("unrelated fallback work paused: %s %v", pause, err)
	}
	w.clk.Set(got.NextRun)
	if got = driveCT(w, job); got.State != engine.JobSucceeded || main.Load() != 1 || other.Load() != 1 {
		t.Fatalf("fallback after pause: %s %s, calls %d %d", got.State, got.LastError, main.Load(), other.Load())
	}
}

func TestCTFallbackAttributionAndReview(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	var main, other atomic.Int32
	c, primary, id, input := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			t.Error("missing primary token")
		}
		switch n := main.Add(1); n {
		case 1:
			out.WriteHeader(503)
		case 2:
			if r.URL.Query().Get("after") != "" {
				t.Error("fallback cursor reached primary")
			}
			spotter.Respond(out, 200, spotter.Leaf("primary", leaf))
		default:
			spotter.Respond(out, 200)
		}
	}, 60)
	input["token"] = "TEST-CERT-SPOTTER-PRIMARY"
	c.must(200, "PUT", discoveryAPI+"/ct-sources/"+primary, input)
	fallback, _ := ctAlternate(w, c, func(out http.ResponseWriter, r *http.Request) {
		other.Add(1)
		if r.Header.Get("Authorization") != "" || r.URL.Query().Get("domain") != "example.test" {
			t.Error("wrong credential or domain on fallback")
		}
		if r.URL.Query().Get("after") == "" {
			spotter.Respond(out, 200, spotter.Leaf("alternate", leaf))
			return
		}
		spotter.Respond(out, 200)
	})
	path := discoveryAPI + "/ct-watches/" + id
	in := ctWatch(primary, "example.test")
	in["fallbackSourceId"] = primary
	c.must(400, "PUT", path, in)
	in["fallbackSourceId"] = "missing"
	c.must(404, "PUT", path, in)
	in["fallbackSourceId"] = fallback
	w.user("operator").must(403, "PUT", path, in)
	c.must(200, "PUT", path, in)
	j := startSpotterPoll(w, c, id)
	if j.State != engine.JobQueued || other.Load() != 0 || !j.NextRun.After(w.clk.Now()) {
		t.Fatalf("expected a bounded retry, got %s %s", j.State, j.LastError)
	}
	w.clk.Set(j.NextRun)
	if j = driveCT(w, j.ID); j.State != engine.JobSucceeded || main.Load() != 1 || other.Load() != 2 {
		t.Fatalf("fallback %s %s, calls %d %d", j.State, j.LastError, main.Load(), other.Load())
	}
	watch := objects(c.must(200, "GET", discoveryAPI+"/ct-watches", nil)["items"])[0]
	if watch["lastFallbackReason"] != "server_error" || watch["lastPollSourceId"] != fallback || watch["lastFallbackSourceId"] != fallback {
		t.Fatal("missing fallback status")
	}
	items := watchIssuances(c, id)
	if len(items) != 1 || items[0]["sourceId"] != fallback || watchAlert(c, id) == nil {
		t.Fatal("missing initial attribution or alert")
	}
	sighting := items[0]["sighting"].(string)
	j = startSpotterPoll(w, c, id)
	if j.State != engine.JobSucceeded || main.Load() != 3 || other.Load() != 2 {
		t.Fatalf("primary did not recover: %s %s", j.State, j.LastError)
	}
	items = watchIssuances(c, id)
	if len(items) != 1 || len(items[0]["sourceIds"].([]any)) != 2 || !strings.Contains(watchAlert(c, id)["message"].(string), "1 unknown") {
		t.Fatal("duplicate issuance or alert")
	}
	ack := path + "/issuances/" + sighting + "/acknowledgement"
	c.must(204, "PUT", ack, map[string]string{"note": "Reviewed"})
	if watchAlert(c, id) != nil {
		t.Fatal("duplicate alert after acknowledgement")
	}
	c.must(200, "PUT", path, ctWatch(primary, "example.test"))
	items = watchIssuances(c, id)
	if len(items) != 1 || items[0]["sourceId"] != primary || items[0]["class"] != "acknowledged" {
		t.Fatal("disabling fallback lost primary review")
	}
	c.must(204, "DELETE", path+"/issuances/"+items[0]["sighting"].(string)+"/acknowledgement", nil)
	if watchAlert(c, id) == nil {
		t.Fatal("undo did not reopen alert")
	}
}

func TestCTFallbackAcrossProviders(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := w.admin()
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	var main, other atomic.Int32
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		if main.Add(1) == 2 {
			out.WriteHeader(502)
			return
		}
		_, _ = out.Write([]byte("[]"))
	})
	primary := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	fallback, _ := ctAlternate(w, c, func(out http.ResponseWriter, r *http.Request) {
		other.Add(1)
		if r.URL.Query().Get("domain") != "example.test" || r.URL.Query().Has("q") {
			t.Error("wrong provider query")
		}
		if r.URL.Query().Get("after") == "" {
			spotter.Respond(out, 200, spotter.Leaf("alternate", leaf))
			return
		}
		spotter.Respond(out, 200)
	})
	in := ctWatch(primary, "example.test")
	in["fallbackSourceId"] = fallback
	id := c.must(201, "POST", discoveryAPI+"/ct-watches", in)["id"].(string)
	j := startSpotterPoll(w, c, id)
	if j.State != engine.JobQueued || main.Load() != 2 || other.Load() != 0 {
		t.Fatal("primary failure did not queue a retry")
	}
	w.clk.Set(j.NextRun)
	if j = driveCT(w, j.ID); j.State != engine.JobSucceeded || other.Load() != 2 {
		t.Fatalf("fallback failed: %s %s", j.State, j.LastError)
	}
	finding := watchIssuances(c, id)
	if len(finding) != 1 || finding[0]["sourceId"] != fallback {
		t.Fatal("missing fallback result")
	}
	if j = startSpotterPoll(w, c, id); j.State != engine.JobSucceeded || main.Load() != 4 || other.Load() != 2 {
		t.Fatal("next poll did not start with the primary")
	}
	if len(watchIssuances(c, id)) != 1 || watchAlert(c, id) == nil {
		t.Fatal("empty primary snapshot removed fallback evidence")
	}
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+id, ctWatch(primary, "example.test"))
	if len(watchIssuances(c, id)) != 0 || watchAlert(c, id) != nil {
		t.Fatal("fallback removal retained an active finding or alert")
	}
}

func TestCTFallbackRefusesUntrustedPrimary(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var main, other atomic.Int32
	c, primary, id, input := setupSpotterWatch(w, func(http.ResponseWriter, *http.Request) { main.Add(1) }, 60)
	fallback, otherInput := ctAlternate(w, c, func(http.ResponseWriter, *http.Request) { other.Add(1) })
	input["tlsRootsPem"] = otherInput["tlsRootsPem"]
	c.must(200, "PUT", discoveryAPI+"/ct-sources/"+primary, input)
	in := ctWatch(primary, "example.test")
	in["fallbackSourceId"] = fallback
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+id, in)
	j := startSpotterPoll(w, c, id)
	if j.State != engine.JobFailed || j.CauseCode != "discovery_ct_source_refused" || main.Load() != 0 || other.Load() != 0 {
		t.Fatal("untrusted primary changed recipient")
	}
}

func TestCTFallbackGuardrails(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{"off", 503}, {"budget", 503}, {"unauthorized", 401}, {"forbidden", 403}, {"redirect", 302}, {"malformed", 200}, {"pause", 503}, {"off before retry", 503}, {"edit", 503}, {"exhaust", 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			w.app.Engine.Policy.MaxAttempts = 2
			if tc.name == "budget" {
				w.app.Engine.Policy.MaxAttempts = 1
			}
			var main, other atomic.Int32
			c, primary, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
				main.Add(1)
				if tc.status == 429 {
					out.Header().Set("Retry-After", "120")
				}
				out.WriteHeader(tc.status)
			}, 60)
			fallback, input := ctAlternate(w, c, func(out http.ResponseWriter, r *http.Request) { other.Add(1); out.WriteHeader(503) })
			path := discoveryAPI + "/ct-watches/" + id
			in := ctWatch(primary, "example.test")
			if tc.name != "off" {
				in["fallbackSourceId"] = fallback
				c.must(200, "PUT", path, in)
			}
			j := startSpotterPoll(w, c, id)
			if tc.status == 429 && j.NextRun.Sub(w.clk.Now().Truncate(time.Millisecond)) < 2*time.Minute {
				t.Fatal("fallback ignored Retry-After")
			}
			if tc.name == "budget" {
				for _, row := range objects(c.must(200, "GET", "/api/v1/alerts?state=open", nil)["alerts"]) {
					if row["objectId"] == id && strings.Contains(row["message"].(string), "fallback also failed") {
						t.Fatal("unused fallback credited with primary failure")
					}
				}
			}
			if tc.name == "pause" {
				in["paused"] = true
				c.must(200, "PUT", path, in)
			}
			if tc.name == "off before retry" {
				in["fallbackSourceId"] = ""
				c.must(200, "PUT", path, in)
			}
			if tc.name == "edit" {
				input["baseUrl"] = input["baseUrl"].(string) + "/changed"
				c.must(200, "PUT", discoveryAPI+"/ct-sources/"+fallback, input)
			}
			if j.State == engine.JobQueued {
				w.clk.Set(j.NextRun)
				j = driveCT(w, j.ID)
			}
			wantMain, wantOther := int32(1), int32(0)
			if tc.name == "off" {
				wantMain = 2
			}
			if tc.name == "exhaust" {
				wantOther = 1
			}
			if j.State == engine.JobQueued || j.State == engine.JobSucceeded || main.Load() != wantMain || other.Load() != wantOther {
				t.Fatalf("unexpected state %s %s, calls %d %d", j.State, j.LastError, main.Load(), other.Load())
			}
			if tc.name == "exhaust" {
				for _, row := range objects(c.must(200, "GET", "/api/v1/alerts?state=open", nil)["alerts"]) {
					if row["objectId"] == id && strings.Contains(row["message"].(string), "fallback also failed") {
						return
					}
				}
				t.Fatal("missing failure alert for both sources")
			}
		})
	}
}
