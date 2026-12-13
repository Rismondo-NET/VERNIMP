package e2e_test

import (
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	spotter "github.com/Rismondo-NET/VERNIMP/internal/testutil/certspotterdouble"
)

func setupSpotterWatch(w *world, handler http.HandlerFunc, interval int) (*client, string, string, map[string]any) {
	base, roots := discoveryCTServer(w, handler)
	input := ctProfile(base+"/v1/issuances", roots)
	input["provider"] = "cert_spotter"
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", input)["id"].(string)
	in := ctWatch(src, "example.test")
	in["intervalSeconds"] = interval
	id := c.must(201, "POST", discoveryAPI+"/ct-watches", in)["id"].(string)
	return c, src, id, input
}

func startSpotterPoll(w *world, c *client, id string) engine.Job {
	job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+id+"/poll", nil)["id"].(string)
	return driveCT(w, job)
}

func watchNextRun(w *world, c *client, id string) (time.Time, bool) {
	w.t.Helper()
	for _, row := range objects(c.must(200, "GET", discoveryAPI+"/ct-watches", nil)["items"]) {
		if row["id"] == id {
			at, err := time.Parse(time.RFC3339Nano, row["nextRun"].(string))
			backupOK(w.t, err)
			return at, row["lastPollPartial"] == true
		}
	}
	w.t.Fatal("watch was not listed")
	return time.Time{}, false
}

func watchIssuances(c *client, id string) []map[string]any {
	return objects(c.must(200, "GET", discoveryAPI+"/ct-watches/"+id+"/issuances", nil)["items"])
}

func watchAlert(c *client, id string) map[string]any {
	for _, row := range objects(c.must(200, "GET", "/api/v1/alerts?state=open", nil)["alerts"]) {
		if row["objectId"] == id && row["condition"] == "discovery_ct_external_certificate" {
			return row
		}
	}
	return nil
}

func TestCTSpotterPartialPollResumesAtCursor(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	var calls atomic.Int32
	c, source, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		want := ""
		if n > 1 {
			want = strconv.Itoa(int(n - 1))
		}
		if got := r.URL.Query().Get("after"); got != want {
			t.Errorf("call %d used after=%q, want %q", n, got, want)
		}
		spotter.Respond(out, 200, spotter.Leaf(strconv.Itoa(int(n)), leaf))
	}, 960)
	if job := startSpotterPoll(w, c, id); job.State != engine.JobSucceeded || calls.Load() != 8 {
		t.Fatalf("the partial poll made %d requests in state %s, want 8 and succeeded", calls.Load(), job.State)
	}
	next, partial := watchNextRun(w, c, id)
	if delay := next.Sub(w.clk.Now()); !partial || delay != 120*time.Second {
		t.Fatalf("partial=%v next poll in %v, want partial and 120 seconds", partial, delay)
	}
	w.clk.Set(next)
	backupOK(t, w.app.Service.Schedule(w.ctx))
	jobs, err := w.app.Engine.Active(w.ctx)
	backupOK(t, err)
	if len(jobs) != 1 || jobs[0].SubjectID != id {
		t.Fatalf("partial continuation was not scheduled: %v", jobs)
	}
	if job := driveCT(w, jobs[0].ID); job.State != engine.JobSucceeded || calls.Load() != 16 {
		t.Fatalf("continuation stopped after %d requests in state %s", calls.Load(), job.State)
	}
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+id, ctWatch(source, "example.test"))
	if job := startSpotterPoll(w, c, id); job.State != engine.JobSucceeded || calls.Load() != 24 {
		t.Fatalf("an interval edit reset the partial poll: %+v", job)
	}
	next, partial = watchNextRun(w, c, id)
	if delay := next.Sub(w.clk.Now().Truncate(time.Millisecond)); !partial || delay != time.Minute {
		t.Fatalf("short watch partial=%v next poll in %v, want the one-minute floor", partial, delay)
	}
}

func TestCTSpotterRetryAfterOnlySchedulesEmptyWatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header string
		want   time.Duration
	}{
		{"shorter than interval", "120", 600 * time.Second},
		{"honored", "1200", 1200 * time.Second},
		{"capped", "172800", 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			leaf := discoveryCertificate(t, w.clk.Now()).Leaf
			var emptyAt, otherAt atomic.Int64
			c, src, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("domain") == "other.example.test" {
					otherAt.Store(w.clk.Now().UnixMilli())
					spotter.Respond(out, 200)
				} else if r.URL.Query().Has("after") {
					emptyAt.Store(w.clk.Now().UnixMilli())
					out.Header().Set("Retry-After", tc.header)
					spotter.Respond(out, 200)
				} else {
					out.Header().Set("Retry-After", "86400")
					spotter.Respond(out, 200, spotter.Leaf("one", leaf))
				}
			}, 600)
			before := w.clk.Now()
			jobID := c.must(202, "POST", discoveryAPI+"/ct-watches/"+id+"/poll", nil)["id"].(string)
			paced := drivePacedDiscovery(w, jobID)
			if paced.State != engine.JobQueued || paced.NextRun.Sub(before) > 2*time.Second {
				t.Fatalf("nonempty page delayed the poll: %s, next run %v", paced.State, paced.NextRun)
			}
			var nonemptyHints int
			backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM discovery_ct_calls
				WHERE outcome='succeeded' AND json_array_length(result,'$.rows')>0 AND json_extract(result,'$.nextRun') IS NOT NULL`).
				Scan(&nonemptyHints))
			if nonemptyHints != 0 {
				t.Fatal("the poll journal kept a scheduling hint from a nonempty page")
			}
			w.clk.Set(paced.NextRun)
			if job := driveCT(w, jobID); job.State != engine.JobSucceeded {
				t.Fatalf("nonempty reply prevented the poll from completing: %s", job.State)
			}
			next, _ := watchNextRun(w, c, id)
			if delay := next.Sub(time.UnixMilli(emptyAt.Load())); delay != tc.want {
				t.Fatalf("empty page scheduled the watch in %v, want %v", delay, tc.want)
			}
			other := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "other.example.test"))["id"].(string)
			if job := startSpotterPoll(w, c, other); job.State != engine.JobSucceeded || otherAt.Load()-emptyAt.Load() > 2000 {
				t.Fatalf("empty page delayed a different watch: %s, elapsed %dms", job.State, otherAt.Load()-emptyAt.Load())
			}
		})
	}
}

func TestCTSpotterUpdateWithoutProvider(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c, source, _, input := setupSpotterWatch(w, func(out http.ResponseWriter, _ *http.Request) {
		spotter.Respond(out, 200)
	}, 60)
	path := discoveryAPI + "/ct-sources/" + source
	delete(input, "provider")
	input["token"] = "TEST-CERT-SPOTTER-UPDATE"
	c.must(200, "PUT", path, input)
	delete(input, "token")
	if got := c.must(200, "PUT", path, input); got["provider"] != "cert_spotter" || got["tokenConfigured"] != true {
		t.Fatal("omitting the provider changed the Cert Spotter source or its credential")
	}
}

func TestCTSpotterCredentialRefusal(t *testing.T) {
	for _, status := range []int{401, 403} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			const token = "TEST-CERT-SPOTTER-DENIED"
			var hits atomic.Int32
			c, source, watch, input := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("the request did not use the test credential")
				}
				out.WriteHeader(status)
				_, _ = out.Write([]byte(token))
			}, 60)
			input["token"] = token
			c.must(200, "PUT", discoveryAPI+"/ct-sources/"+source, input)
			job := startSpotterPoll(w, c, watch)
			if job.State != engine.JobNeedsAttention || job.CauseCode != "discovery_ct_token_rejected" || hits.Load() != 1 {
				t.Fatalf("Cert Spotter credential refusal: state=%s cause=%s requests=%d", job.State, job.CauseCode, hits.Load())
			}
			if strings.Contains(w.logs.String()+w.answers.String()+job.LastError, token) {
				t.Fatal("credential refusal exposed the token")
			}
		})
	}
}

func TestCTSpotterCompletedPollDropsJournalBodies(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	var hits atomic.Int32
	c, _, watch, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if !r.URL.Query().Has("after") {
			spotter.Respond(out, 200, spotter.Leaf("saved", leaf))
		} else {
			spotter.Respond(out, 200)
		}
	}, 60)
	job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
	paced := drivePacedDiscovery(w, job)
	var bodies int
	db := w.app.DB.SQL()
	backupOK(t, db.QueryRowContext(w.ctx, "SELECT count(*) FROM discovery_ct_calls WHERE job_id=? AND result<>''", job).Scan(&bodies))
	if paced.State != engine.JobQueued || bodies != 1 {
		t.Fatalf("the unfinished poll needs its first journaled page for retry, got state=%s bodies=%d", paced.State, bodies)
	}
	w.clk.Set(paced.NextRun)
	if got := driveCT(w, job); got.State != engine.JobSucceeded || hits.Load() != 2 || len(watchIssuances(c, watch)) != 1 {
		t.Fatalf("poll did not recover its page and persist the finding: state=%s requests=%d", got.State, hits.Load())
	}
	var outcomes int
	backupOK(t, db.QueryRowContext(w.ctx, `SELECT count(*), count(NULLIF(result,''))
		FROM discovery_ct_calls WHERE job_id=? AND outcome='succeeded'`, job).Scan(&outcomes, &bodies))
	if outcomes != 2 || bodies != 0 {
		t.Fatalf("completed poll retained %d bodies across %d successful calls, want zero bodies and two calls", bodies, outcomes)
	}
}

func TestCTSpotterRateLimitReleasesJob(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var hits atomic.Int32
	c, src, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			out.Header().Set("Retry-After", "10800")
			out.WriteHeader(429)
			return
		}
		spotter.Respond(out, 200)
	}, 3600)
	job := startSpotterPoll(w, c, id)
	if job.State != engine.JobQueued || job.NextRun.Sub(w.clk.Now().Truncate(time.Millisecond)) < 3*time.Hour || w.app.Engine.Running() != 0 {
		t.Fatalf("long rate limit retained the running job: %+v", job)
	}
	other := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "other.example.test"))["id"].(string)
	waiting := startSpotterPoll(w, c, other)
	if waiting.State != engine.JobQueued || hits.Load() != 1 || w.app.Engine.Running() != 0 {
		t.Fatalf("a peer ran or occupied a worker during the host pause: %+v, %d calls", waiting, hits.Load())
	}
	w.clk.Set(job.NextRun)
	if job := driveCT(w, job.ID); job.State != engine.JobSucceeded || hits.Load() != 2 {
		t.Fatalf("rate-limited poll did not resume: %+v, %d calls", job, hits.Load())
	}
}

func TestCTSpotterValidatesAndRetiresToken(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var calls atomic.Int32
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	c, id, watch, in := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/changed") {
			if r.URL.Query().Has("after") {
				t.Error("changed endpoint reused the old cursor")
			}
			spotter.Respond(out, 200)
			return
		}
		if n := calls.Add(1); n == 1 {
			spotter.Respond(out, 200, spotter.Leaf("checkpoint", leaf))
			return
		}
		if r.URL.Query().Get("after") != "checkpoint" {
			t.Error("unchanged endpoint lost the cursor")
		}
		spotter.Respond(out, 200)
	}, 60)
	path := discoveryAPI + "/ct-sources/" + id
	for _, bad := range []string{"test token with spaces", strings.Repeat("x", 513)} {
		in["token"] = bad
		c.must(400, "PUT", path, in)
	}
	var prior string
	for i, action := range []string{"set", "replaced", "cleared"} {
		if action == "cleared" {
			delete(in, "token")
			in["clearToken"] = true
		} else {
			in["token"] = fmt.Sprintf("TEST-CERT-SPOTTER-%d", i)
		}
		c.must(200, "PUT", path, in)
		var detail, current string
		db := w.app.DB.SQL()
		backupOK(t, db.QueryRowContext(w.ctx, "SELECT COALESCE(ct_token_secret_id,'') FROM discovery_sources WHERE id=?", id).Scan(&current))
		if prior != "" {
			var found int
			backupOK(t, db.QueryRowContext(w.ctx, "SELECT count(*) FROM secrets WHERE id=?", prior).Scan(&found))
			if found != 0 {
				t.Fatalf("old secret remains after token was %s", action)
			}
		}
		backupOK(t, db.QueryRowContext(w.ctx, "SELECT detail FROM audit_log WHERE object_id=? ORDER BY seq DESC LIMIT 1", id).Scan(&detail))
		if detail != fmt.Sprintf(`{"token":"%s"}`, action) {
			t.Errorf("missing token lifecycle action %s", action)
		}
		if job := startSpotterPoll(w, c, watch); job.State != engine.JobSucceeded {
			t.Fatalf("poll stopped after credential %s: %s", action, job.State)
		}
		prior = current
	}
	delete(in, "clearToken")
	in["baseUrl"] = in["baseUrl"].(string) + "/changed"
	c.must(200, "PUT", path, in)
	if job := startSpotterPoll(w, c, watch); job.State != engine.JobSucceeded {
		t.Fatalf("poll stopped after changing the endpoint: %s", job.State)
	}
}

func TestCTSpotterRecordsInvalidIssuances(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	reported := strings.Repeat("1", 64)
	c, _, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("after") {
		case "":
			row := spotter.Leaf("incorrect", leaf)
			row.Fingerprint = reported
			spotter.Respond(out, 200, spotter.Issuance{ID: "unparseable", DER: []byte("not a certificate"), Fingerprint: reported}, row)
		case "incorrect":
			spotter.Respond(out, 200)
		default:
			t.Error("invalid entries prevented the poll from advancing the cursor")
			out.WriteHeader(400)
		}
	}, 60)
	if job := startSpotterPoll(w, c, id); job.State != engine.JobSucceeded {
		t.Fatalf("invalid entries stopped the watch: %s", job.State)
	}
	rows := watchIssuances(c, id)
	if len(rows) != 2 {
		t.Fatalf("expected two distinct unknown issuances, got %v", rows)
	}
	want := map[string]string{"incorrect": "fingerprint_mismatch", "unparseable": "unparseable"}
	for _, row := range rows {
		if row["class"] != "unknown" || row["fingerprint"] != reported || want[fmt.Sprint(row["issuanceId"])] != row["problem"] {
			t.Fatalf("invalid issuance lost its reported identity or reason: %v", row)
		}
		c.must(404, "GET", discoveryAPI+"/sightings/"+row["sighting"].(string), nil)
	}
	if a := watchAlert(c, id); a == nil || !strings.Contains(fmt.Sprint(a["message"]), "2 unknown") {
		t.Fatal("invalid issuances did not alert")
	}
	var after string
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, "SELECT after_id FROM discovery_ct_cursors WHERE watch_id=?", id).Scan(&after))
	if after != "incorrect" {
		t.Fatalf("invalid page did not commit its cursor: %q", after)
	}
}

func TestCTSpotterLimitsAlertEvidenceToNewest(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	reported := strings.Repeat("a", 64)
	var more atomic.Bool
	c, _, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		after := r.URL.Query().Get("after")
		switch {
		case after == "":
			rows := make([]spotter.Issuance, 21)
			for i := range rows {
				rows[i] = spotter.Issuance{ID: strconv.Itoa(i + 1), Fingerprint: reported}
			}
			spotter.Respond(out, 200, rows...)
		case after == "21" && more.Load():
			spotter.Respond(out, 200, spotter.Issuance{ID: "newest", Fingerprint: reported})
		default:
			spotter.Respond(out, 200)
		}
	}, 60)
	if job := startSpotterPoll(w, c, id); job.State != engine.JobSucceeded {
		t.Fatalf("initial poll: %+v", job)
	}
	more.Store(true)
	w.clk.Advance(time.Minute)
	if job := startSpotterPoll(w, c, id); job.State != engine.JobSucceeded {
		t.Fatalf("incremental poll: %+v", job)
	}
	a := watchAlert(c, id)
	if a == nil {
		t.Fatal("unknown issuances did not alert")
	}
	evidence := a["cause"].(map[string]any)["evidence"].(map[string]any)
	rows := objects(evidence["issuances"])
	if evidence["count"] != float64(22) || len(rows) != 20 || rows[0]["issuanceId"] != "newest" {
		t.Fatalf("expected the newest 20 unknowns of 22, got count=%v evidence rows=%d", evidence["count"], len(rows))
	}
}

func TestCTWatchSourceChangeClosesAlert(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c, _, id, in := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("after") {
			spotter.Respond(out, 200)
			return
		}
		spotter.Respond(out, 200, spotter.Issuance{ID: "unparseable", Fingerprint: strings.Repeat("a", 64)})
	}, 60)
	if job := startSpotterPoll(w, c, id); job.State != engine.JobSucceeded || watchAlert(c, id) == nil {
		t.Fatalf("initial poll has no watch alert: %+v", job)
	}
	in["name"] = "Second source"
	next := c.must(201, "POST", discoveryAPI+"/ct-sources", in)["id"].(string)
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+id, ctWatch(next, "example.test"))
	if watchAlert(c, id) != nil || len(watchIssuances(c, id)) != 0 {
		t.Fatal("switching source left the previous source's alert or findings active")
	}
}

func TestCTSpotterClassifiesIssuedAndImportedVersions(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	issued, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	issuedChain, err := pki.ParseCertificatesPEM([]byte(issued.LeafPEM))
	backupOK(t, err)
	signer, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(t, err)
	now := w.clk.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		DNSNames: issuedChain[0].DNSNames}
	imported := signDiscoveryCertificate(t, tpl, tpl, signer, signer)
	x, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
		Place: "tls://test-device", Certificates: []*x509.Certificate{imported}})
	backupOK(t, err)
	c := w.admin()
	importCert := c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Imported CT fixture",
		"names": tpl.DNSNames, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab", "keyPolicy": "ecdsa-p256"})["id"].(string)
	key, err := pki.MarshalPKCS8(signer)
	backupOK(t, err)
	defer key.Zero()
	c.must(201, "POST", discoveryAPI+"/sightings/"+x.ID+"/import-key",
		map[string]any{"certificateId": importCert, "keyPem": string(key.Reveal()), "chainPem": string(pki.EncodeCertificatesPEM(imported))})
	c, _, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("after") {
			spotter.Respond(out, 200)
			return
		}
		spotter.Respond(out, 200, spotter.Leaf("issued", issuedChain[0]), spotter.Leaf("imported", imported))
	}, 60)
	if job := startSpotterPoll(w, c, id); job.State != engine.JobSucceeded {
		t.Fatalf("CT poll: %+v", job)
	}
	want := map[string]string{issued.Fingerprint: "issued", pki.Fingerprint(imported): "discovery_import"}
	rows := watchIssuances(c, id)
	if len(rows) != 2 || watchAlert(c, id) != nil {
		t.Fatalf("held versions generated an alert or were omitted: %v", rows)
	}
	for _, row := range rows {
		if row["class"] != "ours" || want[fmt.Sprint(row["fingerprint"])] != row["origin"] {
			t.Fatalf("held version has incorrect provenance: %v", row)
		}
	}
}

func TestCTFindingsRefuseOtherSourceMembership(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	leaf := discoveryCertificate(t, w.clk.Now()).Leaf
	c, _, id, _ := setupSpotterWatch(w, func(out http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("after") {
			spotter.Respond(out, 200)
			return
		}
		spotter.Respond(out, 200, spotter.Leaf("issue", leaf))
	}, 60)
	x, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
		Place: "tls://test-device", Certificates: []*x509.Certificate{leaf}})
	backupOK(t, err)
	_, err = w.app.DB.SQL().ExecContext(w.ctx, "INSERT INTO discovery_ct_watch_issuances(watch_id,sighting_id) VALUES(?,?)", id, x.ID)
	backupOK(t, err)
	if items := watchIssuances(c, id); len(items) != 0 {
		t.Fatal("the watch listed a sighting from a different source")
	}
	err = w.app.Service.Discovery.AcknowledgeCT(w.ctx, "test", id, x.ID, "known", false)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatal("the watch allowed acknowledgement of a sighting from a different source")
	}
}
