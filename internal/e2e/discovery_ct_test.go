package e2e_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func discoveryCTServer(w *world, handler http.HandlerFunc) (string, string) {
	w.t.Helper()
	cert := discoveryCertificate(w.t, w.clk.Now())
	root, err := x509.ParseCertificate(cert.Certificate[1])
	if err != nil {
		w.t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(handler)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	w.t.Cleanup(s.Close)
	return s.URL, string(pki.EncodeCertificatesPEM(root))
}

func signDiscoveryCertificate(t *testing.T, leaf, issuer *x509.Certificate, public, signing crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, public.Public(), signing)
	backupOK(t, err)
	c, err := x509.ParseCertificate(der)
	backupOK(t, err)
	return c
}

func ctProfile(base, roots string) map[string]any {
	return map[string]any{"name": "Local CT test source", "baseUrl": base, "tlsRootsPem": roots}
}

func ctWatch(source, domain string) map[string]any {
	return map[string]any{"sourceId": source, "domain": domain, "intervalSeconds": 60,
		"expectedIssuers": []string{"CN=expected issuer"}, "paused": false}
}

func driveCT(w *world, jobID string) engine.Job {
	w.t.Helper()
	for range 2500 {
		job := drivePacedDiscovery(w, jobID)
		if job.State != engine.JobQueued || job.LastError != "waiting: the CT request pacing window" {
			return job
		}
		w.clk.Set(job.NextRun)
	}
	w.t.Fatal("CT poll did not finish")
	return engine.Job{}
}

func drivePacedDiscovery(w *world, jobID string) engine.Job {
	w.t.Helper()
	ctx, cancel := clock.WithTimeout(w.ctx, 25*time.Second)
	defer cancel()
	w.app.Engine.Concurrency = 2
	if _, err := w.app.Engine.Tick(ctx); err != nil {
		w.t.Fatal(err)
	}
	for w.app.Engine.Running() != 0 {
		if ctx.Err() != nil {
			w.t.Fatalf("discovery run did not settle: %s", w.jobs())
		}
		if w.clk.Waiters() != 0 {
			w.clk.Advance(time.Second)
			runtime.Gosched()
			continue
		}
		if err := clock.Real().Sleep(ctx, time.Millisecond); err != nil {
			w.t.Fatalf("discovery run did not settle: %s", w.jobs())
		}
	}
	job, err := w.app.Engine.Job(w.ctx, jobID)
	if err != nil {
		w.t.Fatal(err)
	}
	return job
}

func exerciseCTEndpoints(w *world) {
	c := w.admin()
	leaf := discoveryCertificate(w.t, w.clk.Now()).Leaf
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("d") == "1" {
			_, _ = out.Write(leaf.Raw)
		} else {
			_, _ = out.Write([]byte("[{\"id\":1}]"))
		}
	})
	input := ctProfile(base, roots)
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", input)["id"].(string)
	c.must(200, "PUT", discoveryAPI+"/ct-sources/"+src, input)
	c.must(200, "GET", discoveryAPI+"/ct-watches", nil)
	watch := ctWatch(src, "example.test")
	id := c.must(201, "POST", discoveryAPI+"/ct-watches", watch)["id"].(string)
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+id, watch)
	job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+id+"/poll", nil)["id"].(string)
	if j := driveCT(w, job); j.State != engine.JobSucceeded {
		w.t.Fatalf("CT poll: %+v", j)
	}
	path := discoveryAPI + "/ct-watches/" + id + "/issuances"
	items := objects(c.must(200, "GET", path, nil)["items"])
	path += "/" + items[0]["sighting"].(string) + "/acknowledgement"
	c.must(204, "PUT", path, map[string]string{"note": "Issued by the network team"})
	c.must(204, "DELETE", path, nil)
	c.must(204, "DELETE", discoveryAPI+"/ct-watches/"+id, nil)
}

func TestDiscoveryCTFindsAndUpdatesCertificates(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	version, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	if err != nil {
		t.Fatal(err)
	}
	externalChain := discoveryCertificate(t, w.clk.Now())
	external := externalChain.Leaf
	var mu sync.Mutex
	var requests []string
	var calledAt []time.Time
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		requests = append(requests, r.URL.RawQuery)
		calledAt = append(calledAt, w.clk.Now())
		mu.Unlock()
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected CT request method or credential")
		}
		switch {
		case q.Get("q") == "example.test" || q.Get("q") == "%.example.test":
			if q.Get("output") != "json" || q.Get("exclude") != "expired" {
				t.Error("CT search did not ask for unexpired JSON results")
			}
			// The source's name and issuer text are advisory. Verify from the
			// downloaded certificate, including the unrelated search result.
			_ = json.NewEncoder(out).Encode([]map[string]any{
				{"id": 101, "name_value": "example.test", "issuer_name": "wrong issuer text"},
				{"id": 102, "name_value": "lab.example.test"},
				{"id": 103, "name_value": "example.test"},
			})
		case q.Get("d") == "101":
			_, _ = out.Write(external.Raw)
		case q.Get("d") == "102":
			_, _ = out.Write([]byte(version.LeafPEM))
		case q.Get("d") == "103":
			// The generated TLS server CA has no DNS SANs.
			_, _ = out.Write(externalChain.Certificate[1])
		default:
			out.WriteHeader(http.StatusBadRequest)
		}
	})
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "Example.Test."))["id"].(string)
	byFingerprint := func() map[string]map[string]any {
		got := objects(c.must(200, "GET", discoveryAPI+"/sightings", nil)["items"])
		m := map[string]map[string]any{}
		for _, x := range got {
			m[x["fingerprint"].(string)] = x
		}
		return m
	}
	alerts := func() []map[string]any {
		var out []map[string]any
		for _, a := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
			if a["condition"] == "discovery_ct_external_certificate" {
				out = append(out, a)
			}
		}
		return out
	}
	run := func() {
		t.Helper()
		job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
		if j := driveCT(w, job); j.State != engine.JobSucceeded {
			t.Fatalf("CT poll: %+v", j)
		}
	}
	run()
	fingerprint := pki.Fingerprint(external)
	first, firstAlerts := byFingerprint(), alerts()
	if s := first[fingerprint]; len(first) != 2 || s["chainResult"] != "not_observed" || s["place"] != "ct:"+src || first[version.Fingerprint] == nil {
		t.Fatalf("CT did not record exactly the watched certificates: %v", first)
	}
	findings := objects(first[fingerprint]["findings"])
	if !slices.ContainsFunc(findings, func(f map[string]any) bool { return f["code"] == "discovery_unexpected_issuer" }) {
		t.Fatalf("unexpected issuer was not reported: %v", findings)
	}
	if len(firstAlerts) != 1 || firstAlerts[0]["objectId"] != watch {
		t.Fatalf("external issuance alert: %v", firstAlerts)
	}
	evidence := firstAlerts[0]["cause"].(map[string]any)["evidence"].(map[string]any)
	issuances := objects(evidence["issuances"])
	if evidence["count"] != float64(1) || len(issuances) != 1 ||
		issuances[0]["issuer"] != external.Issuer.String() || issuances[0]["fingerprint"] != fingerprint {
		t.Fatalf("external issuance evidence: %v", evidence)
	}
	w.clk.Advance(time.Minute)
	run()
	second, secondAlerts := byFingerprint(), alerts()
	if len(second) != 2 || second[fingerprint]["id"] != first[fingerprint]["id"] || second[fingerprint]["lastSeen"] == first[fingerprint]["lastSeen"] ||
		len(secondAlerts) != 1 || secondAlerts[0]["id"] != firstAlerts[0]["id"] || secondAlerts[0]["updatedAt"] == firstAlerts[0]["updatedAt"] {
		t.Fatalf("repeat poll did not update in place: %v %v", second, secondAlerts)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(requests) != 7 {
		t.Fatalf("expected four search calls and three certificate downloads: %v", requests)
	}
	for i := 1; i < len(calledAt); i++ {
		if gap := calledAt[i].Sub(calledAt[i-1]); gap < time.Second {
			t.Errorf("CT request %d started after only %s: %v", i, gap, requests)
		}
	}
}

func TestDiscoveryCTMatchesEquivalentPrecertificate(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	now := w.clk.Now()
	makeCA := func(name string) (*x509.Certificate, crypto.Signer) {
		key, err := pki.GenerateKey(pki.ECDSAP256)
		backupOK(t, err)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		return signDiscoveryCertificate(t, tpl, tpl, key, key), key
	}
	issuer, issuerKey := makeCA("First CT test issuer")
	otherIssuer, otherIssuerKey := makeCA("Second CT test issuer")
	leafKey, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "lab.example.test"},
		DNSNames: []string{"lab.example.test"}, NotBefore: now.Add(-72 * time.Hour), NotAfter: now.Add(24 * time.Hour)}
	final := signDiscoveryCertificate(t, tpl, issuer, leafKey, issuerKey)
	poison, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagNull})
	backupOK(t, err)
	tpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: poison}}
	prec := signDiscoveryCertificate(t, tpl, issuer, leafKey, issuerKey)
	other := signDiscoveryCertificate(t, tpl, otherIssuer, leafKey, otherIssuerKey)
	version := store.Version{ID: store.NewID("ver"), CertificateID: w.certID, OrderID: store.NewID("order"),
		LeafPEM: string(pki.EncodeCertificatesPEM(final)), Fingerprint: pki.Fingerprint(final), Serial: final.SerialNumber.Text(16),
		NotBefore: final.NotBefore, NotAfter: final.NotAfter, Created: now}
	backupOK(t, store.CreateVersion(w.ctx, w.app.DB.SQL(), version))
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("d") {
		case "1":
			_, _ = out.Write(prec.Raw)
		case "2":
			_, _ = out.Write(other.Raw)
		default:
			_, _ = out.Write([]byte(`[{"id":1},{"id":2}]`))
		}
	})
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
	job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
	if got := driveCT(w, job); got.State != engine.JobSucceeded {
		t.Fatalf("CT poll: %+v", got)
	}
	items := objects(c.must(200, "GET", discoveryAPI+"/sightings?match=matched", nil)["items"])
	if len(items) != 1 || items[0]["fingerprint"] != pki.Fingerprint(prec) || items[0]["ctIssueMatch"] != "precertificate_tbs" ||
		items[0]["match"].(map[string]any)["rule"] != "precertificate_tbs" || items[0]["precertificate"] != true {
		t.Fatalf("held CT precertificate was not matched by its TBS certificate: %v", items)
	}
	outside := objects(c.must(200, "GET", discoveryAPI+"/sightings?match=outside", nil)["items"])
	if len(outside) != 1 || outside[0]["fingerprint"] != pki.Fingerprint(other) {
		t.Fatalf("outside filter included a held certificate or omitted the candidate: %v", outside)
	}
	first := ctWatch(src, "example.test")
	first["expectedIssuers"] = []string{"CN=Expected parent issuer"}
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+watch, first)
	second := ctWatch(src, "lab.example.test")
	second["expectedIssuers"] = []string{"CN=Expected child issuer"}
	c.must(201, "POST", discoveryAPI+"/ct-watches", second)
	summary := c.must(200, "GET", discoveryAPI+"/summary", nil)
	counts := summary["byFinding"].(map[string]any)
	if summary["total"] != float64(1) || counts["discovery_expiring"] != float64(1) ||
		counts["discovery_unexpected_issuer"] != float64(1) {
		t.Fatalf("expected one outside sighting per finding across overlapping watches: %v", summary)
	}
	var external []map[string]any
	for _, alert := range objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"]) {
		if alert["condition"] == "discovery_ct_external_certificate" {
			external = append(external, alert)
		}
	}
	if len(external) != 1 || external[0]["objectId"] != watch {
		t.Fatalf("expected only the different issuer to alert: %v", external)
	}
	issuances := objects(external[0]["cause"].(map[string]any)["evidence"].(map[string]any)["issuances"])
	if len(issuances) != 1 || issuances[0]["fingerprint"] != pki.Fingerprint(other) {
		t.Fatalf("issuances from a different issuer: %v", issuances)
	}
}

func TestDiscoveryCTIssuerSerialCollision(t *testing.T) {
	for _, first := range []string{"precertificate", "final"} {
		t.Run(first, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			w.configure(options{noBinding: true})
			now := w.clk.Now()
			newKey := func() crypto.Signer {
				key, err := pki.GenerateKey(pki.ECDSAP256)
				backupOK(t, err)
				return key
			}
			issuerKey, rogueKey, leafKey := newKey(), newKey(), newKey()
			ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Shared CT issuer name"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{1, 2, 3}}
			issuer := signDiscoveryCertificate(t, ca, ca, issuerKey, issuerKey)
			rogue := signDiscoveryCertificate(t, ca, ca, rogueKey, rogueKey)
			tpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "lab.example.test"},
				DNSNames: []string{"lab.example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
			final := signDiscoveryCertificate(t, tpl, issuer, leafKey, issuerKey)
			// A second final with the same TBS still has a distinct signature and fingerprint.
			foreignTwin := signDiscoveryCertificate(t, tpl, rogue, leafKey, rogueKey)
			foreign := signDiscoveryCertificate(t, tpl, rogue, newKey(), rogueKey)
			poison, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagNull})
			backupOK(t, err)
			tpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: poison}}
			prec := signDiscoveryCertificate(t, tpl, issuer, leafKey, issuerKey)
			version := store.Version{ID: store.NewID("ver"), CertificateID: w.certID, OrderID: store.NewID("order"),
				LeafPEM: string(pki.EncodeCertificatesPEM(final)), Fingerprint: pki.Fingerprint(final), Serial: final.SerialNumber.Text(16),
				NotBefore: final.NotBefore, NotAfter: final.NotAfter, Created: now}
			backupOK(t, store.CreateVersion(w.ctx, w.app.DB.SQL(), version))
			firstOwn, nextOwn := prec, final
			if first == "final" {
				firstOwn, nextOwn = final, prec
			}
			certs := []*x509.Certificate{firstOwn, foreign, nextOwn, foreignTwin}
			var page atomic.Value
			page.Store(`[{"id":1},{"id":2}]`)
			base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
				if id, err := strconv.Atoi(r.URL.Query().Get("d")); err == nil {
					_, _ = out.Write(certs[id-1].Raw)
					return
				}
				_, _ = out.Write([]byte(page.Load().(string)))
			})
			c := w.admin()
			src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
			watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
			poll := func(expectedOwn *x509.Certificate, unknown ...*x509.Certificate) string {
				t.Helper()
				job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
				if got := driveCT(w, job); got.State != engine.JobSucceeded {
					t.Fatalf("CT poll: %s (%s)", got.State, got.CauseCode)
				}
				matched := objects(c.must(200, "GET", discoveryAPI+"/sightings?match=matched", nil)["items"])
				outside := objects(c.must(200, "GET", discoveryAPI+"/sightings?match=outside", nil)["items"])
				alerts := objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"])
				if len(matched) != 1 || matched[0]["fingerprint"] != pki.Fingerprint(expectedOwn) ||
					len(outside) != len(unknown) || len(alerts) != 1 || alerts[0]["objectId"] != watch {
					t.Fatalf("CT issuer collision: matched=%v outside=%v alerts=%v", matched, outside, alerts)
				}
				list := objects(alerts[0]["cause"].(map[string]any)["evidence"].(map[string]any)["issuances"])
				for _, cert := range unknown {
					contains := func(row map[string]any) bool { return row["fingerprint"] == pki.Fingerprint(cert) }
					if !slices.ContainsFunc(outside, contains) || !slices.ContainsFunc(list, contains) {
						t.Fatalf("foreign certificate %s missing from sightings or alert: %v", pki.Fingerprint(cert), list)
					}
				}
				return matched[0]["id"].(string)
			}
			ownID := poll(firstOwn, foreign)
			page.Store(`[{"id":2},{"id":3}]`)
			if id := poll(final, foreign); id != ownID {
				t.Fatal("the genuine precertificate and final did not retain their sighting ID")
			}
			page.Store(`[{"id":2},{"id":4}]`)
			if id := poll(final, foreign, foreignTwin); id != ownID {
				t.Fatal("a foreign final replaced the held certificate's sighting")
			}
		})
	}
}

func TestDiscoveryCTLargeWatchFoldsIssuances(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true, noCA: true, noDev: true})
	now := w.clk.Now()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(90), DNSNames: []string{"example.test"},
		NotBefore: now.Add(-72 * time.Hour), NotAfter: now.Add(72 * time.Hour), Subject: pkix.Name{CommonName: "Watch fixture"}}
	final := signDiscoveryCertificate(t, tpl, tpl, key, key)
	poison, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagNull})
	backupOK(t, err)
	tpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: poison}}
	precert := signDiscoveryCertificate(t, tpl, tpl, key, key)
	tpl.ExtraExtensions = nil
	tpl.SerialNumber = big.NewInt(91)
	other := signDiscoveryCertificate(t, tpl, tpl, key, key)
	tpl.SerialNumber, tpl.NotAfter = big.NewInt(92), now.Add(-time.Hour)
	expired := signDiscoveryCertificate(t, tpl, tpl, key, key)
	tpl.SerialNumber, tpl.NotAfter = big.NewInt(93), now.Add(3*time.Hour)
	shortLived := signDiscoveryCertificate(t, tpl, tpl, key, key)
	tpl.SerialNumber, tpl.NotAfter = big.NewInt(94), now.Add(72*time.Hour)
	fresh := signDiscoveryCertificate(t, tpl, tpl, key, key)
	var count atomic.Int32
	var oversized atomic.Bool
	count.Store(1)
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Has("q") {
			if oversized.Load() {
				_, _ = out.Write([]byte(`[{"id":2},{"id":601},{"id":602,"name_value":"` + strings.Repeat("x", 2<<20) + `"}]`))
				return
			}
			rows := make([]map[string]int, count.Load())
			for i := range rows {
				rows[i] = map[string]int{"id": i + 1}
			}
			_ = json.NewEncoder(out).Encode(rows)
			return
		}
		entry, _ := strconv.Atoi(q.Get("d"))
		cert := expired
		switch entry {
		case 1:
			cert = precert
		case 2:
			cert = final
		case 3:
			cert = other
		case 4:
			cert = shortLived
		case 601:
			cert = fresh
		}
		_, _ = out.Write(cert.Raw)
	})
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
	poll := func() ([]map[string]any, map[string]any) {
		t.Helper()
		job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
		if got := driveCT(w, job); got.State != engine.JobSucceeded {
			t.Fatalf("CT poll: %s (%s)", got.State, got.CauseCode)
		}
		items := objects(c.must(200, "GET", discoveryAPI+"/sightings", nil)["items"])
		alerts := objects(c.must(200, "GET", "/api/v1/alerts", nil)["alerts"])
		if len(alerts) != 1 || alerts[0]["condition"] != "discovery_ct_external_certificate" || alerts[0]["objectId"] != watch {
			t.Fatalf("expected one issuance alert for the watch: %v", alerts)
		}
		return items, alerts[0]
	}
	first, alert := poll()
	if len(first) != 1 || first[0]["fingerprint"] != pki.Fingerprint(precert) {
		t.Fatalf("precertificate sighting: %v", first)
	}
	count.Store(600)
	second, updated := poll()
	if len(second) != 3 || !slices.ContainsFunc(second, func(row map[string]any) bool {
		return row["id"] == first[0]["id"] && row["fingerprint"] == pki.Fingerprint(final)
	}) || updated["id"] != alert["id"] {
		t.Fatalf("expected two unexpired issuances, stable sighting and alert IDs: %v", second)
	}
	evidence := updated["cause"].(map[string]any)["evidence"].(map[string]any)
	if evidence["count"] != float64(3) || len(objects(evidence["issuances"])) != 3 {
		t.Fatalf("watch aggregate: %v", evidence)
	}
	oversized.Store(true)
	w.clk.Advance(4 * time.Hour)
	c = w.admin()
	_, truncated := poll()
	watches := objects(c.must(200, "GET", discoveryAPI+"/ct-watches", nil)["items"])
	if len(watches) != 1 || watches[0]["lastPollPartial"] != true ||
		watches[0]["lastRunState"] != "succeeded" || truncated["id"] != alert["id"] {
		t.Fatal("a response over the byte limit must report partial results and keep the watch alert")
	}
	evidence = truncated["cause"].(map[string]any)["evidence"].(map[string]any)
	issuances := objects(evidence["issuances"])
	want := []string{pki.Fingerprint(final), pki.Fingerprint(other), pki.Fingerprint(fresh)}
	for _, row := range issuances {
		if !slices.Contains(want, row["fingerprint"].(string)) {
			t.Fatalf("partial poll retained an expired issuance: %v", issuances)
		}
	}
	if evidence["partial"] != true || evidence["count"] != float64(3) || len(issuances) != len(want) {
		t.Fatalf("partial poll failed to merge prior unexpired evidence: %v", evidence)
	}
}

func TestDiscoveryCTCombinedSearchKeepsNewestEntries(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	now := w.clk.Now()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.test"},
		Subject: pkix.Name{CommonName: "Search cap fixture"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(time.Hour)}
	old := signDiscoveryCertificate(t, tpl, tpl, key, key)
	tpl.SerialNumber = big.NewInt(2)
	newest := signDiscoveryCertificate(t, tpl, tpl, key, key)
	tpl.SerialNumber, tpl.NotAfter = big.NewInt(3), now.Add(-time.Hour)
	expired := signDiscoveryCertificate(t, tpl, tpl, key, key)
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("q") {
		case "example.test":
			ids := make([]map[string]int, 2048)
			for i := range ids {
				ids[i] = map[string]int{"id": i + 1}
			}
			_ = json.NewEncoder(out).Encode(ids)
		case "%.example.test":
			_, _ = out.Write([]byte(`[{"id":2050},{"id":2048},{"id":2049}]`))
		default:
			out.WriteHeader(http.StatusBadRequest)
		}
	})
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	// The CT cache lets the test exercise the actual combined limit without
	// making thousands of paced downloads.
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `WITH RECURSIVE seq(id) AS (
		VALUES(1) UNION ALL SELECT id+1 FROM seq WHERE id<2050
	) INSERT INTO discovery_ct_entries(source_id,source_revision,entry_id,certificate)
	SELECT ?,1,id,CASE WHEN id IN (1,2) THEN ? WHEN id=2050 THEN ? ELSE ? END FROM seq`,
		src, old.Raw, newest.Raw, expired.Raw)
	backupOK(t, err)
	watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
	job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
	if got := driveCT(w, job); got.State != engine.JobSucceeded {
		t.Fatalf("CT poll: %s (%s)", got.State, got.CauseCode)
	}
	items := objects(c.must(200, "GET", discoveryAPI+"/sightings", nil)["items"])
	watches := objects(c.must(200, "GET", discoveryAPI+"/ct-watches", nil)["items"])
	if len(items) != 1 || items[0]["fingerprint"] != pki.Fingerprint(newest) || watches[0]["lastPollPartial"] != true {
		t.Fatalf("the capped poll must keep entry 2050 and drop entries 1 and 2: %v", items)
	}
}

func TestDiscoveryCTPartialRetainsOnlyCurrentUnknownIssuances(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	now := w.clk.Now()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.test"},
		Subject: pkix.Name{CommonName: "Alert scope fixture"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	heldLater := signDiscoveryCertificate(t, tpl, tpl, key, key)
	tpl.SerialNumber = big.NewInt(2)
	other := signDiscoveryCertificate(t, tpl, tpl, key, key)
	var mode atomic.Int32
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("d") {
		case "1":
			_, _ = out.Write(heldLater.Raw)
		case "2":
			_, _ = out.Write(other.Raw)
		default:
			switch mode.Load() {
			case 1:
				_, _ = out.Write([]byte(`[{"id":3,"name_value":"` + strings.Repeat("x", 2<<20) + `"}]`))
			case 2:
				_, _ = out.Write([]byte("[]"))
			default:
				_, _ = out.Write([]byte(`[{"id":1},{"id":2}]`))
			}
		}
	})
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	second := ctProfile(base, roots)
	second["name"] = "Second local CT source"
	src2 := c.must(201, "POST", discoveryAPI+"/ct-sources", second)["id"].(string)
	watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
	poll := func(expected ...*x509.Certificate) {
		t.Helper()
		job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
		if got := driveCT(w, job); got.State != engine.JobSucceeded {
			t.Fatalf("CT poll: %s (%s)", got.State, got.CauseCode)
		}
		alerts := objects(c.must(200, "GET", "/api/v1/alerts?state=open", nil)["alerts"])
		if len(expected) == 0 && len(alerts) == 0 {
			return
		}
		if len(alerts) != 1 || alerts[0]["objectId"] != watch {
			t.Fatalf("expected the current watch's alert: %v", alerts)
		}
		list := objects(alerts[0]["cause"].(map[string]any)["evidence"].(map[string]any)["issuances"])
		if len(list) != len(expected) {
			t.Fatalf("stale or missing unknown issuance evidence: %v", list)
		}
		for _, cert := range expected {
			if !slices.ContainsFunc(list, func(row map[string]any) bool { return row["fingerprint"] == pki.Fingerprint(cert) }) {
				t.Fatalf("missing issuance %s in %v", pki.Fingerprint(cert), list)
			}
		}
	}
	poll(heldLater, other)
	backupOK(t, store.CreateVersion(w.ctx, w.app.DB.SQL(), store.Version{
		ID: store.NewID("ver"), CertificateID: w.certID, OrderID: store.NewID("order"),
		LeafPEM: string(pki.EncodeCertificatesPEM(heldLater)), Fingerprint: pki.Fingerprint(heldLater), Serial: heldLater.SerialNumber.Text(16),
		NotBefore: heldLater.NotBefore, NotAfter: heldLater.NotAfter, Created: now,
	}))
	mode.Store(1)
	poll(other)
	mode.Store(2)
	poll()
	mode.Store(1)
	poll() // A closed alert must not be reopened from its old evidence.

	mode.Store(0)
	poll(other)
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+watch, ctWatch(src2, "example.test"))
	mode.Store(1)
	poll() // The previous source's sightings are out of scope.

	mode.Store(0)
	poll(other)
	c.must(200, "PUT", discoveryAPI+"/ct-watches/"+watch, ctWatch(src2, "child.example.test"))
	mode.Store(1)
	poll() // The previous domain's sightings are out of scope.
}

func TestDiscoveryCTRefusesRedirects(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var redirected atomic.Int32
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			redirected.Add(1)
			_, _ = out.Write([]byte("[]"))
			return
		}
		http.Redirect(out, r, "/other", http.StatusFound)
	})
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
	job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
	got := driveCT(w, job)
	if got.State != engine.JobFailed || got.CauseCode != "discovery_ct_redirect" || redirected.Load() != 0 {
		t.Fatalf("redirect refusal: %+v, %d redirected calls", got, redirected.Load())
	}
}

func TestDiscoveryCTRecoversInterruptedRequest(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var apex, subdomains atomic.Int32
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "example.test" {
			apex.Add(1)
		} else if subdomains.Add(1) == 1 {
			<-r.Context().Done()
			return
		}
		_, _ = out.Write([]byte("[]"))
	})
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
	job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
	paced := drivePacedDiscovery(w, job)
	if paced.State != engine.JobQueued || apex.Load() != 1 || subdomains.Load() != 0 {
		t.Fatalf("the poll did not yield between requests: %+v", paced)
	}
	w.clk.Set(paced.NextRun)
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	w.app.Engine.Concurrency = 2
	if n, err := w.app.Engine.Tick(ctx); err != nil || n != 1 {
		t.Fatalf("start poll: %d %v", n, err)
	}
	awaitDiscovery(t, "the second CT request in progress", func() bool {
		if w.clk.Waiters() != 0 {
			w.clk.Advance(time.Second)
		}
		return subdomains.Load() == 1
	})
	cancel()
	w.app.Engine.Wait()
	w.close()
	w.open()
	got := driveCT(w, job)
	if got.State != engine.JobSucceeded || apex.Load() != 1 || subdomains.Load() != 2 {
		t.Fatalf("recover CT poll: %+v, apex=%d subdomains=%d", got, apex.Load(), subdomains.Load())
	}
	rows, err := w.app.DB.SQL().QueryContext(w.ctx, `SELECT outcome FROM discovery_ct_calls WHERE job_id=? ORDER BY id`, job)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var outcomes []string
	for rows.Next() {
		var outcome string
		if err := rows.Scan(&outcome); err != nil {
			t.Fatal(err)
		}
		outcomes = append(outcomes, outcome)
	}
	if err := rows.Err(); err != nil || !slices.Equal(outcomes, []string{"succeeded", "unknown", "succeeded"}) {
		t.Fatalf("CT request outcomes %v: %v", outcomes, err)
	}
}

func TestDiscoveryCTScheduledRateLimit(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	var hits atomic.Int32
	base, roots := discoveryCTServer(w, func(out http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			out.Header().Set("Retry-After", "120")
			out.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = out.Write([]byte("[]"))
	})
	c := w.admin()
	src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
	watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	jobs, err := w.app.Engine.Active(w.ctx)
	if err != nil || len(jobs) != 1 || jobs[0].SubjectID != watch {
		t.Fatalf("scheduled poll: %v %v", jobs, err)
	}
	job := jobs[0].ID
	got := driveCT(w, job)
	if got.State != engine.JobQueued || got.NextRun.Sub(w.clk.Now().Truncate(time.Millisecond)) < 2*time.Minute || hits.Load() != 1 {
		t.Fatalf("CT 429 result: %+v, %d calls", got, hits.Load())
	}
	w.clk.Set(got.NextRun.Add(-time.Millisecond))
	if n, err := w.app.Engine.Tick(w.ctx); err != nil || n != 0 {
		t.Fatalf("CT retried before Retry-After: %d %v", n, err)
	}
	w.clk.Set(got.NextRun)
	if next := driveCT(w, job); next.State != engine.JobSucceeded || hits.Load() != 3 {
		t.Fatalf("CT did not recover from rate limit: %+v, %d calls", next, hits.Load())
	}
}

func TestDiscoveryCTSourceTrustRefusals(t *testing.T) {
	for _, mode := range []string{"forbidden address", "untrusted TLS", "default TLS roots"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: mode != "forbidden address"})
			var hits atomic.Int32
			base, roots := discoveryCTServer(w, func(out http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				_, _ = out.Write([]byte("[]"))
			})
			if mode == "untrusted TLS" {
				other := discoveryCertificate(t, w.clk.Now())
				roots = string(pki.EncodeCertificatesPEM(other.Leaf))
			}
			if mode == "default TLS roots" {
				roots = ""
			}
			c := w.admin()
			src := c.must(201, "POST", discoveryAPI+"/ct-sources", ctProfile(base, roots))["id"].(string)
			expected := "discovery_ct_source_refused"
			for _, row := range objects(c.must(200, "GET", discoveryAPI+"/sources", nil)["items"]) {
				if row["id"] == src && row["tlsRootStatus"] == "missing" {
					expected = "discovery_ct_roots_missing"
				}
			}
			watch := c.must(201, "POST", discoveryAPI+"/ct-watches", ctWatch(src, "example.test"))["id"].(string)
			job := c.must(202, "POST", discoveryAPI+"/ct-watches/"+watch+"/poll", nil)["id"].(string)
			got := driveCT(w, job)
			if got.State != engine.JobFailed || got.CauseCode != expected || hits.Load() != 0 {
				t.Fatalf("source refusal: %+v, %d HTTP hits", got, hits.Load())
			}
		})
	}
}
