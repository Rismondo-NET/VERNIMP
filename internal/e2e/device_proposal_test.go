package e2e_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestDeviceProposalBoundToAuthenticatedInventory(t *testing.T) {
	w, s := deviceWorld(t)
	admin := w.admin()
	changeOption(admin, "windowsDestinations", true, 200)
	d := activeDevice(t, w, s, "web.lab.test")
	other := activeDevice(t, w, s, "other.lab.test")
	leaf := discoveryCertificate(t, w.clk.Now())
	fp := pki.Fingerprint(leaf.Leaf)
	const place = "Site A *:443:web.lab.test"
	const header = "Vernimp-Request-Inventory"
	tag := strings.Repeat("a", 32)
	exchange := func(host *workerdouble.Double, action string, body any, tag string, want int) string {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(w.ctx, "POST", s.URL+workerPrefix+action, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Vernimp-Worker-Version", workerchan.Version)
		if tag != "" {
			req.Header.Set("Vernimp-Request-Tags", tag)
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: host.Roots, Time: w.clk.Now, Certificates: []tls.Certificate{host.Peer}, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		wantWorkerStatus(t, want, resp.StatusCode, nil)
		return resp.Header.Get(header)
	}
	scope := func(host *workerdouble.Double) string {
		return exchange(host, "poll", map[string]string{"agent_version": "1.0.0-test"}, "", 204)
	}
	inspect := func(host *workerdouble.Double) string {
		host.PayloadVersion = "1.1.31"
		host.Seed(adapters.Binding{Kind: "iis"}, leaf)
		host.Discovery = &workerchan.Discovery{Coverage: map[string]string{
			"personal_store": "read", "iis": "read", "http_sys": "read", "rdgw": "absent", "rdp_listener": "absent",
			"winrm_https": "unavailable", "ldaps": "absent", "sstp": "unavailable", "rds_role": "unsupported",
		}, Uses: []workerchan.CertificateUse{{Provider: "iis", Place: place, Fingerprint: fp}, {Provider: "iis", Place: "Site B *:8443:web.lab.test", Fingerprint: fp}}}
		wd := &workerDelivery{world: w, worker: host, listener: s}
		job := admin.must(202, "POST", "/api/v1/hosts/"+host.ID+"/inspect", nil)["jobId"].(string)
		wd.run(func() bool {
			j, err := w.app.Engine.Job(w.ctx, job)
			backupOK(t, err)
			return j.State == engine.JobSucceeded
		})
		v := scope(host)
		if !requesttrack.Digest(v) {
			t.Fatal("missing inspection scope")
		}
		return v
	}
	if scope(d) != "" {
		t.Fatal("advertised a missing inventory")
	}
	first := inspect(d)
	foreign := inspect(other)
	if foreign == first {
		t.Fatal("shared scope")
	}
	post := func(host *workerdouble.Double, tag string, proposal any, want int) {
		t.Helper()
		body := map[string]any{"destination": "iis"}
		if proposal != nil {
			body["proposal"] = proposal
		}
		exchange(host, "certificate-requests", body, tag, want)
	}
	proposal := requesttrack.Proposal{Purpose: "renewal", Selection: requesttrack.Selection(first, "iis", fp, place)}
	post(other, tag, proposal, 409)
	post(d, "", proposal, 400)
	post(d, tag, requesttrack.Proposal{Purpose: "issue", Selection: proposal.Selection}, 400)
	post(d, tag, map[string]string{"purpose": "renewal", "selection": proposal.Selection, "note": "extra"}, 400)
	post(d, tag, requesttrack.Proposal{Purpose: "renewal", Selection: requesttrack.Selection(first, "iis", fp, "other")}, 409)
	post(d, tag, requesttrack.Proposal{Purpose: "renewal", Selection: requesttrack.Selection(first, "iis", strings.Repeat("c", 64), place)}, 409)
	changeOption(admin, "windowsDestinations", false, 200)
	if scope(d) != "" {
		t.Fatal("disabled scope")
	}
	post(d, tag, proposal, 409)
	changeOption(admin, "windowsDestinations", true, 200)
	wantNoPending(t, w)
	post(d, tag, proposal, 202)
	post(d, tag, proposal, 202)
	post(d, tag, nil, 400)
	post(d, tag, requesttrack.Proposal{Purpose: "adoption", Selection: proposal.Selection}, 400)
	post(d, "", nil, 409)
	id := onlyPending(t, w, d, "iis")
	check := func(purpose, state string) {
		t.Helper()
		items := pendingDeviceRequests(t, w)
		if len(items) != 1 {
			t.Fatal("missing pending request")
		}
		p, ok := items[0]["proposal"].(map[string]any)
		if !ok || p["purpose"] != purpose || p["inventory"] != state || p["place"] != place || p["fingerprint"] != fp || p["observedAt"] == nil || len(p) != 5 {
			t.Fatalf("incorrect proposal: %v", p)
		}
	}
	check("renewal", "latest")
	if w.count("SELECT COUNT(*) FROM audit_log WHERE action='device_request.submitted' AND object_id=?", id) != 1 {
		t.Fatal("duplicate intent")
	}
	if status, _ := w.user("viewer").do("GET", deviceRequestsPath, nil, nil); status != 403 {
		t.Fatal("viewer read a proposal")
	}
	second := inspect(d)
	check("renewal", "outdated")
	jobs, versions := w.jobCount(), w.versionCount()
	if decide(w, admin, id, "approve") != 204 || jobs != w.jobCount() || versions != w.versionCount() {
		t.Fatal("decision caused work")
	}
	post(d, tag, proposal, 202)
	wantNoPending(t, w)
	tag = strings.Repeat("b", 32)
	post(d, tag, proposal, 409)
	proposal = requesttrack.Proposal{Purpose: "adoption", Selection: requesttrack.Selection(second, "iis", fp, place)}
	post(d, tag, proposal, 202)
	check("adoption", "latest")
	id = onlyPending(t, w, d, "iis")
	w.clk.Advance(24*time.Hour + time.Second)
	check("adoption", "outdated")
	if decide(w, w.admin(), id, "decline") != 204 {
		t.Fatal("cannot close proposal")
	}
	if scope(d) != "" {
		t.Fatal("offered stale inventory")
	}
	post(d, strings.Repeat("c", 32), proposal, 409)
	post(d, "", nil, 202)
	if _, ok := pendingDeviceRequests(t, w)[0]["proposal"]; ok {
		t.Fatal("legacy request inherited proposal")
	}
}
