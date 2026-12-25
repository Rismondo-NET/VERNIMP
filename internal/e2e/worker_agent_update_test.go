package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

func installAgentReleaseFixture(t *testing.T, w *world) ([]byte, string) {
	t.Helper()
	binary := []byte("agent test artifact")
	return binary, selectAgentReleaseFixture(t, w, "1.2.3", binary)
}

func selectAgentReleaseFixture(t *testing.T, w *world, version string, binary []byte) string {
	t.Helper()
	base := t.TempDir()
	release := filepath.Join(base, version)
	hash := fmt.Sprintf("%x", sha256.Sum256(binary))
	backupOK(t, os.Mkdir(release, 0o755))
	backupOK(t, os.WriteFile(filepath.Join(release, agentrelease.Binary), binary, 0o644))
	manifest := fmt.Sprintf(`{"version":%q,"agent_version":%q,"files":{"vernimp-agent.exe":%q}}`, version, version, hash)
	backupOK(t, os.WriteFile(filepath.Join(release, "release-manifest.json"), []byte(manifest), 0o644))
	w.app.API.Service.Workers.AgentReleases = agentrelease.Catalog{Directory: base, Current: version}
	return hash
}

// A fleet updates over a slow line: the server sends the program from its file
// and holds no copy for each host, nor a connection for one that stalls.
// shortDeadline checks the write deadline a handler sets and makes it one second.
type shortDeadline struct {
	http.ResponseWriter
	t    *testing.T
	want time.Time
}

func (d shortDeadline) SetWriteDeadline(at time.Time) error {
	if !at.Equal(d.want) {
		d.t.Errorf("write deadline %s, want %s", at, d.want)
	}
	return http.NewResponseController(d.ResponseWriter).SetWriteDeadline(clock.Real().Now().Add(time.Second))
}

func TestWorkerAgentDownloadsStayOutOfMemory(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, loopback: true, workers: true, noDev: true})
	s := workerServer(t, w)
	d := pendingWorker(t, w, s, "slow-update.lab.test", "lab")
	activateWorker(t, w, d)
	admin := w.admin()
	admin.must(204, "POST", "/api/v1/hosts/automatic-agent-updates", map[string]bool{"enabled": true})
	admin.must(204, "POST", "/api/v1/hosts/"+d.ID+"/agent-update-policy", map[string]string{"policy": "automatic"})
	const hosts, size = 25, 8 << 20
	hash := selectAgentReleaseFixture(t, w, "1.2.3", bytes.Repeat([]byte("vernimp!"), size/8))

	// Every download has a connection of its own.
	clientFor := func(http2 bool) *http.Client {
		return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: http2, TLSClientConfig: &tls.Config{
			RootCAs: d.Roots, Certificates: []tls.Certificate{d.Peer}, Time: w.clk.Now, MinVersion: tls.VersionTLS12}}}
	}
	client := clientFor(false)
	send := func(server, method, path, body, lease string) *http.Response {
		t.Helper()
		r, err := http.NewRequestWithContext(w.ctx, method, server+workerPrefix+path, strings.NewReader(body))
		backupOK(t, err)
		r.Header.Set("Vernimp-Worker-Version", "1")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Vernimp-Agent-Update", "1")
		} else {
			r.Header.Set("Vernimp-Agent-Lease", lease)
		}
		out, err := client.Do(r)
		backupOK(t, err)
		return out
	}
	var job struct{ ID, Lease string }
	poll := func() int {
		t.Helper()
		offer := send(s.URL, http.MethodPost, "poll", `{"agent_version":"1.2.2"}`, "")
		defer offer.Body.Close()
		job.ID, job.Lease = "", ""
		if offer.StatusCode == http.StatusOK {
			backupOK(t, json.NewDecoder(offer.Body).Decode(&job))
		}
		return offer.StatusCode
	}
	state := func() (state, code string) {
		t.Helper()
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT state,cause_code FROM worker_agent_updates WHERE id=?`, job.ID).Scan(&state, &code))
		return
	}
	download := func(server string, status int) *http.Response {
		t.Helper()
		out := send(server, http.MethodGet, "agent/1.2.3", "", job.Lease)
		wantWorkerStatus(t, status, out.StatusCode, nil)
		return out
	}

	// The download has five minutes, not the listener's limit for every answer
	// (internal/app/worker.go). Here one second counts and not the minute.
	ended := make(chan struct{}, 2)
	limited := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.app.API.WorkerHandler().ServeHTTP(shortDeadline{rw, t, w.clk.Now().Add(5 * time.Minute)}, r)
		ended <- struct{}{}
	}))
	limited.TLS, limited.Config.WriteTimeout, limited.EnableHTTP2 = s.TLS.Clone(), time.Minute, true
	limited.TLS.NextProtos = nil // s speaks HTTP/1.1 only
	limited.StartTLS()
	defer limited.Close()
	wait, cancel := clock.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	for _, http2 := range []bool{false, true} {
		client = clientFor(false)
		if status := poll(); status != http.StatusOK {
			t.Fatalf("the update is not offered: %d", status)
		}
		client = clientFor(http2)
		stalled := download(limited.URL, http.StatusOK)
		defer stalled.Body.Close()
		select {
		case <-ended:
		case <-wait.Done():
			t.Fatalf("a stalled download goes on for ever over %s", stalled.Proto)
		}
		if stalled.ProtoAtLeast(2, 0) != http2 {
			t.Fatal(stalled.Proto)
		}
		if n, err := io.Copy(io.Discard, stalled.Body); err == nil {
			t.Fatalf("%s: a download that was cut off looks complete after %d bytes", stalled.Proto, n)
		}
		if state, code := state(); state != "cancelled" || code != "agent_update_download_refused" {
			t.Errorf("%s: a download that was cut off is %s %s", stalled.Proto, state, code)
		}
		w.clk.Advance(20 * time.Minute) // the wait before the next offer
	}
	client = clientFor(false)
	if status := poll(); status != http.StatusOK {
		t.Fatalf("the update is not offered again: %d", status)
	}

	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	var open []*http.Response
	for range hosts { // the first bytes have arrived, the rest waits
		open = append(open, download(s.URL, http.StatusOK))
	}
	during := heap()
	t.Logf("%d open downloads of %d MiB: %.1f MiB more on the heap", hosts, size>>20, (float64(during)-float64(before))/(1<<20))
	if during > before+2*size {
		t.Errorf("%d open downloads hold %d MiB", hosts, (during-before)>>20)
	}
	for i, out := range open {
		if i > 0 { // one host shows that the bytes are right
			backupOK(t, out.Body.Close())
			continue
		}
		sum := sha256.New()
		n, err := io.Copy(sum, out.Body)
		backupOK(t, err)
		backupOK(t, out.Body.Close())
		if n != size || out.ContentLength != size || fmt.Sprintf("%x", sum.Sum(nil)) != hash {
			t.Fatalf("%d of %d bytes, or not the installed ones", n, out.ContentLength)
		}
	}

	if state, _ := state(); state != "downloaded" {
		t.Fatalf("a whole download is %s", state)
	}

	// Changed on the disk, with the same length.
	changed := filepath.Join(w.app.API.Service.Workers.AgentReleases.Directory, "1.2.3", agentrelease.Binary)
	backupOK(t, os.WriteFile(changed, make([]byte, size), 0o644))
	refused := download(s.URL, http.StatusServiceUnavailable)
	raw, err := io.ReadAll(refused.Body)
	backupOK(t, err)
	backupOK(t, refused.Body.Close())
	if len(raw) > 200 || refused.Header.Get("Vernimp-Agent-SHA256") != "" {
		t.Fatalf("a refusal of %d bytes", len(raw))
	}
}

func TestWorkerAgentApprovalRefusesStanding(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true, workers: true, noDev: true})
	d := pendingWorker(t, w, workerServer(t, w), "standing-update.example.test", "production")
	response := w.admin().must(400, "POST", "/api/v1/approvals", map[string]any{
		"kind": "standing", "action": approval.ActionAgentUpdate, "scopeHash": strings.Repeat("0", 64),
		"objects": []map[string]string{{"type": "worker_host", "id": d.ID}}, "password": adminPassword,
	})
	if !strings.Contains(fmt.Sprint(response), "single-use") {
		t.Fatalf("standing refusal does not explain the allowed approval kind: %v", response)
	}
}

func TestWorkerAgentUpdateRefusesAChangedApprovedRelease(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true, workers: true, noDev: true})
	d := pendingWorker(t, w, workerServer(t, w), "changed-agent.example.test", "production")
	admin := w.admin()
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	activateWorker(t, w, d)
	admin.must(204, "POST", "/api/v1/hosts/"+d.ID+"/agent-update-policy", map[string]string{"policy": "manual"})
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE worker_hosts SET agent_version='1.2.2',agent_update_supported=1 WHERE id=?`, d.ID)
	backupOK(t, err)
	_, oldHash := installAgentReleaseFixture(t, w)
	approved := w.singleUse(admin, approval.ActionAgentUpdate, [2]string{"worker_host", d.ID},
		[2]string{"agent_release", "1.2.3 sha256:" + oldHash})
	approvedID := approved["id"].(string)
	host := "/api/v1/hosts/" + d.ID
	for _, current := range []string{"1.2.4", "1.2.3"} {
		newHash := selectAgentReleaseFixture(t, w, current, []byte("different installed binary"))
		// A request for either the previously approved release or the new
		// version must not apply the old approval to different bytes.
		for _, request := range []map[string]string{{"version": "1.2.3", "sha256": oldHash}, {"version": current}} {
			response := admin.must(409, "POST", host+"/agent-update", request)
			if !strings.Contains(fmt.Sprint(response), "new approval") {
				t.Fatalf("refusal has no next step: %v", response)
			}
			latest := admin.must(200, "GET", host, nil)["agent_updates"].(map[string]any)["latest"].(map[string]any)
			w.expect(latest, "state", "cancelled")
			w.expect(latest, "version", "1.2.3")
			w.expect(latest["cause"].(map[string]any), "code", "agent_update_release_changed")
			var state, code, digest string
			backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT a.state,json_extract(l.detail,'$.cause_code'),json_extract(l.detail,'$.current_sha256')
				FROM approvals a JOIN audit_log l ON json_extract(l.detail,'$.update')=? WHERE a.id=? AND l.action='worker.agent_update_cancelled'`, latest["id"], approvedID).Scan(&state, &code, &digest))
			if state != "active" || code != "agent_update_release_changed" || digest != newHash {
				t.Fatalf("stale approval or audit detail: %q %q %q", state, code, digest)
			}
		}
	}
}

func TestWorkerAgentUpdateUsesSeparateProductionApprovalsAndReadback(t *testing.T) {
	w := newWorldWith(t, worldOptions{
		labNetworks: []string{"127.0.0.1/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true, workers: true, noDev: true,
	})
	s := workerServer(t, w)
	d := pendingWorker(t, w, s, "update.example.test", "production")
	admin := w.admin()
	w.singleUse(admin, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	activateWorker(t, w, d)
	other := pendingWorker(t, w, s, "other-update.lab.test", "lab")
	activateWorker(t, w, other)

	binary, hash := installAgentReleaseFixture(t, w)

	clientFor := func(peer *workerdouble.Double, authenticated bool) *http.Client {
		cfg := &tls.Config{RootCAs: peer.Roots, Time: w.clk.Now, MinVersion: tls.VersionTLS12}
		if authenticated {
			cfg.Certificates = []tls.Certificate{peer.Peer}
		}
		dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(peer.Source)}}
		tr := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: cfg}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr}
	}
	client := clientFor(d, true)
	request := func(client *http.Client, method, path, body string, headers map[string]string, status int) (http.Header, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(w.ctx, method, s.URL+workerPrefix+path, strings.NewReader(body))
		backupOK(t, err)
		r.Header.Set("Vernimp-Worker-Version", "1")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		out, err := client.Do(r)
		backupOK(t, err)
		defer out.Body.Close()
		wantWorkerStatus(t, status, out.StatusCode, nil)
		raw, err := io.ReadAll(out.Body)
		backupOK(t, err)
		return out.Header, raw
	}
	poll := func(version string, add map[string]string, status int) (http.Header, []byte) {
		t.Helper()
		headers := map[string]string{"Vernimp-Agent-Update": "1"}
		for k, v := range add {
			headers[k] = v
		}
		h, raw := request(client, http.MethodPost, "poll", fmt.Sprintf(`{"agent_version":%q}`, version), headers, status)
		if h.Get("Vernimp-Worker-Mode") != "inspect" {
			t.Fatalf("update changed certificate mode: %v", h)
		}
		return h, raw
	}
	lease := func() (string, string) {
		t.Helper()
		header, raw := poll("1.2.2", nil, http.StatusOK)
		if header.Get("Vernimp-Agent-Rollback-Override") != hash {
			t.Fatal("single-use approval did not authorize the exact rollback digest")
		}
		var v struct {
			ID        string
			Lease     string
			Operation struct {
				Kind string
			}
		}
		backupOK(t, json.Unmarshal(raw, &v))
		if v.Operation.Kind != "agent_update" || v.ID == "" || v.Lease == "" {
			t.Fatalf("wrong update lease: %s", raw)
		}
		return v.ID, v.Lease
	}
	host := "/api/v1/hosts/" + d.ID
	q := map[string]string{"version": "1.2.3"}
	const rolloutSettings = "/api/v1/settings/production-agent-updates"
	policy := w.user("viewer").must(200, "GET", rolloutSettings, nil)
	w.expect(policy, "default", "automatic")
	change := map[string]any{"default": "automatic", "parallel_limit": 2}
	w.user("viewer").must(403, "POST", rolloutSettings, change)
	admin.must(204, "POST", rolloutSettings, change)
	w.expect(admin.must(200, "GET", rolloutSettings, nil), "parallel_limit", float64(2))
	w.expect(admin.must(200, "GET", host, nil), "agent_update_policy_source", "default")
	admin.must(400, "POST", host+"/agent-update-policy", map[string]string{"policy": "disabled"})
	admin.must(204, "POST", host+"/agent-update-policy", map[string]string{"policy": "manual"})
	hostWithOverride := admin.must(200, "GET", host, nil)
	w.expect(hostWithOverride, "agent_update_policy_source", "override")
	w.expect(hostWithOverride["agent_updates"].(map[string]any), "production_default", "automatic")
	h, _ := poll("1.2.2", nil, http.StatusNoContent)
	if h.Get("Vernimp-Agent-Update-Policy") != "manual" {
		t.Fatal("the worker did not receive its manual override")
	}
	admin.must(403, "POST", host+"/agent-update", q)
	poll("1.2.2", nil, http.StatusNoContent) // fleet setting defaults off
	admin.must(204, "POST", "/api/v1/hosts/automatic-agent-updates", map[string]bool{"enabled": true})
	poll("1.2.2", nil, http.StatusNoContent)
	admin.must(204, "POST", "/api/v1/hosts/automatic-agent-updates", map[string]bool{"enabled": false})
	need := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]string{
		"action": approval.ActionAgentUpdate, "workerHostId": d.ID, "agentVersion": "1.2.3", "agentSha256": hash,
	})
	w.expect(need, "required", "single_use")
	refs := objects(need["named"])
	if len(refs) != 2 || refs[0]["type"] != "agent_release" || refs[0]["id"] != "1.2.3 sha256:"+hash ||
		refs[1]["type"] != "worker_host" || refs[1]["id"] != d.ID {
		t.Fatalf("approval preview must name the host and exact executable: %v", refs)
	}
	admin.must(400, "POST", "/api/v1/approvals", map[string]any{
		"kind": "single_use", "action": approval.ActionAgentUpdate, "objects": []map[string]string{{"type": "worker_host", "id": d.ID}},
		"password": adminPassword,
	})
	admin.must(201, "POST", "/api/v1/approvals", map[string]any{
		"kind": "single_use", "action": approval.ActionAgentUpdate, "objects": refs, "password": adminPassword,
	})
	admin.must(202, "POST", host+"/agent-update", q)
	id, token := lease()
	fetch := map[string]string{"Vernimp-Agent-Lease": token}
	request(clientFor(other, true), http.MethodPost, "poll", `{"agent_version":"1.2.2"}`,
		map[string]string{"Vernimp-Agent-Update": "1", "Vernimp-Agent-Rollback-Refused": id}, http.StatusNoContent)
	request(clientFor(d, false), http.MethodGet, "agent/1.2.3", "", fetch, http.StatusUnauthorized)
	request(clientFor(other, true), http.MethodGet, "agent/1.2.3", "", fetch, http.StatusConflict)
	h, got := request(client, http.MethodGet, "agent/1.2.3", "", fetch, http.StatusOK)
	if h.Get("Vernimp-Agent-SHA256") != hash || string(got) != string(binary) {
		t.Fatal("download does not match installed manifest")
	}
	if err := w.app.API.Service.CanInstallUpdate(w.ctx); !errors.Is(err, updates.ErrDelivery) {
		t.Fatalf("platform update could interrupt the agent handoff: %v", err)
	}
	poll("1.2.2", map[string]string{"Vernimp-Agent-Rollback-Refused": id}, http.StatusNoContent)

	w.clk.Advance(16 * time.Minute)
	readback := map[string]string{"Vernimp-Agent-Update-ID": id}
	h, _ = poll("1.2.3", readback, http.StatusNoContent)
	if h.Get("Vernimp-Agent-Update-Ack") != "" {
		t.Fatal("expired trial was acknowledged")
	}
	readback["Vernimp-Agent-Update-Result"] = "rolled_back"
	h, _ = poll("1.2.2", readback, http.StatusNoContent)
	if h.Get("Vernimp-Agent-Update-Ack") != id {
		t.Fatal("rollback was not acknowledged")
	}
	detail := admin.must(200, "GET", host, nil)
	w.expect(detail, "agent_version", "1.2.2")
	w.expect(detail, "agent_update_policy", "manual")
	latest := detail["agent_updates"].(map[string]any)["latest"].(map[string]any)
	w.expect(latest, "state", "rolled_back")
	w.expect(latest, "automatic", false)
	w.expect(latest["cause"].(map[string]any), "code", "agent_update_rolled_back")
	backupOK(t, w.app.API.Service.CanInstallUpdate(w.ctx))
	admin.must(409, "POST", host+"/agent-update", q)
	halted := objects(admin.must(200, "GET", rolloutSettings, nil)["halted"])
	if len(halted) != 1 || halted[0]["version"] != "1.2.3" || halted[0]["sha256"] != hash {
		t.Fatalf("expected the rolled-back release to halt: %v", halted)
	}
	w.user("viewer").must(403, "POST", rolloutSettings+"/clear-halt", map[string]string{"version": "1.2.3", "sha256": hash})
	admin.must(204, "POST", rolloutSettings+"/clear-halt", map[string]string{"version": "1.2.3", "sha256": hash})
	admin.must(403, "POST", host+"/agent-update", q)

	selectAgentReleaseFixture(t, w, "1.2.4", []byte("second candidate"))
	admin.must(204, "POST", host+"/agent-update-policy", map[string]string{"policy": "automatic"})
	_, raw := poll("1.2.2", nil, http.StatusOK)
	var offered struct{ ID string }
	backupOK(t, json.Unmarshal(raw, &offered))
	if offered.ID == "" {
		t.Fatal("automatic offer for the next release is missing")
	}
	refusal := map[string]string{"Vernimp-Agent-Rollback-Refused": offered.ID}
	for range 2 {
		h, _ = poll("1.2.2", refusal, http.StatusNoContent)
		if h.Get("Vernimp-Agent-Update-Ack") != offered.ID {
			t.Fatalf("local rollback refusal was not acknowledged: %v", h)
		}
	}
	latest = admin.must(200, "GET", host, nil)["agent_updates"].(map[string]any)["latest"].(map[string]any)
	w.expect(latest, "state", "cancelled")
	w.expect(latest["cause"].(map[string]any), "code", "update_rollback_digest_refused")
	w.expect(latest["cause"].(map[string]any), "sentence",
		"This version was rolled back on this computer earlier. To retry it, approve a manual single-use update.")
	w.clk.Advance(time.Hour)
	poll("1.2.2", nil, http.StatusNoContent)
}

func TestWorkerAgentOffRefusesApprovalPreviewAndCreation(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, stagingDevices: []string{"127.0.0.3/32"},
		productionDevices: []string{"127.0.0.2/32"}, loopback: true, workers: true, noDev: true})
	s := workerServer(t, w)
	admin := w.admin()
	_, hash := installAgentReleaseFixture(t, w)
	for _, environment := range []string{"lab", "staging", "production"} {
		d := pendingWorker(t, w, s, environment+"-off.test", environment)
		path := "/api/v1/hosts/" + d.ID
		admin.must(204, "POST", path+"/agent-update-policy", map[string]string{"policy": "off"})
		for name, out := range map[string]map[string]any{
			"preview": admin.must(400, "POST", "/api/v1/approvals/preview", map[string]string{
				"action": approval.ActionAgentUpdate, "workerHostId": d.ID, "agentVersion": "1.2.3", "agentSha256": hash,
			}),
			"create": admin.must(400, "POST", "/api/v1/approvals", map[string]any{
				"kind": "single_use", "action": approval.ActionAgentUpdate, "password": adminPassword,
				"objects": []map[string]string{{"type": "worker_host", "id": d.ID}, {"type": "agent_release", "id": "1.2.3 sha256:" + hash}},
			}),
		} {
			if !strings.Contains(fmt.Sprint(out), "updates are off on this computer") {
				t.Fatalf("%s gave no Off explanation: %v", name, out)
			}
		}
		admin.must(204, "POST", path+"/agent-update-policy", map[string]string{"policy": "manual"})
		out := admin.must(200, "POST", "/api/v1/approvals/preview", map[string]string{
			"action": approval.ActionAgentUpdate, "workerHostId": d.ID, "agentVersion": "1.2.3", "agentSha256": hash,
		})
		w.expect(out, "required", "single_use")
	}
}
