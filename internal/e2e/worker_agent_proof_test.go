package e2e_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentproof"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/updates"
)

// signedAgentReleaseFixture installs release 1.2.3 with its Windows agent and,
// when signed, the detached signature root writes beside the release. The
// publisher key is generated for this test only.
func signedAgentReleaseFixture(t *testing.T, w *world, binary []byte, signed bool) (string, updates.Trust) {
	t.Helper()
	const version, commit = "1.2.3", "0123456789abcdef0123456789abcdef01234567"
	base := t.TempDir()
	release := filepath.Join(base, version)
	hash := fmt.Sprintf("%x", sha256.Sum256(binary))
	backupOK(t, os.Mkdir(release, 0o755))
	backupOK(t, os.WriteFile(filepath.Join(release, agentrelease.Binary), binary, 0o644))
	manifest := fmt.Appendf(nil, `{"schema":1,"version":%q,"agent_version":%q,"commit":%q,"files":{"vernimp-agent.exe":%q}}`, version, version, commit, hash)
	backupOK(t, os.WriteFile(filepath.Join(release, "release-manifest.json"), manifest, 0o644))
	w.app.API.Service.Workers.AgentReleases = agentrelease.Catalog{Directory: base, Current: version}
	public, private, err := ed25519.GenerateKey(nil)
	backupOK(t, err)
	recovery, _, err := ed25519.GenerateKey(nil)
	backupOK(t, err)
	pins, err := json.Marshal(updates.Pins{Schema: 1, Publisher: hex.EncodeToString(public), Recovery: hex.EncodeToString(recovery)})
	backupOK(t, err)
	trust, err := updates.TrustFromRecords(pins, nil)
	backupOK(t, err)
	if signed {
		manifestSum := sha256.Sum256(manifest)
		sig, err := updates.SignRelease(updates.ReleaseIdentity{Version: version, Commit: commit, Archive: strings.Repeat("b", 64), Size: 4096},
			hex.EncodeToString(manifestSum[:]), private, nil)
		backupOK(t, err)
		raw, err := json.Marshal(sig)
		backupOK(t, err)
		backupOK(t, os.WriteFile(filepath.Join(base, agentrelease.SignatureFile(version)), append(raw, '\n'), 0o644))
	}
	return hash, trust
}

func TestWorkerAgentProofIsRelayedBeforeDownloadOrCancelsAnUnsignedRelease(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.1/32"}, loopback: true, workers: true, noDev: true})
	s := workerServer(t, w)
	admin := w.admin()
	signedHost := pendingWorker(t, w, s, "signed-update.lab.test", "lab")
	activateWorker(t, w, signedHost)
	unsignedHost := pendingWorker(t, w, s, "unsigned-update.lab.test", "lab")
	activateWorker(t, w, unsignedHost)
	admin.must(204, "POST", "/api/v1/hosts/automatic-agent-updates", map[string]bool{"enabled": true})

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
	lease := func(peer *workerdouble.Double) (string, string) {
		t.Helper()
		_, raw := request(clientFor(peer, true), http.MethodPost, "poll", `{"agent_version":"1.2.2"}`, map[string]string{"Vernimp-Agent-Update": "1"}, http.StatusOK)
		var v struct {
			ID, Lease string
			Operation struct{ Kind string }
		}
		backupOK(t, json.Unmarshal(raw, &v))
		if v.Operation.Kind != "agent_update" || v.ID == "" || v.Lease == "" {
			t.Fatalf("wrong update lease: %s", raw)
		}
		return v.ID, v.Lease
	}
	state := func(id string) (string, bool) {
		t.Helper()
		var current string
		var requested bool
		backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT state,download_requested FROM worker_agent_updates WHERE id=?`, id).Scan(&current, &requested))
		return current, requested
	}

	binary := []byte("signed agent test artifact")
	hash, trust := signedAgentReleaseFixture(t, w, binary, true)
	for _, d := range []*workerdouble.Double{signedHost, unsignedHost} {
		admin.must(204, "POST", "/api/v1/hosts/"+d.ID+"/agent-update-policy", map[string]string{"policy": "automatic"})
	}
	id, token := lease(signedHost)
	fetch := map[string]string{"Vernimp-Agent-Lease": token}
	request(clientFor(signedHost, false), http.MethodGet, "agent-proof/1.2.3", "", fetch, http.StatusUnauthorized)
	request(clientFor(signedHost, true), http.MethodGet, "agent-proof/1.2.3", "", nil, http.StatusBadRequest)
	request(clientFor(unsignedHost, true), http.MethodGet, "agent-proof/1.2.3", "", fetch, http.StatusConflict)
	request(clientFor(signedHost, true), http.MethodGet, "agent-proof/1.2.4", "", fetch, http.StatusConflict)
	request(clientFor(signedHost, true), http.MethodPost, "agent-proof/1.2.3", "{}", fetch, http.StatusMethodNotAllowed)
	// A temporarily unavailable release is different from an unsigned one.
	// The same lease can still be used once the files are available again.
	dir := filepath.Join(w.app.API.Service.Workers.AgentReleases.Directory, "1.2.3")
	backupOK(t, os.Rename(dir, dir+".held"))
	request(clientFor(signedHost, true), http.MethodGet, "agent-proof/1.2.3", "", fetch, http.StatusServiceUnavailable)
	backupOK(t, os.Rename(dir+".held", dir))
	header, raw := request(clientFor(signedHost, true), http.MethodGet, "agent-proof/1.2.3", "", fetch, http.StatusOK)
	if !strings.HasPrefix(header.Get("Content-Type"), "application/json") {
		t.Fatalf("proof content type: %v", header)
	}
	proof, err := agentproof.Parse(raw)
	backupOK(t, err)
	if _, err := agentproof.Verify(trust, proof, "", "1.2.3", hash); err != nil {
		t.Fatalf("relayed proof does not verify with the publisher's pins: %v", err)
	}
	if current, requested := state(id); current != "leased" || requested {
		t.Fatalf("relaying the proof started the download: %s %t", current, requested)
	}
	h, got := request(clientFor(signedHost, true), http.MethodGet, "agent/1.2.3", "", fetch, http.StatusOK)
	if h.Get("Vernimp-Agent-SHA256") != hash || string(got) != string(binary) {
		t.Fatal("download does not match the signed manifest")
	}

	// 500 hosts behind one address get the release while the clock stands still,
	// so the address gets no new requests. The others there are still answered.
	updating, idle := clientFor(signedHost, true), clientFor(unsignedHost, true)
	for i := range 500 {
		request(updating, http.MethodGet, "agent-proof/1.2.3", "", fetch, http.StatusOK)
		request(updating, http.MethodGet, "agent/1.2.3", "", fetch, http.StatusOK)
		if i%50 == 49 {
			request(idle, http.MethodPost, "poll", `{"agent_version":"1.2.2"}`, nil, http.StatusNoContent)
		}
	}
	// What is refused still counts, with and without an identity.
	w.clk.Advance(time.Minute)
	stranger, foreign := clientFor(signedHost, false), map[string]string{"Vernimp-Agent-Lease": store.NewID("wls")}
	for range 60 {
		request(stranger, http.MethodGet, "agent/1.2.3", "", fetch, http.StatusUnauthorized)
		request(updating, http.MethodGet, "agent/1.2.3", "", foreign, http.StatusConflict)
	}
	request(updating, http.MethodGet, "agent/1.2.3", "", fetch, http.StatusTooManyRequests)
	w.clk.Advance(time.Minute)

	// The same installed release without a root-recorded signature cancels
	// the update for an agent that requires one, with a cause in the console.
	backupOK(t, os.Remove(filepath.Join(w.app.API.Service.Workers.AgentReleases.Directory, agentrelease.SignatureFile("1.2.3"))))
	id, token = lease(unsignedHost)
	_, refusal := request(clientFor(unsignedHost, true), http.MethodGet, "agent-proof/1.2.3", "", map[string]string{"Vernimp-Agent-Lease": token}, http.StatusConflict)
	if strings.Contains(string(refusal), "signature") {
		t.Fatalf("the agent wire refusal must stay a fixed message: %s", refusal)
	}
	if current, requested := state(id); current != "cancelled" || requested {
		t.Fatalf("unsigned release was not cancelled before download: %s %t", current, requested)
	}
	latest := admin.must(200, "GET", "/api/v1/hosts/"+unsignedHost.ID, nil)["agent_updates"].(map[string]any)["latest"].(map[string]any)
	w.expect(latest, "state", "cancelled")
	w.expect(latest["cause"].(map[string]any), "code", "agent_update_publisher_proof_missing")
	var code string
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT json_extract(detail,'$.cause_code') FROM audit_log
		WHERE action='worker.agent_update_cancelled' AND json_extract(detail,'$.update')=?`, id).Scan(&code))
	if code != "agent_update_publisher_proof_missing" {
		t.Fatalf("audit cause: %q", code)
	}
	// No automatic retry loop: the next poll is idle until a signed release
	// is installed or an administrator asks again.
	request(clientFor(unsignedHost, true), http.MethodPost, "poll", `{"agent_version":"1.2.2"}`, map[string]string{"Vernimp-Agent-Update": "1"}, http.StatusNoContent)
	request(clientFor(unsignedHost, true), http.MethodGet, "agent/1.2.3", "", map[string]string{"Vernimp-Agent-Lease": token}, http.StatusConflict)
}
