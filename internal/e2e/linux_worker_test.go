package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

func TestWorkerBindingPlatform(t *testing.T) {
	windows := adapters.Binding{Kind: "rdgw", Params: map[string]string{}}
	linux := adapters.Binding{Kind: linuxbinding.Nginx, Params: map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}}
	for _, tc := range []struct {
		os                    string
		binding, incompatible adapters.Binding
	}{{"windows", windows, linux}, {"linux", linux, windows}} {
		t.Run(tc.os, func(t *testing.T) {
			w := workerInspectSetup(t, false, tc.binding)
			c := w.admin()
			path := "/api/v1/consumers/" + w.consumer
			w.expect(c.must(200, "GET", path, nil), "agentPlatform", tc.os)
			c.must(409, "POST", path+"/bindings", map[string]any{
				"certificateId": w.certID, "kind": tc.incompatible.Kind, "params": tc.incompatible.Params,
				"endpoints": []map[string]any{{"host": w.worker.Source, "port": 443}},
			})
		})
	}
}

func TestLinuxWorkerBindingFailureAndRecovery(t *testing.T) {
	binding := adapters.Binding{Kind: linuxbinding.Nginx, Params: map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}}
	w := workerSetupBinding(t, false, binding)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind, RefuseReason: "linux_config_test_failed"}
	w.issue()
	w.run(w.ended)
	if d := w.dep(); d.State != "needs_attention" || d.FailureEvidence["hostReason"] != "linux_config_test_failed" || w.worker.Writes[workerchan.Bind] != 0 {
		t.Fatalf("failed Linux bind: %s %v", d.State, d.FailureEvidence)
	}
	w.worker.Faults = workerdouble.Faults{}
	w.retry()
	w.run(w.ended)
	if d := w.dep(); d.State != "succeeded" || d.Stage != "verified" || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("Linux retry: %s %s, writes=%d", d.State, d.Stage, w.worker.Writes[workerchan.Bind])
	}
}

// Nothing can observe the certificate of a VPN server, so a delivery ends when
// the host has read the files back.
func TestLinuxServiceWithoutLiveCheckIsNeverVerified(t *testing.T) {
	binding := adapters.Binding{Kind: linuxbinding.Unchecked, Params: map[string]string{"unit": "openvpn-server@site.service", "fullchain_path": "/etc/web-tls/vpn.pem", "key_path": "/etc/web-tls/vpn.key"}}
	w := workerSetupBinding(t, false, binding)
	path := "/api/v1/consumers/" + w.consumer
	other := map[string]string{"unit": "openvpn-server@site.service", "fullchain_path": "/etc/web-tls/other.pem", "key_path": "/etc/web-tls/other.key"}
	refused := w.admin().must(400, "POST", path+"/bindings", map[string]any{"certificateId": w.certID, "kind": binding.Kind, "params": other,
		"endpoints": []map[string]any{{"host": w.worker.Source, "port": 1194}}})
	w.expectCause(refused["cause"], cause.BindingReadBackOnly, "warning")
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind, RefuseReason: "linux_activation_failed"}
	w.issue()
	w.run(w.ended)
	if d := w.dep(); d.State != "needs_attention" || d.FailureEvidence["hostReason"] != "linux_activation_failed" {
		t.Fatalf("failed restart: %s %v", d.State, d.FailureEvidence)
	}
	w.worker.Faults = workerdouble.Faults{}
	w.retry()
	w.run(w.ended)
	if d := w.dep(); d.State != "succeeded" || d.Stage != "bound" || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("delivery: %s %s, writes=%d", d.State, d.Stage, w.worker.Writes[workerchan.Bind])
	}
	var state string
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT state FROM deployment_bindings WHERE deployment_id=?`, w.dep().ID).Scan(&state))
	if state != "bound" {
		t.Fatalf("the binding is %q", state)
	}
}

// MySQL and MariaDB: the agent proves the certificate on the computer, so its
// refusals reach the person with the place where the cause is named.
func TestLinuxMySQLDeliveryNamesItsRefusals(t *testing.T) {
	binding := adapters.Binding{Kind: linuxbinding.Unchecked, Params: map[string]string{"unit": "mariadb.service", "fullchain_path": "/etc/web-tls/db.pem", "key_path": "/etc/web-tls/db.key"}}
	w := workerSetupBinding(t, false, binding)
	for _, refusal := range []struct{ code, words string }{
		{"linux_activation_failed", "rejected the reload"},
		{"linux_database_needs_attention", "automatic retries ended"},
	} {
		w.worker.Faults = workerdouble.Faults{Refuse: workerchan.Bind, RefuseReason: refusal.code}
		if refusal.code == "linux_activation_failed" {
			w.issue()
		} else {
			w.retry()
		}
		w.run(w.ended)
		d := w.dep()
		said := cause.Sentence(cause.Cause{Code: cause.WorkerRefusedByHost, Evidence: d.FailureEvidence}, false)
		if d.State != "needs_attention" || d.FailureEvidence["hostReason"] != refusal.code || !strings.Contains(said, refusal.words) {
			t.Fatalf("%s: %s %v: %s", refusal.code, d.State, d.FailureEvidence, said)
		}
	}
	// The agent could not ask the server which certificate it presents.
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.ReadBinding, RefuseReason: "linux_certificate_not_seen"}
	w.retry()
	w.run(w.ended)
	d := w.dep()
	if said := cause.Sentence(cause.Cause{Code: cause.WorkerRefusedByHost, Evidence: d.FailureEvidence}, false); d.State != "needs_attention" || !strings.Contains(said, "nothing was changed") || !strings.Contains(said, "--database-account") {
		t.Fatalf("not seen: %s %v: %s", d.State, d.FailureEvidence, said)
	}
	w.worker.Faults = workerdouble.Faults{}
	w.retry()
	w.run(w.ended)
	if d := w.dep(); d.State != "succeeded" || d.Stage != "bound" || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("delivery: %s %s, writes=%d", d.State, d.Stage, w.worker.Writes[workerchan.Bind])
	}
	// The file has a certificate that the server does not present. The agent
	// then reports none as selected, and the same version is delivered again.
	w.worker.Select(binding, "")
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumer+"/redeploy", map[string]any{"bindingId": w.binding, "versionNumber": 1})
	w.run(func() bool { return w.worker.Writes[workerchan.Bind] == 2 && w.ended() })
	if d := w.dep(); d.State != "succeeded" || d.Stage != "bound" {
		t.Fatalf("delivery after a load outside VERNIMP: %s %s", d.State, d.Stage)
	}
}

func TestLinuxMySQLPollConfirmsDelivery(t *testing.T) {
	binding := adapters.Binding{Kind: linuxbinding.Unchecked, Params: map[string]string{"unit": "mariadb.service", "fullchain_path": "/etc/web-tls/db.pem", "key_path": "/etc/web-tls/db.key"}}
	w := workerSetupBinding(t, false, binding)
	w.worker.Faults = workerdouble.Faults{FailAfterWrite: workerchan.Bind, Reason: workerchan.DatabaseUnconfirmed}
	w.issue()
	w.run(func() bool { return w.worker.Writes[workerchan.Bind] == 1 })
	at := len(w.worker.Trace)
	w.worker.Faults = workerdouble.Faults{Refuse: workerchan.ReadBinding, RefuseReason: workerchan.DatabaseUnconfirmed}
	w.run(func() bool { return slices.Contains(w.worker.Trace[at:], workerchan.ReadBinding) })
	w.worker.Faults = workerdouble.Faults{}
	w.run(w.ended)
	if d := w.dep(); d.State != "succeeded" || d.Stage != "bound" || w.binds() != 2 || w.worker.Writes[workerchan.Bind] != 1 {
		t.Fatalf("after poll: %s %s %v, binds %d, writes %d", d.State, d.Stage, d.FailureEvidence, w.binds(), w.worker.Writes[workerchan.Bind])
	}
}

// The steps come from the stored report and the fixed catalogue. Reading them
// needs no more than the host itself, and gives the host no work.
func TestLinuxHostStepsFromInspection(t *testing.T) {
	w := workerInspectSetup(t, false, adapters.Binding{Kind: linuxbinding.Nginx, Params: map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}})
	host := "/api/v1/hosts/" + w.worker.ID
	viewer := w.user("viewer")
	steps := func() []map[string]any {
		t.Helper()
		list, ok := viewer.must(200, "GET", host+"?include=service_steps", nil)["serviceSteps"].([]any)
		if !ok {
			t.Fatal("a Linux host without a list of steps")
		}
		return objects(list)
	}
	if len(steps()) != 0 {
		t.Fatal("steps before the first inspection")
	}
	live := "/etc/letsencrypt/live/www.example.test/"
	root := func(mode string) *workerchan.LinuxFileOwner { return &workerchan.LinuxFileOwner{Mode: mode} }
	w.worker.LinuxServices = &workerchan.LinuxServices{Status: "read", Services: []workerchan.LinuxService{
		{ID: "nginx", Label: "nginx", Unit: "nginx.service", State: "running", Action: "reload", ConfigTest: true, Check: "tls", Port: 443, Uses: []workerchan.LinuxServiceUse{
			{Config: "/etc/nginx/conf.d/www.conf", Line: 7, Layout: "separate", State: "read", Certificate: live + "fullchain.pem", Key: live + "privkey.pem",
				CertFile: root("0644"), KeyFile: root("0600"), Kind: "nginx", Blockers: []string{"acme_client"}}}},
		{ID: "gitlab", Label: "GitLab", Unit: "gitlab-runsvdir.service", State: "running", Uses: []workerchan.LinuxServiceUse{
			{Layout: "separate", State: "read", Certificate: "/etc/gitlab/ssl/a.crt", Key: "/etc/gitlab/ssl/a.key", Blockers: []string{"no_unit_reload"}}}}}}
	inspect(t, w)
	if _, included := viewer.must(200, "GET", host, nil)["serviceSteps"]; included {
		t.Fatal("ordinary host read included the steps")
	}
	var before, after int
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM worker_operations`).Scan(&before))
	plans := steps()
	backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM worker_operations`).Scan(&after))
	if len(plans) != 1 || plans[0]["service"] != "nginx" || plans[0]["directory"] != "/etc/nginx-tls" || before != after {
		t.Fatalf("steps: %v, operations %d → %d", plans, before, after)
	}
	raw, err := json.Marshal(plans)
	backupOK(t, err)
	for _, want := range []string{live + "privkey.pem /etc/nginx-tls/www.example.test.key", "sudo /usr/sbin/nginx -t", `"line":7`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("the steps miss %q", want)
		}
	}
}

func TestLinuxWorkerReadsModeAndPlatformSpecificRelease(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	d := pendingWorker(t, w, workerServer(t, w), "release-linux.lab.test", "lab")
	activateWorker(t, w, d)
	d.Linux = &linuxbinding.HostScope{Arch: "arm64", Paths: []string{"/etc/web-tls"}, Units: []string{"nginx.service"}}
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	dir := t.TempDir()
	release := filepath.Join(dir, "1.2.3")
	backupOK(t, os.Mkdir(release, 0755))
	arm := []byte("arm64 agent test artifact")
	digest := fmt.Sprintf("%x", sha256.Sum256(arm))
	backupOK(t, os.WriteFile(filepath.Join(release, agentrelease.LinuxARM64), arm, 0644))
	m, err := json.Marshal(map[string]any{"version": "1.2.3", "agent_version": "1.2.3", "files": map[string]string{
		agentrelease.Binary: fmt.Sprintf("%x", sha256.Sum256([]byte("Windows test artifact"))), agentrelease.LinuxARM64: digest}})
	backupOK(t, err)
	backupOK(t, os.WriteFile(filepath.Join(release, "release-manifest.json"), m, 0644))
	w.app.API.Service.Workers.AgentReleases = agentrelease.Catalog{Directory: dir, Current: "1.2.3"}
	h := w.admin().must(200, "GET", "/api/v1/hosts/"+d.ID, nil)
	w.expect(h, "mode", "inspect")
	w.expect(h["linux"].(map[string]any), "arch", "arm64")
	w.expect(h["agent_updates"].(map[string]any), "available_sha256", digest)
	status, _, err = d.Request(w.ctx, workerPrefix+"poll", map[string]string{"agent_version": "1.0.0-test"}, &d.Peer)
	wantWorkerStatus(t, 409, status, err)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: d.Roots, Certificates: []tls.Certificate{d.Peer}, Time: w.clk.Now, MinVersion: tls.VersionTLS12}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport}
	request := func(method, path string, body []byte, lease string, status int) []byte {
		t.Helper()
		r, err := http.NewRequestWithContext(w.ctx, method, d.URL+workerPrefix+path, bytes.NewReader(body))
		backupOK(t, err)
		r.Header.Set("Vernimp-Worker-Version", "1")
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Vernimp-Agent-Update", "1")
		}
		if lease != "" {
			r.Header.Set("Vernimp-Agent-Lease", lease)
		}
		resp, err := client.Do(r)
		backupOK(t, err)
		defer resp.Body.Close()
		wantWorkerStatus(t, status, resp.StatusCode, nil)
		if path == "poll" && resp.Header.Get("Vernimp-Worker-Mode") != "inspect" {
			t.Fatal("software update changed certificate mode")
		}
		raw, err := io.ReadAll(resp.Body)
		backupOK(t, err)
		return raw
	}
	advertise, err := json.Marshal(map[string]any{"agent_version": "1.2.2", "linux": d.Linux})
	backupOK(t, err)
	request(http.MethodPost, "poll", advertise, "", 204)
	admin := w.admin()
	w.singleUse(admin, approval.ActionAgentUpdate, [2]string{"worker_host", d.ID}, [2]string{"agent_release", "1.2.3 sha256:" + digest})
	admin.must(202, "POST", "/api/v1/hosts/"+d.ID+"/agent-update", map[string]string{"version": "1.2.3", "sha256": digest})
	var l workerdouble.Lease
	backupOK(t, json.Unmarshal(request(http.MethodPost, "poll", advertise, "", 200), &l))
	if l.Operation.AgentUpdate == nil || l.Operation.AgentUpdate.SHA256 != digest {
		t.Fatal("update did not use the requested Linux image")
	}
	backupOK(t, os.WriteFile(filepath.Join(release, agentrelease.LinuxARM64), []byte("changed fixture bytes"), 0644))
	request(http.MethodGet, "agent/1.2.3", nil, l.Lease, 503)
	h = admin.must(200, "GET", "/api/v1/hosts/"+d.ID, nil)
	w.expect(h["agent_updates"].(map[string]any)["latest"].(map[string]any), "state", "cancelled")
}
