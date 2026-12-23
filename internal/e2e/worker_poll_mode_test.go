package e2e_test

import (
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
)

func TestWorkerPollReturnsCommittedModeAndRecordsLegacyModeOnce(t *testing.T) {
	w := newWorldWith(t, worldOptions{
		labNetworks: []string{"127.0.0.1/32"}, productionDevices: []string{"127.0.0.2/32"}, loopback: true,
	})
	w.cfg.PublicURL = "https://console.lab.test:8443"
	enableWorkers(w)
	server := workerServer(t, w)
	d := pendingWorker(t, w, server, "mode.example.test", "production")
	w.singleUse(w.admin(), approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	activateWorker(t, w, d)

	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(d.Source)}}
	transport := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{
		RootCAs: d.Roots, Certificates: []tls.Certificate{d.Peer}, Time: w.clk.Now, MinVersion: tls.VersionTLS12,
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	poll := func(client *http.Client, body string, status int, mode, console string) {
		t.Helper()
		req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, server.URL+workerPrefix+"poll", strings.NewReader(body))
		backupOK(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Vernimp-Worker-Version", "1")
		response, err := client.Do(req)
		backupOK(t, err)
		defer response.Body.Close()
		wantWorkerStatus(t, status, response.StatusCode, nil)
		if got := response.Header.Get("Vernimp-Worker-Mode"); got != mode {
			t.Errorf("poll mode = %q, want %q", got, mode)
		}
		if got := response.Header.Get("Vernimp-Console-URL"); got != console {
			t.Errorf("poll console URL = %q, want %q", got, console)
		}
	}

	origin := w.cfg.PublicURL
	noPeer := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: d.Roots, Time: w.clk.Now, MinVersion: tls.VersionTLS12}}
	defer noPeer.CloseIdleConnections()
	poll(&http.Client{Transport: noPeer}, `{"agent_version":"test"}`, 401, "", "")
	poll(client, `{"agent_version":"test"}`, 204, "inspect", origin)
	poll(client, `{"agent_version":"test","legacy_mode":"invalid"}`, 400, "", "")
	poll(client, `{"agent_version":"test","legacy_mode":"deliver"}`, 204, "inspect", origin)

	admin := w.admin()
	host := "/api/v1/hosts/" + d.ID
	w.expect(admin.must(200, "GET", host, nil), "legacy_local_mode", "deliver")
	admin.must(403, "POST", host+"/mode", map[string]string{"mode": "deliver"})
	w.singleUse(admin, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", d.ID})
	admin.must(200, "POST", host+"/mode", map[string]string{"mode": "deliver"})
	poll(client, `{"agent_version":"test","legacy_mode":"inspect"}`, 204, "deliver", origin)
	w.expect(admin.must(200, "GET", host, nil), "legacy_local_mode", "deliver")
	d.PayloadVersion, d.RoleReport = "1.1.35", "local:iis+rdgw+rdp_listener"
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	change := map[string]string{"previous": "", "roles": "ldaps", "report": d.RoleReport}
	admin.must(403, "POST", host+"/windows-roles", change)
	w.singleUse(admin, approval.ActionEnableWorkerDelivery, [2]string{"worker_host", d.ID}, [2]string{approval.WindowsRoleType, "ldaps"})
	admin.must(200, "POST", host+"/windows-roles", change)
	change["previous"], change["roles"] = "ldaps", "iis"
	admin.must(403, "POST", host+"/windows-roles", change)
	admin.must(200, "POST", host+"/mode", map[string]string{"mode": "inspect"})
	poll(client, `{"agent_version":"test"}`, 204, "inspect", origin)
	admin.must(202, "POST", host+"/inspect", nil)
	backupOK(t, w.driveUntil(func() bool {
		var count int
		backupOK(t, w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM worker_operations WHERE host_id=? AND state='offered'`, d.ID).Scan(&count))
		return count != 0
	}))
	poll(client, `{"agent_version":"test"}`, 200, "inspect", origin)
}
