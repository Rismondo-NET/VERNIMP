package e2e_test

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/retention"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/sshfixture"
	"golang.org/x/crypto/ssh"
)

const sshURL = discoveryAPI + "/ssh-hosts"

func TestSSHInventory(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	admin := w.admin()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	backupOK(t, err)
	defer l.Close()
	host := sshfixture.Signer(t)
	in := map[string]any{"name": "Inventory", "host": "127.0.0.1", "port": l.Addr().(*net.TCPAddr).Port, "username": "inventory", "hostKey": string(ssh.MarshalAuthorizedKey(host.PublicKey())), "paths": []string{"/live/fullchain.pem"}, "intervalSeconds": 3600}
	h := admin.must(201, "POST", sshURL, in)
	id := h["id"].(string)
	url := sshURL + "/" + id
	if h["authorizedKey"] != `restrict,command="internal-sftp -R" `+h["publicKey"].(string) {
		t.Fatal("missing restrictions")
	}
	viewer, op := w.user("viewer"), w.user("operator")
	viewer.must(403, "POST", url+"/run", nil)
	op.must(403, "PUT", url, in)
	viewer.must(200, "GET", sshURL, nil)
	read := func() map[string]any {
		hosts := objects(admin.must(200, "GET", sshURL, nil)["items"])
		return objects(hosts[0]["files"])[0]
	}
	certificate := func() []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: discoveryCertificate(t, w.clk.Now()).Certificate[0]})
	}
	data := certificate()
	run := func(key ssh.Signer, content []byte, want string, crash, scheduled bool) map[string]any {
		t.Helper()
		p := sshfixture.Peer{T: t, Data: content, MaxConnections: 1}
		done := make(chan struct{})
		go func() { defer close(done); p.Serve(l, key) }()
		if scheduled {
			w.clk.Advance(time.Hour)
		} else {
			headers := map[string]string{"Idempotency-Key": store.NewID("check")}
			status, first := op.do("POST", url+"/run", nil, headers)
			repeat, second := op.do("POST", url+"/run", nil, headers)
			if status != 202 || repeat != 202 || first["id"] != second["id"] {
				t.Fatal("check was not idempotent")
			}
		}
		if crash {
			w.app.Engine.Crash = func(kind, step string, point engine.CrashPoint) bool {
				return kind == "discovery_ssh" && step == "read" && point == engine.BeforeOutcome
			}
			if _, err := w.app.Engine.Tick(w.ctx); !errors.Is(err, engine.ErrCrashed) {
				t.Fatalf("crash: %v", err)
			}
			w.close()
			w.open()
		}
		w.drive()
		if crash || scheduled {
			admin = w.admin()
			op = w.user("operator")
		}
		f := read()
		if f["outcome"] != want {
			t.Fatalf("want %s, got %v, jobs %s", want, f, w.jobs())
		}
		select {
		case <-done:
		case <-clock.Real().After(5 * time.Second):
			t.Fatal("SSH check did not finish")
		}
		if want == "host_key_changed" && p.Auth != 0 {
			t.Fatal("authentication attempted")
		}
		return f
	}
	first := run(host, data, "observed", true, false)
	again := run(host, data, "observed", false, true)
	if first["sightingId"] != again["sightingId"] || first["lastSuccess"] == again["lastSuccess"] {
		t.Fatal("duplicate observation")
	}
	rotated := run(host, certificate(), "observed", false, false)
	if rotated["sightingId"] == first["sightingId"] {
		t.Fatal("rotation lost")
	}
	const marker = "CANARY-SSH-PRIVATE-CONTENT"
	combined := append(certificate(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte(marker)})...)
	stale := run(host, combined, "contains_private_key", false, false)
	if stale["stale"] != true || stale["sightingId"] != rotated["sightingId"] || stale["lastSuccess"] != rotated["lastSuccess"] {
		t.Fatal(stale)
	}
	items := objects(admin.must(200, "GET", discoveryAPI+"/sightings", nil)["items"])
	if len(items) != 2 {
		t.Fatal("unexpected number of sightings", len(items))
	}
	uses, err := retention.ReadUses(w.ctx, w.app.DB.SQL(), w.clk.Now())
	backupOK(t, err)
	for _, x := range items {
		if why := uses.Of("", x["fingerprint"].(string)); why != "" {
			t.Fatal("file counted as served", why)
		}
		want := "history"
		if x["id"] == rotated["sightingId"] {
			want = "stale"
		}
		if x["fileState"] != want || x["sourceId"] != "ssh_files" || x["port"] != nil {
			t.Fatal("file state", x)
		}
	}
	for _, bad := range []bool{true, true, false} {
		key := host
		if bad {
			key = sshfixture.Signer(t)
			run(key, data, "host_key_changed", false, false)
		} else {
			run(key, data, "observed", false, false)
		}
		evidence, open, err := store.OpenAlertEvidence(w.ctx, w.app.DB.SQL(), "discovery_ssh_host", id, "ssh_host_key_changed")
		if err != nil || open != bad || bad && evidence["presented"] != ssh.FingerprintSHA256(key.PublicKey()) {
			t.Fatalf("alert %v %v", open, err)
		}
	}
	in["revision"] = 1
	codes := make(chan int, 2)
	for range 2 {
		go func() { code, _ := admin.do("PUT", url, in, nil); codes <- code }()
	}
	a, b := <-codes, <-codes
	if !(a == 200 && b == 409 || a == 409 && b == 200) {
		t.Fatalf("concurrent edit %d %d", a, b)
	}
	replaced := admin.must(200, "POST", url+"/replace-key", map[string]int{"revision": 2})
	if replaced["publicKey"] == h["publicKey"] {
		t.Fatal("same key")
	}
	admin.must(409, "DELETE", url+"?revision=2", nil)
	admin.must(204, "DELETE", url+"?revision=3", nil)
	var count int
	backupOK(t, w.app.DB.SQL().QueryRow("SELECT count(*) FROM secrets WHERE object_id=?", id).Scan(&count))
	if count != 0 {
		t.Fatal("orphaned key")
	}
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	backupOK(t, err)
	auditJSON, err := json.Marshal(rows)
	backupOK(t, err)
	w.close()
	db, err := os.ReadFile(w.cfg.Database)
	backupOK(t, err)
	for _, text := range []string{string(db), string(auditJSON), w.logs.String(), w.answers.String()} {
		if strings.Contains(text, marker) || strings.Contains(text, "-----BEGIN "+"PRIVATE KEY-----") || strings.Contains(text, strings.Split(string(combined), "PRIVATE KEY-----\n")[1][:20]) {
			t.Fatal("private content leaked")
		}
	}
}

func init() {
	registerEndpointChecks(beforeSignOut, "SSH inventory", func(w *world, c *client) {
		pin := ssh.FingerprintSHA256(sshfixture.Signer(w.t).PublicKey())
		in := map[string]any{"name": "File inventory", "host": "127.0.0.1", "port": 9, "username": "inventory", "hostKey": pin, "paths": []string{"/live/fullchain.pem"}}
		id := c.must(201, "POST", sshURL, in)["id"].(string)
		url := sshURL + "/" + id
		c.must(200, "GET", sshURL, nil)
		in["revision"] = 1
		c.must(200, "PUT", url, in)
		c.must(200, "POST", url+"/replace-key", map[string]int{"revision": 2})
		c.must(202, "POST", url+"/run", nil)
		c.must(204, "DELETE", url+"?revision=3", nil)
		delete(in, "revision")
		in["paused"] = true
		c.must(201, "POST", sshURL, in)
	})
}

func TestSSHNetworkPolicy(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	in := map[string]any{"name": "Inventory", "host": "127.0.0.1", "port": 9, "username": "inventory", "hostKey": ssh.FingerprintSHA256(sshfixture.Signer(t).PublicKey()), "paths": []string{"/live/fullchain.pem"}}
	id := c.must(201, "POST", sshURL, in)["id"].(string)
	check := func(want string) {
		t.Helper()
		c.must(202, "POST", sshURL+"/"+id+"/run", nil)
		w.drive()
		hosts := objects(c.must(200, "GET", sshURL, nil)["items"])
		if got := objects(hosts[0]["files"])[0]["outcome"]; got != want {
			t.Fatalf("got %s, want %s", got, want)
		}
	}
	check("refused")
	networks, err := netguard.RestrictedNetworks(nil)
	backupOK(t, err)
	w.app.Service.Discovery.Guard = &netguard.Guard{LoopbackForTests: true}
	w.app.Service.Discovery.TenantNetworks = netguard.NewTenantScope(networks)
	check("refused")
	w.app.Service.Discovery.TenantNetworks = nil
	c.must(200, "PUT", inventoryNetworks, editNetworks(c.must(200, "GET", inventorySources, nil), []string{}))
	check("off")
	_, err = w.app.DB.SQL().ExecContext(w.ctx, "UPDATE discovery_network_policy SET defaults_hash=lower(hex(zeroblob(32)))")
	backupOK(t, err)
	check("review")
}
