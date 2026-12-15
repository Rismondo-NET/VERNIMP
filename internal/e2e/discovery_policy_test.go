package e2e_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	inventorySources  = discoveryAPI + "/sources"
	inventoryNetworks = discoveryAPI + "/networks"
)

func init() {
	registerEndpointChecks(beforeSignOut, "discovery networks", func(_ *world, c *client) {
		view := c.must(200, "GET", inventorySources, nil)
		c.must(200, "PUT", inventoryNetworks, restoreNetworks(view))
	})
}

func editNetworks(view map[string]any, list []string) map[string]any {
	return map[string]any{"networkRevision": view["networkRevision"], "scanAllowlist": list}
}

func restoreNetworks(view map[string]any) map[string]any {
	return map[string]any{"networkRevision": view["networkRevision"], "useDefault": true}
}

func expectNetworks(t *testing.T, view map[string]any, field string, want ...string) {
	t.Helper()
	if list, ok := view[field].([]any); !ok || len(list) != len(want) || !slices.Equal(anyStrings(list), want) {
		t.Fatalf("%s = %v, want a non-null array containing %v", field, view[field], want)
	}
}

func TestDiscoveryNetworksPersistenceAndAuthorization(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	initial := c.must(200, "GET", inventorySources, nil)
	expectNetworks(t, initial, "scanAllowlist")
	expectNetworks(t, initial, "networkDefaults")
	w.expect(initial, "networkOverride", false)
	w.expect(initial, "networkPolicyChanged", false)
	input := editNetworks(initial, []string{"10.20.0.0/16", "172.20.1.1", "fd01:1234:5678::/48", "fd02::8"})
	for _, role := range []string{"viewer", "operator"} {
		reader := w.user(role)
		out := reader.must(200, "GET", inventorySources, nil)
		for _, k := range []string{"networkRevision", "networkDefaults", "networkPolicyChanged"} {
			if _, present := out[k]; present {
				t.Fatalf("%s received admin field %s", role, k)
			}
		}
		reader.must(403, "PUT", inventoryNetworks, input)
	}
	if status, _ := c.do("PUT", inventoryNetworks, input, map[string]string{"X-CSRF-Token": ""}); status != 403 {
		t.Fatalf("PUT without CSRF token returned %d", status)
	}
	admin := w.app.Service.As(lifecycle.Actor{ID: "test", Role: authz.Admin})
	if _, err := admin.SetDiscoveryNetworks(approval.WithMCPToken(w.ctx, "test", "admin"), initial["networkRevision"].(string), []string{}, false); !errors.Is(err, authz.ErrRole) {
		t.Fatalf("MCP edit should be refused, got %v", err)
	}
	saved := c.must(200, "PUT", inventoryNetworks, input)
	expectNetworks(t, saved, "scanAllowlist", "10.20.0.0/16", "172.20.1.1/32", "fd01:1234:5678::/48", "fd02::8/128")
	w.expect(saved, "networkOverride", true)
	w.expect(saved, "networkPolicyChanged", false)
	if len(w.app.Config.DeviceAllowCIDRs) != 0 || len(w.app.Service.Discovery.Allowlist.Prefixes) != 0 || !w.noJobRunning() {
		t.Fatal("saving the policy changed installation permissions or scheduled work")
	}
	w.restart()
	c = w.admin()
	reloaded := c.must(200, "GET", inventorySources, nil)
	delete(reloaded, "items")
	if !reflect.DeepEqual(reloaded, saved) {
		t.Fatalf("restart changed policy from %v to %v", saved, reloaded)
	}
	c.must(409, "PUT", inventoryNetworks, restoreNetworks(initial))
	reset := c.must(200, "PUT", inventoryNetworks, restoreNetworks(saved))
	expectNetworks(t, reset, "scanAllowlist")
	w.expect(reset, "networkOverride", false)
	c.must(409, "PUT", inventoryNetworks, input)
	var count int
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log
		WHERE action='discovery.networks_changed' AND outcome='ok' AND
		(json_array_length(detail, '$.scanAllowlist')=4 OR json_array_length(detail, '$.previous')=4)`).Scan(&count))
	if count != 2 {
		t.Fatalf("got %d network change audits, want one save and one reset", count)
	}
}

func TestDiscoveryNetworksRejectAmbiguousAndUnsafeEdits(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	initial := c.must(200, "GET", inventorySources, nil)
	rev := initial["networkRevision"]
	for _, body := range []any{
		map[string]any{"networkRevision": rev},
		map[string]any{"networkRevision": rev, "scanAllowlist": nil},
		map[string]any{"networkRevision": rev, "scanAllowlist": []string{}, "useDefault": true},
		map[string]any{"networkRevision": rev, "scanAllowlist": nil, "useDefault": true},
		map[string]any{"networkRevision": rev, "useDefault": false},
		map[string]any{"networkRevision": rev, "scanAllowList": []string{}},
		map[string]any{"networkRevision": rev, "useDefault": true, "unknown": true},
		map[string]any{"networkRevision": "bad", "useDefault": true},
		map[string]any{"scanAllowlist": []string{}},
		json.RawMessage(fmt.Sprintf(`{"networkRevision":%q,"scanAllowlist":[],"scanAllowlist":[]}`, rev)),
		json.RawMessage(fmt.Sprintf(`{"networkRevision":%q,"networkRevision":%q,"useDefault":true}`, rev, rev)),
	} {
		c.must(400, "PUT", inventoryNetworks, body)
	}
	for _, entry := range []string{
		"", "example.test", "10.8.8.8:443", "0.0.0.0/0", "127.0.0.1", "192.0.2.1", "169.254.169.254",
		"100.64.1.3", "172.32.0.1", "10.0.0.0/15", "10.2.1.2/24", "10.2.1.2/33", "::/0", "::1",
		"fe80::1", "fd00::1%test", "fd00:ec2::254", "fd00:ec2::/64", "fd02::/47", "fd02::1/64",
		"::ffff:10.1.2.3", "::ffff:10.1.2.3/128", "64:ff9b::a00:1", "CANARY-pasted-value",
	} {
		c.must(400, "PUT", inventoryNetworks, editNetworks(initial, []string{entry}))
	}
	c.must(400, "PUT", inventoryNetworks, editNetworks(initial, []string{"10.1.2.3", "10.1.2.3/32"}))
	c.must(400, "PUT", inventoryNetworks, editNetworks(initial, []string{"fd02::01", "fd02::1"}))
	list := make([]string, 129)
	for i := range list {
		list[i] = fmt.Sprintf("10.20.1.%d", i+1)
	}
	c.must(400, "PUT", inventoryNetworks, editNetworks(initial, list))
	if strings.Contains(w.answers.String()+w.logs.String(), "CANARY-pasted-value") {
		t.Fatal("rejected input appeared in a response or log")
	}
	if got := c.must(200, "GET", inventorySources, nil); !reflect.DeepEqual(got, initial) {
		t.Fatal("refused edit changed the effective inventory policy")
	}
	c.must(200, "PUT", inventoryNetworks, editNetworks(initial, list[:128]))
}

func TestDiscoveryNetworksInstallationLimitsAndChanges(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := setScanAllowlist(w, "192.168.218.0/24", "fd01::/64")
	initial := c.must(200, "GET", inventorySources, nil)
	expectNetworks(t, initial, "networkDefaults", "192.168.218.0/24", "fd01::/64")
	expectNetworks(t, initial, "scanAllowlist", "192.168.218.0/24", "fd01::/64")
	for _, entry := range []string{"192.168.218.0/23", "192.168.219.1", "fd01::/63", "fd02::1"} {
		c.must(400, "PUT", inventoryNetworks, editNetworks(initial, []string{entry}))
	}
	saved := c.must(200, "PUT", inventoryNetworks, editNetworks(initial, []string{"192.168.218.0/25", "fd01::1"}))
	expectNetworks(t, saved, "scanAllowlist", "192.168.218.0/25", "fd01::1/128")
	expectNetworks(t, saved, "networkDefaults", "192.168.218.0/24", "fd01::/64")
	c = setScanAllowlist(w, "10.1.1.0/24")
	changed := c.must(200, "GET", inventorySources, nil)
	expectNetworks(t, changed, "networkDefaults", "10.1.1.0/24")
	expectNetworks(t, changed, "scanAllowlist")
	w.expect(changed, "networkPolicyChanged", true)
	w.expect(changed, "networkOverride", true)
	c.must(409, "PUT", inventoryNetworks, restoreNetworks(saved))
	c.must(400, "PUT", inventoryNetworks, editNetworks(changed, []string{"192.168.218.1"}))
	reset := c.must(200, "PUT", inventoryNetworks, restoreNetworks(changed))
	w.expect(reset, "networkOverride", false)
	w.expect(reset, "networkPolicyChanged", false)
	expectNetworks(t, reset, "scanAllowlist", "10.1.1.0/24")
	c.must(200, "PUT", inventoryNetworks, editNetworks(reset, []string{"10.1.1.1"}))
	c = setScanAllowlist(w)
	changed = c.must(200, "GET", inventorySources, nil)
	expectNetworks(t, changed, "scanAllowlist")
	w.expect(changed, "networkPolicyChanged", true)
	resaved := c.must(200, "PUT", inventoryNetworks, editNetworks(changed, []string{}))
	w.expect(resaved, "networkOverride", true)
	w.expect(resaved, "networkPolicyChanged", false)
}

func TestDiscoveryNetworksExplicitEmptyBlocksBothConsumers(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	c := setScanAllowlist(w, "127.0.0.1")
	initial := c.must(200, "GET", inventorySources, nil)
	expectNetworks(t, initial, "scanAllowlist", "127.0.0.1/32")
	// No network activity is needed. A queued job and a fresh monitor
	// check must both stop at the guard after the override is saved.
	scan := c.must(201, "POST", discoveryAPI+"/scan-jobs", scanInput(w.srv.Listener.Addr().(*net.TCPAddr).Port, "127.0.0.1"))
	job := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id(w, scan)+"/run", nil)
	blocked := c.must(200, "PUT", inventoryNetworks, editNetworks(initial, []string{}))
	w.expect(blocked, "networkOverride", true)
	expectNetworks(t, blocked, "scanAllowlist")
	w.drive()
	results := objects(c.must(200, "GET", discoveryAPI+"/scan-runs/"+id(w, job), nil)["items"])
	if len(results) != 1 || results[0]["outcome"] != "refused" {
		t.Fatalf("queued work did not apply the new block: %v", results)
	}
	w.restart()
	port := w.srv.Listener.Addr().(*net.TCPAddr).Port
	observed, code, err := w.app.Service.Discovery.ProbeEndpoint(w.ctx, "127.0.0.1", port, "tls", "")
	if err != nil || observed != nil || code != cause.DiscoveryScanRefused {
		t.Fatalf("monitor did not retain the block across restart: %q, %v", code, err)
	}
	// A persisted value that fails validation may never restore defaults.
	_, err = w.app.DB.SQL().ExecContext(w.ctx, `UPDATE discovery_network_policy SET allowlist='["127.0.0.1"]'`)
	backupOK(t, err)
	w.admin().must(500, "GET", inventorySources, nil)
	if _, _, err := w.app.Service.Discovery.ProbeEndpoint(w.ctx, "127.0.0.1", port, "tls", ""); err == nil {
		t.Fatal("invalid persisted policy was ignored")
	}
}

func TestDiscoveryNetworksHoldsAndAuditRollback(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	initial := c.must(200, "GET", inventorySources, nil)
	input := editNetworks(initial, []string{"10.0.0.1"})
	w.app.Service.UpdateHold = func() (bool, error) { return true, nil }
	c.must(409, "PUT", inventoryNetworks, input)
	w.app.Service.UpdateHold = nil
	backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "system", "restore", backup.ConditionRestored, "restored"))
	c.must(409, "PUT", inventoryNetworks, input)
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_network_audit
		BEFORE INSERT ON audit_log WHEN NEW.action='discovery.networks_changed'
		BEGIN SELECT RAISE(ABORT, 'fixture refuses network audit'); END`)
	backupOK(t, err)
	c.must(500, "PUT", inventoryNetworks, input)
	if got := c.must(200, "GET", inventorySources, nil); !reflect.DeepEqual(got, initial) {
		t.Fatal("policy or revision changed when the audit write failed")
	}
}

func TestDiscoveryNetworksConcurrentEditsUseOneRevision(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	initial := w.get(inventorySources)
	user, err := store.GetUserByName(w.ctx, w.app.DB.SQL(), "admin")
	backupOK(t, err)
	editor := w.app.Service.As(lifecycle.Actor{ID: user.ID, Role: authz.Admin})
	results := make(chan error, 2)
	start := make(chan struct{})
	for _, entry := range []string{"10.20.30.1", "10.20.30.2"} {
		go func() {
			<-start
			_, err := editor.SetDiscoveryNetworks(w.ctx, initial["networkRevision"].(string), []string{entry}, false)
			results <- err
		}()
	}
	close(start)
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, lifecycle.ErrConflict) {
		t.Fatalf("want one save and one stale edit, got %v and %v", first, second)
	}
	var changes int
	backupOK(t, w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log WHERE action='discovery.networks_changed'`).Scan(&changes))
	if changes != 1 {
		t.Fatalf("got %d committed edits for one revision", changes)
	}
}

func TestDiscoveryNetworksChangeStopsDispatchAndKeepsResults(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	// Both requested addresses are outside the installation list. This
	// exercises the dispatch boundary without making a network connection.
	c := setScanAllowlist(w, "127.0.0.2")
	initial := c.must(200, "GET", inventorySources, nil)
	body := scanInput(w.srv.Listener.Addr().(*net.TCPAddr).Port, "127.0.0.1")
	body["targets"] = []string{"127.0.0.1", "127.0.0.3"}
	scan := c.must(201, "POST", discoveryAPI+"/scan-jobs", body)
	job := c.must(202, "POST", discoveryAPI+"/scan-jobs/"+id(w, scan)+"/run", nil)
	w.app.Engine.Concurrency = 2
	ctx, cancel := clock.WithTimeout(w.ctx, 10*time.Second)
	defer w.app.Engine.Wait()
	defer cancel()
	if n, err := w.app.Engine.Tick(ctx); err != nil || n != 1 {
		t.Fatalf("start inventory job: %d %v", n, err)
	}
	awaitDiscovery(t, "the wait after the first result", func() bool { return w.clk.Waiters() == 1 })
	c.must(200, "PUT", inventoryNetworks, editNetworks(initial, []string{}))
	w.clk.Advance(time.Second)
	w.app.Engine.Wait()
	run, results, err := w.app.Service.Discovery.ScanRun(w.ctx, id(w, job))
	backupOK(t, err)
	if run.State != engine.JobNeedsAttention || run.CauseCode != cause.DiscoveryScanStopped {
		t.Fatalf("interrupted run marked %s with cause %s", run.State, run.CauseCode)
	}
	if len(results) != 1 || results[0].Host != "127.0.0.1" || results[0].Outcome != "refused" {
		t.Fatalf("want only the committed result before the change, got %v", results)
	}
}
