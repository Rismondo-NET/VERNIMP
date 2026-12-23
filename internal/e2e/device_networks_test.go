package e2e_test

import (
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const deviceReviewPath = deviceAddressPath + "/review"

// reviewDevices asks for the effect of a change and returns the answer.
func reviewDevices(c *client, env, action string, lines ...string) map[string]any {
	return c.must(200, "POST", deviceReviewPath, map[string]any{"environment": env, "action": action, "addresses": lines})
}

// changeDevices confirms the addresses against the current list.
func changeDevices(c *client, status int, env, action string, addresses ...string) map[string]any {
	view := c.must(200, "GET", deviceAddressPath, nil)
	return c.must(status, "PUT", deviceAddressPath, confirmed(deviceEdit(view, env, action, addresses...)))
}

func moveDevices(c *client, status int, from, to string, addresses ...string) map[string]any {
	view := c.must(200, "GET", deviceAddressPath, nil)
	return c.must(status, "PUT", deviceAddressPath, confirmed(with(deviceEdit(view, to, "move", addresses...), "fromEnvironment", from)))
}

// deviceRow returns "environment source state" of one entry, or "".
func deviceRow(view map[string]any, address string) string {
	for _, e := range objects(view["entries"]) {
		if e["address"] == address {
			return fmt.Sprintf("%s %s %s", e["environment"], e["source"], e["state"])
		}
	}
	return ""
}

func (w *world) deviceAllowed(env, addr string) bool {
	return w.app.Deployer.Environments.DevicePolicy(env, false).Check("", netip.MustParseAddr(addr)) == nil
}

func lineOf(t *testing.T, review map[string]any, status, reason string) map[string]any {
	t.Helper()
	lines := objects(review["lines"])
	if len(lines) != 1 || lines[0]["status"] != status || (reason != "" && !strings.Contains(fmt.Sprint(lines[0]["reason"]), reason)) {
		t.Fatalf("got %v, want %s with %q", review["lines"], status, reason)
	}
	return lines[0]
}

func choiceOf(line map[string]any, kind string) []string {
	for _, c := range objects(line["choices"]) {
		if c["kind"] == kind {
			return anyStrings(c["addresses"])
		}
	}
	return nil
}

func TestDeviceNetworksLiveAndDurable(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, workers: true})
	c := w.admin()
	view := changeDevices(c, 200, "production", "allow", "10.30.0.0/16", "fd12:3456::/48", "10.31.0.7")
	if got := anyStrings(deviceGroup(view, "production")["allowed"]); len(got) != 3 || deviceRow(view, "10.30.0.0/16") != "production console allowed" {
		t.Fatalf("network not listed: %v", got)
	}
	check := func(want bool) {
		t.Helper()
		for _, addr := range []string{"10.30.0.1", "10.30.255.254", "::ffff:10.30.4.4", "fd12:3456::9"} {
			if w.deviceAllowed("production", addr) != want {
				t.Errorf("%s allowed in production: want %v", addr, want)
			}
		}
		if (w.app.Service.Workers.CheckAddress("production", "10.30.4.4") == nil) != want {
			t.Errorf("agent source in the network: want %v", want)
		}
		// Neither another environment, a neighbour nor a translated route.
		for _, addr := range []string{"10.29.255.255", "10.31.0.8", "fd12:3457::1", "64:ff9b::a1e:404", "2002:a1e:404::1", "127.0.0.1", "169.254.169.254"} {
			if w.deviceAllowed("production", addr) {
				t.Errorf("%s became reachable", addr)
			}
		}
		if w.deviceAllowed("lab", "10.30.0.1") || w.deviceAllowed("staging", "10.30.0.1") {
			t.Error("the network counts for another environment")
		}
	}
	check(true)
	w.restart()
	check(true)

	// The check before a connection knows networks as well.
	dns := &addressAnswers{names: map[string][]string{"device.example.test": {"10.30.8.8", "10.32.0.1"}}}
	w.app.Service.Guard.Resolver = dns
	c = w.admin()
	answers := objects(c.must(200, "POST", deviceAddressPath+"/check", map[string]any{"environment": "production", "host": "device.example.test"})["answers"])
	if len(answers) != 2 || answers[0]["status"] != "allowed" || answers[1]["status"] != "available" {
		t.Fatalf("check: %v", answers)
	}
	answers = objects(c.must(200, "POST", deviceAddressPath+"/check", map[string]any{"environment": "lab", "host": "10.30.8.8"})["answers"])
	if answers[0]["status"] != "blocked" || answers[0]["reason"] != "10.30.0.0/16 belongs to Production." || answers[0]["moveFrom"] != nil {
		t.Fatalf("an address inside a network was offered to another environment: %v", answers)
	}

	pinned := w.app.Service.Guard.Dialer(w.app.Deployer.Environments.DevicePolicy("production", false))
	backupOK(t, pinned.Pin(w.ctx, "10.30.8.8"))
	changeDevices(c, 200, "production", "remove", "10.30.0.0/16")
	if pinned.Pin(w.ctx, "10.30.8.8") == nil {
		t.Fatal("a pinned connection survived the removal of its network")
	}
	if w.deviceAllowed("production", "10.30.8.8") || !w.deviceAllowed("production", "10.31.0.7") || !w.deviceAllowed("production", "fd12:3456::9") {
		t.Fatal("removal changed the wrong entries")
	}
}

// The provider metadata address stays closed inside a network that contains it.
func TestDeviceNetworkKeepsProtectedAddressesClosed(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	review := reviewDevices(c, "production", "allow", "fd00::/8", "10.0.0.0/8")
	if !slices.Equal(anyStrings(review["wide"]), []string{"fd00::/8", "10.0.0.0/8"}) {
		t.Fatalf("no warning for a whole private block: %v", review["wide"])
	}
	changeDevices(c, 200, "production", "allow", anyStrings(review["addresses"])...)
	if w.deviceAllowed("production", "fd00:ec2::254") || !w.deviceAllowed("production", "fd00:ec2::253") || !w.deviceAllowed("production", "10.255.0.1") {
		t.Fatal("wrong decision inside a whole private block")
	}
}

func TestDeviceNetworksNeverShareAnAddress(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, labNetworks: []string{"10.14.0.0/16"}})
	c := w.admin()
	changeDevices(c, 200, "production", "allow", "10.20.4.0/24", "10.21.0.0/16")

	// Wider, equal and narrower than what another environment holds.
	for _, network := range []string{"10.20.0.0/16", "10.20.4.0/24", "10.20.4.9", "10.21.4.0/24", "10.14.7.0/24", "10.14.7.1", "10.12.0.0/14"} {
		changeDevices(c, 409, "staging", "allow", network)
	}
	line := lineOf(t, reviewDevices(c, "staging", "allow", "10.20.0.0/21"), "blocked", "10.20.4.0/24 belongs to Production.")
	rest := choiceOf(line, "without")
	if !slices.Equal(rest, []string{"10.20.0.0/22", "10.20.5.0/24", "10.20.6.0/23"}) {
		t.Fatalf("rest of the network: %v", rest)
	}
	lineOf(t, reviewDevices(c, "staging", "allow", "10.14.7.0/24"), "blocked", "The installation lists 10.14.0.0/16 in Lab.")
	lineOf(t, reviewDevices(c, "lab", "allow", "10.14.7.0/24"), "blocked", "The installation already lists 10.14.0.0/16 in Lab.")
	view := changeDevices(c, 200, "staging", "allow", rest...)
	if w.deviceAllowed("staging", "10.20.4.9") || !w.deviceAllowed("staging", "10.20.5.9") || !w.deviceAllowed("production", "10.20.4.9") || w.deviceAllowed("production", "10.20.5.9") {
		t.Fatal("the environments share addresses")
	}

	// A removed network stays reserved: no part of it changes sides by accident.
	changeDevices(c, 200, "production", "remove", "10.21.0.0/16")
	changeDevices(c, 409, "lab", "allow", "10.21.4.0/24")
	changeDevices(c, 409, "lab", "allow", "10.21.4.4")
	lineOf(t, reviewDevices(c, "lab", "allow", "10.21.4.0/24"), "blocked", "10.21.0.0/16 was removed from Production and stays reserved there.")
	if w.app.Service.WorkerSourceAllowed("lab", "10.21.4.4", "10.21.4.4") == nil {
		t.Fatal("a removed production network admits a lab agent")
	}

	view = c.must(200, "GET", deviceAddressPath, nil)
	c.must(400, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "lab", "allow", "10.40.0.0/16", "10.40.1.0/24")))
	if deviceRow(c.must(200, "GET", deviceAddressPath, nil), "10.40.0.0/16") != "" {
		t.Fatal("half of a refused change was saved")
	}
}

func TestDeviceNetworkReplacesNarrowerEntries(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	changeDevices(c, 200, "lab", "allow", "10.50.1.1", "10.50.2.0/24", "10.51.0.1")
	changeDevices(c, 200, "lab", "remove", "10.50.1.1")
	review := reviewDevices(c, "lab", "allow", "10.50.0.0/16")
	if got := objects(review["replaces"]); len(got) != 2 || got[0]["address"] != "10.50.1.1" || got[0]["state"] != "removed" || got[1]["address"] != "10.50.2.0/24" || got[1]["state"] != "allowed" {
		t.Fatalf("replaces: %v", got)
	}
	view := changeDevices(c, 200, "lab", "allow", "10.50.0.0/16")
	if got := anyStrings(deviceGroup(view, "lab")["allowed"]); !slices.Equal(got, []string{"10.50.0.0/16", "10.51.0.1"}) {
		t.Fatalf("list after the wider network: %v", got)
	}
	if w.count(`SELECT count(*) FROM audit_log WHERE action='device_addresses.allow' AND json_extract(detail,'$.replaced')='["10.50.1.1","10.50.2.0/24"]'`) != 1 {
		t.Fatal("the replaced entries are not in the audit log")
	}
	lineOf(t, reviewDevices(c, "lab", "allow", "10.50.2.0/24"), "blocked", "10.50.0.0/16 is already allowed in Lab.")
	changeDevices(c, 409, "lab", "allow", "10.50.2.0/24")
}

func TestDeviceNetworksMoveRemoveRelease(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, workers: true})
	c := w.admin()
	changeDevices(c, 200, "staging", "allow", "10.60.0.0/16", "10.61.0.0/16", "10.62.0.1")
	line := lineOf(t, reviewDevices(c, "production", "allow", "10.60.0.0/16"), "blocked", "10.60.0.0/16 belongs to Staging.")
	if !slices.Equal(choiceOf(line, "move"), []string{"10.60.0.0/16"}) {
		t.Fatal("the review does not offer the move")
	}
	if choiceOf(lineOf(t, reviewDevices(c, "production", "allow", "10.60.1.0/24"), "blocked", ""), "move") != nil {
		t.Fatal("the review offers to move a part of an entry")
	}
	moveDevices(c, 409, "staging", "production", "10.60.1.0/24")
	view := moveDevices(c, 200, "staging", "production", "10.60.0.0/16", "10.62.0.1")
	if deviceRow(view, "10.60.0.0/16") != "production console allowed" || w.deviceAllowed("staging", "10.60.1.1") || !w.deviceAllowed("production", "10.60.1.1") {
		t.Fatal("the network did not move as a whole")
	}

	// Something saved inside the network keeps it where it is.
	workers := w.app.Service.Workers
	code, _, err := workers.CreateEnrolment(w.ctx, w.userID("admin"), "agent.example.test", "10.61.3.3", "staging")
	backupOK(t, err)
	defer code.Zero()
	moveDevices(c, 409, "staging", "production", "10.61.0.0/16")
	d, err := workerdouble.New("", "agent.example.test", w.app.CA.Certificate(), w.clk.Now)
	backupOK(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, d.Key)
	backupOK(t, err)
	receipt := vault.SecretString(d.Receipt)
	defer receipt.Zero()
	_, err = workers.Enrol(w.ctx, d.Name, "10.61.3.3", code, receipt, csr)
	backupOK(t, err)
	review := reviewDevices(c, "staging", "remove", "10.61.0.0/16")
	affected := objects(review["affected"])
	if len(affected) != 1 || affected[0]["kind"] != "agent" || affected[0]["host"] != "10.61.3.3" || affected[0]["environment"] != "staging" {
		t.Fatalf("affected: %v", affected)
	}

	// Removal reserves. Release ends the reservation, but never under an agent.
	changeDevices(c, 409, "staging", "release", "10.61.0.0/16")
	changeDevices(c, 200, "staging", "remove", "10.61.0.0/16")
	lineOf(t, reviewDevices(c, "staging", "release", "10.61.0.0/16"), "blocked", "Revoke the agent before releasing the address.")
	changeDevices(c, 409, "staging", "release", "10.61.0.0/16")
	changeDevices(c, 200, "production", "remove", "10.60.0.0/16")
	changeDevices(c, 409, "staging", "release", "10.60.0.0/16")
	changeDevices(c, 409, "lab", "allow", "10.60.0.0/16")
	view = changeDevices(c, 200, "production", "release", "10.60.0.0/16")
	if deviceRow(view, "10.60.0.0/16") != "" || w.count(`SELECT count(*) FROM audit_log WHERE action='device_addresses.release'`) != 1 {
		t.Fatal("the release was not recorded")
	}
	if w.deviceAllowed("production", "10.60.1.1") {
		t.Fatal("a release granted access")
	}
	changeDevices(c, 200, "lab", "allow", "10.60.0.0/16")
}

func TestDeviceReviewReadsWithoutGuessing(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, workers: true})
	for _, role := range []string{"viewer", "operator", "scoped"} {
		w.user(role).must(403, "POST", deviceReviewPath, map[string]any{"environment": "lab", "action": "allow", "addresses": []string{"10.70.0.1"}})
	}
	c := w.admin()
	dns := &addressAnswers{names: map[string][]string{}}
	w.app.Service.Guard.Resolver = dns
	review := reviewDevices(c, "lab", "allow", "10.70.9.4/16", "10.71.0.10-17", "fw.example.test", "https://user:hidden@fw.example.test", "10.71.0.16", "10.72.0.1")
	lines := objects(review["lines"])
	want := []string{"choose", "ready", "blocked", "blocked", "blocked", "ready"}
	for i, status := range want {
		if lines[i]["status"] != status || lines[i]["line"] != float64(i+1) {
			t.Errorf("line %d: %v, want %s", i+1, lines[i], status)
		}
	}
	if !slices.Equal(choiceOf(lines[0], "network"), []string{"10.70.0.0/16"}) || !slices.Equal(choiceOf(lines[0], "address"), []string{"10.70.9.4"}) {
		t.Errorf("host bits: %v", lines[0])
	}
	if got := anyStrings(lines[1]["addresses"]); !slices.Equal(got, []string{"10.71.0.10/31", "10.71.0.12/30", "10.71.0.16/31"}) {
		t.Errorf("range: %v", got)
	}
	if len(anyStrings(review["addresses"])) != 0 {
		t.Error("a review with open lines offers something to confirm")
	}
	if strings.Contains(fmt.Sprint(review), "hidden") || dns.calls.Load() != 0 {
		t.Error("the review repeats what was typed or resolves a name")
	}
	if w.count(`SELECT count(*) FROM device_addresses`) != 0 {
		t.Error("the review saved something")
	}
	for _, body := range []map[string]any{
		{"environment": "lab", "action": "allow", "addresses": []string{}},
		{"environment": "lab", "action": "allow", "addresses": make([]string, 33)},
		{"environment": "test", "action": "allow", "addresses": []string{"10.70.0.1"}},
		{"environment": "lab", "action": "replace", "addresses": []string{"10.70.0.1"}},
		{"environment": "lab", "action": "move", "addresses": []string{"10.70.0.1"}},
		{"environment": "lab", "action": "allow", "fromEnvironment": "staging", "addresses": []string{"10.70.0.1"}},
	} {
		c.must(400, "POST", deviceReviewPath, body)
	}
	// Host bits are not masked on the way in either.
	changeDevices(c, 400, "lab", "allow", "10.70.9.4/16")
	changeDevices(c, 400, "lab", "allow", "10.71.0.10-17")
}

// The limit counts entries. A network is one of them.
func TestDeviceNetworkLimits(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	for part := range 8 {
		var addresses []string
		for i := range 32 {
			addresses = append(addresses, fmt.Sprintf("10.80.%d.0/24", part*32+i))
		}
		changeDevices(c, 200, "lab", "allow", addresses...)
	}
	changeDevices(c, 400, "lab", "allow", "10.81.0.1")
	changeDevices(c, 200, "staging", "allow", "10.81.0.1")
	moveDevices(c, 400, "staging", "lab", "10.81.0.1")
	// One wide network frees the room its parts took.
	view := changeDevices(c, 200, "lab", "allow", "10.80.0.0/16")
	if got := anyStrings(deviceGroup(view, "lab")["allowed"]); !slices.Equal(got, []string{"10.80.0.0/16"}) {
		t.Fatalf("%d entries left", len(got))
	}
	w.restart()
	if !w.deviceAllowed("lab", "10.80.200.1") {
		t.Fatal("lost after a restart")
	}
}

// Rows saved before networks existed keep their meaning, and a restore or a
// changed installation holds a network like a single address.
func TestDeviceNetworksExistingRowsRestoreAndDrift(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `INSERT INTO device_addresses(address,environment,state) VALUES('10.90.0.1','staging','allowed'),('fd12::7','lab','allowed'),('10.90.0.2','production','removed')`)
	backupOK(t, err)
	w.restart()
	c := w.admin()
	view := c.must(200, "GET", deviceAddressPath, nil)
	if deviceRow(view, "10.90.0.1") != "staging console allowed" || deviceRow(view, "fd12::7") != "lab console allowed" || deviceRow(view, "10.90.0.2") != "production console removed" ||
		!w.deviceAllowed("staging", "10.90.0.1") || w.deviceAllowed("staging", "10.90.0.2") || !w.deviceAllowed("lab", "fd12::7") {
		t.Fatal("an existing row changed its meaning")
	}
	changeDevices(c, 200, "staging", "allow", "10.91.0.0/16")
	_, archive := w.copyBackup()
	w.cfg.DeviceAllowCIDRs = []string{"10.10.0.0/16"}
	w.restart()
	if view = w.admin().must(200, "GET", deviceAddressPath, nil); deviceRow(view, "10.91.0.0/16") != "staging console held" || w.deviceAllowed("staging", "10.91.4.4") {
		t.Fatal("a changed installation did not pause the network")
	}
	w.cfg.DeviceAllowCIDRs = nil
	w.restoreFrom(archive)
	c = w.admin()
	if view = c.must(200, "GET", deviceAddressPath, nil); deviceRow(view, "10.91.0.0/16") != "staging console held" || w.deviceAllowed("staging", "10.91.4.4") {
		t.Fatal("a restore did not pause the network")
	}
	changeDevices(c, 409, "staging", "allow", "10.91.0.0/16")
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	changeDevices(c, 409, "lab", "allow", "10.91.4.0/24")
	changeDevices(c, 200, "staging", "allow", "10.91.0.0/16")
	if !w.deviceAllowed("staging", "10.91.4.4") {
		t.Fatal("the reviewed network is not allowed")
	}
}

func TestDeviceNetworksStayInsideTheTenant(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	limits, err := netguard.RestrictedNetworks([]netguard.TenantRange{{Purpose: netguard.PurposeDevice, Environment: "production", Prefix: netip.MustParsePrefix("10.100.0.0/20")}})
	backupOK(t, err)
	w.app.Service.Environments.TenantNetworks = netguard.NewTenantScope(limits)
	c := w.admin()
	for _, network := range []string{"10.100.0.0/16", "10.0.0.0/8", "10.100.16.0/24", "10.101.0.1"} {
		line := lineOf(t, reviewDevices(c, "production", "allow", network), "blocked", "This is outside the networks of this tenant.")
		if strings.Contains(fmt.Sprint(line), "10.100.0.0/20") {
			t.Error("the answer names the range the provider assigned")
		}
		changeDevices(c, 409, "production", "allow", network)
	}
	// What the platform assigned is on the list already.
	lineOf(t, reviewDevices(c, "production", "allow", "10.100.4.0/22"), "blocked", "already assigned 10.100.0.0/20 to this tenant in Production")
	changeDevices(c, 409, "production", "allow", "10.100.4.0/22")
	backupOK(t, w.app.Service.LoadDeviceAddresses(w.ctx))
	if !w.deviceAllowed("production", "10.100.4.4") {
		t.Fatal("an assigned network needs no entry of its own")
	}
	moveDevices(c, 409, "production", "lab", "10.100.4.0/22")
}

// A review never leads to a confirmation that the change itself refuses.
func TestDeviceReviewAgreesWithTheChange(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	const full = "allow at most 256 addresses and networks in one environment"
	for part := range 8 {
		var addresses []string
		for i := range 32 {
			addresses = append(addresses, fmt.Sprintf("10.80.%d.0/24", part*32+i))
		}
		changeDevices(c, 200, "lab", "allow", addresses...)
	}
	changeDevices(c, 200, "staging", "allow", "10.81.0.1", "10.91.0.0/16")
	same := func(status int, words string, change map[string]any) {
		t.Helper()
		view := c.must(200, "GET", deviceAddressPath, nil)
		reviewed := c.must(status, "POST", deviceReviewPath, change)
		body := maps.Clone(change)
		body["revision"] = view["revision"]
		changed := c.must(status, "PUT", deviceAddressPath, confirmed(body))
		if !strings.Contains(fmt.Sprint(reviewed["error"]), words) || reviewed["error"] != changed["error"] {
			t.Errorf("review: %v, change: %v, want %q", reviewed["error"], changed["error"], words)
		}
	}
	same(400, full, map[string]any{"environment": "lab", "action": "allow", "addresses": []string{"10.82.0.1"}})
	same(400, full, map[string]any{"environment": "lab", "fromEnvironment": "staging", "action": "move", "addresses": []string{"10.81.0.1"}})
	// Two entries go, two come: exactly full is allowed.
	review := reviewDevices(c, "lab", "allow", "10.80.0.0/23", "10.82.0.1")
	if len(objects(review["replaces"])) != 2 {
		t.Fatalf("replaces: %v", review["replaces"])
	}
	changeDevices(c, 200, "lab", "allow", anyStrings(review["addresses"])...)
	same(400, full, map[string]any{"environment": "lab", "action": "allow", "addresses": []string{"10.82.0.2"}})

	_, archive := w.copyBackup()
	w.restoreFrom(archive)
	c = w.admin()
	paused := map[string]any{"environment": "staging", "action": "allow", "addresses": []string{"10.91.0.0/16"}}
	same(409, "restore", paused)
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	c.must(200, "POST", deviceReviewPath, paused)
}

// What the review offers instead of an overlap can be added as it is.
func TestDeviceReviewOffersOnlyWhatCanBeAdded(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	changeDevices(c, 200, "production", "allow", "fd00:ec2::255", "10.20.4.0/24")
	changeDevices(c, 200, "staging", "allow", "10.20.5.0/24")

	line := lineOf(t, reviewDevices(c, "lab", "allow", "fd00:ec2::254/127"), "blocked", "belongs to Production")
	if got := choiceOf(line, "without"); got != nil {
		t.Errorf("offered a protected address: %v", got)
	}
	rest := choiceOf(lineOf(t, reviewDevices(c, "lab", "allow", "fd00:ec2::254/126"), "blocked", ""), "without")
	if !slices.Equal(rest, []string{"fd00:ec2::256/127"}) {
		t.Errorf("rest beside a protected address: %v", rest)
	}
	// 10.20.5.0/24 is allowed in Staging already, so it is not offered again.
	rest = choiceOf(lineOf(t, reviewDevices(c, "staging", "allow", "10.20.0.0/21"), "blocked", ""), "without")
	if !slices.Equal(rest, []string{"10.20.0.0/22", "10.20.6.0/23"}) {
		t.Errorf("rest beside an allowed entry: %v", rest)
	}
	if got := anyStrings(reviewDevices(c, "staging", "allow", rest...)["addresses"]); !slices.Equal(got, rest) {
		t.Errorf("the offered networks fail their own review: %v", got)
	}

	limits, err := netguard.RestrictedNetworks([]netguard.TenantRange{
		{Purpose: netguard.PurposeDevice, Environment: "production", Prefix: netip.MustParsePrefix("10.100.0.0/24")},
		{Purpose: netguard.PurposeDevice, Environment: "lab", Prefix: netip.MustParsePrefix("10.100.0.0/24")}})
	backupOK(t, err)
	changeDevices(c, 200, "lab", "allow", "10.100.0.10")
	w.app.Service.Environments.TenantNetworks = netguard.NewTenantScope(limits)
	backupOK(t, w.app.Service.LoadDeviceAddresses(w.ctx)) // as after every change of the networks
	line = lineOf(t, reviewDevices(c, "production", "allow", "10.100.0.0-10.100.1.127"), "blocked", "")
	if got := choiceOf(line, "without"); got != nil {
		t.Errorf("offered networks outside the tenant: %v", got)
	}
}

// A private certificate authority is no device. A Production network may
// contain it, a test network may not, and the address alone is never listed.
func TestDeviceNetworkWithPrivateCertificateAuthority(t *testing.T) {
	const ca, reserved = "10.227.45.17", "10.227.45.17 is reserved for a private certificate authority."
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.cfg.PrivateACMEDirectories = map[string]string{"https://" + ca + ":8443/acme/team/directory": ca}
	w.restart()
	c := w.admin()
	for _, env := range []string{"production", "staging", "lab"} {
		lineOf(t, reviewDevices(c, env, "allow", ca), "blocked", reserved)
		changeDevices(c, 409, env, "allow", ca)
	}
	for _, env := range []string{"staging", "lab"} {
		lineOf(t, reviewDevices(c, env, "allow", "10.227.0.0/16"), "blocked", reserved)
		changeDevices(c, 409, env, "allow", "10.227.0.0/16")
	}
	changeDevices(c, 200, "production", "allow", "10.227.0.0/16")
	moveDevices(c, 409, "production", "lab", "10.227.0.0/16")
	moveDevices(c, 409, "production", "staging", "10.227.0.0/16")
	w.restart()
	if !w.deviceAllowed("production", "10.227.4.4") {
		t.Fatal("the network did not survive a restart")
	}
}

// An agent adopted from an unlisted address keeps the review of that one
// address. No change of the list may bring it back without saying so.
func TestDeviceNetworksAndAnAdoptedAgent(t *testing.T) {
	const ip, network = "10.130.0.9", "10.130.0.0/16"
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, workers: true})
	c := w.admin()
	d, err := workerdouble.New("", "edge.example.test", w.app.CA.Certificate(), w.clk.Now)
	backupOK(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, d.Key)
	backupOK(t, err)
	receipt := vault.SecretString(d.Receipt)
	defer receipt.Zero()
	_, err = w.app.Service.Workers.RequestAdoption(w.ctx, d.Name, ip, receipt, csr)
	backupOK(t, err)
	host := objects(c.must(200, "GET", "/api/v1/hosts", nil)["hosts"])[0]
	path := "/api/v1/hosts/" + str(host["id"])
	w.singleUse(c, approval.ActionConfirmWorker, [2]string{"worker_host", str(host["id"])}, [2]string{approval.AdoptionEnvironmentType, "lab"})
	c.must(200, "POST", path+"/confirm", map[string]string{"fingerprint": str(host["fingerprint"]), "environment": "lab"})
	if w.count(`SELECT count(*) FROM worker_hosts WHERE reviewed_address=? AND environment='lab' AND state='active'`, ip) != 1 {
		t.Fatal("the agent was not adopted with its reviewed address")
	}
	admitted := func(want bool) {
		t.Helper()
		if got := w.app.Service.WorkerSourceAllowed("lab", ip, ip) == nil; got != want {
			t.Fatalf("agent admitted: %v, want %v", got, want)
		}
	}
	affects := func(review map[string]any) {
		t.Helper()
		if got := objects(review["affected"]); len(got) != 1 || got[0]["kind"] != "agent" || got[0]["host"] != ip {
			t.Fatalf("the review does not name the agent: %v", got)
		}
	}
	admitted(true)
	changeDevices(c, 409, "production", "allow", network)
	affects(reviewDevices(c, "lab", "allow", ip))
	changeDevices(c, 200, "lab", "allow", ip)
	w.restart() // an entry with a saved use has to load
	c = w.admin()
	admitted(true)
	affects(reviewDevices(c, "lab", "remove", ip))
	changeDevices(c, 200, "lab", "remove", ip)
	admitted(false)
	changeDevices(c, 409, "lab", "release", ip)
	moveDevices(c, 409, "lab", "production", ip)
	changeDevices(c, 409, "production", "allow", network)
	admitted(false)

	// A wider network admits it again, and the review says both.
	review := reviewDevices(c, "lab", "allow", network)
	affects(review)
	if got := objects(review["replaces"]); len(got) != 1 || got[0]["address"] != ip || got[0]["state"] != "removed" {
		t.Fatalf("replaces: %v", got)
	}
	changeDevices(c, 200, "lab", "allow", network)
	admitted(true)
	moveDevices(c, 409, "lab", "production", network)
	changeDevices(c, 200, "lab", "remove", network)
	admitted(false)
	changeDevices(c, 409, "lab", "release", network)
	c.must(204, "POST", path+"/revoke", typedName(d.Name))
	changeDevices(c, 200, "lab", "release", network)
}
