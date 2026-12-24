package e2e_test

import (
	"crypto/rand"
	"crypto/x509"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/truenas"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/entradouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const deviceAddressPath = "/api/v1/settings/device-addresses"

func deviceEdit(view map[string]any, env, action string, ips ...string) map[string]any {
	return map[string]any{"revision": view["revision"], "environment": env, "action": action, "addresses": ips}
}

func deviceGroup(view map[string]any, env string) map[string]any {
	return view["environments"].(map[string]any)[env].(map[string]any)
}

func init() {
	registerEndpointChecks(beforeSignOut, "device addresses", func(w *world, c *client) {
		c.must(200, "GET", deviceAddressPath, nil)
		view := c.must(200, "POST", deviceAddressPath+"/check", map[string]any{"environment": "staging", "host": "10.19.28.3"})
		c.must(200, "POST", deviceAddressPath+"/review", map[string]any{"environment": "staging", "action": "allow", "addresses": []string{"10.19.28.3"}})
		c.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "staging", "allow", "10.19.28.3")))
	})
}

func TestDeviceAddressesLiveAndDurable(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, workers: true, productionDevices: []string{"10.250.11.0/24"}})
	admin := w.admin()
	dns := &addressAnswers{names: map[string][]string{"device.example.test": {"10.250.11.8", "10.250.12.3", "fd00:250::4"}}}
	w.app.Service.Guard.Resolver = dns
	query := map[string]any{"environment": "production", "host": "device.example.test"}
	bad := maps.Clone(query)
	bad["token"] = w.dev.Token
	admin.must(400, "POST", deviceAddressPath+"/check", bad)
	for _, role := range []string{"viewer", "operator", "scoped"} {
		user := w.user(role)
		user.must(403, "GET", deviceAddressPath, nil)
		user.must(403, "POST", deviceAddressPath+"/check", query)
		user.must(403, "PUT", deviceAddressPath, nil)
	}
	if dns.calls.Load() != 0 {
		t.Fatal("resolved before validating caller and input")
	}
	view := admin.must(200, "POST", deviceAddressPath+"/check", query)
	answers := objects(view["answers"])
	if len(answers) != 3 || answers[0]["status"] != "allowed" || answers[1]["status"] != "available" || answers[2]["address"] != "fd00:250::4" || dns.calls.Load() != 1 {
		t.Fatal("check did not use all addresses of one server answer")
	}
	input := map[string]any{"name": "Private device", "adapter": fortios.Type, "host": "device.example.test", "port": 443, "environment": "production", "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token}
	admin.must(403, "POST", "/api/v1/connection-profiles", input)
	first := confirmed(deviceEdit(view, "production", "allow", "10.250.12.3"))
	saved := admin.must(200, "PUT", deviceAddressPath, first)
	admin.must(200, "PUT", deviceAddressPath, first)
	if w.count(`SELECT count(*) FROM audit_log WHERE action='device_addresses.allow' AND json_extract(detail,'$.authentication')='password'`) != 1 {
		t.Fatal("grant was not audited exactly once")
	}
	admin.must(409, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "production", "allow", "10.250.12.4")))
	admin.must(403, "POST", "/api/v1/connection-profiles", input)
	saved = admin.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(saved, "production", "allow", "fd00:250::4")))
	group := deviceGroup(saved, "production")
	if !slices.Equal(anyStrings(group["installed"]), []string{"10.250.11.0/24"}) || len(anyStrings(group["allowed"])) != 2 {
		t.Fatal("lost earlier entries")
	}
	admin.must(201, "POST", "/api/v1/connection-profiles", input)
	admin.must(409, "PUT", deviceAddressPath, confirmed(deviceEdit(saved, "production", "remove", "10.250.12.3")))
	if w.dev.Calls("") != 0 {
		t.Fatal("a settings operation contacted a device")
	}
	check := func(want bool) {
		t.Helper()
		addr := netip.MustParseAddr("10.250.12.3")
		p := w.app.Deployer.Environments.DevicePolicy("production", false)
		if (p.Check("", addr) == nil) != want || (w.app.Service.Workers.CheckAddress("production", addr.String()) == nil) != want ||
			w.app.Service.WorkerSourceAllowed("lab", addr.String(), addr.String()) == nil ||
			p.Check("", netip.MustParseAddr("64:ff9b::afa:c03")) == nil ||
			p.Check("", netip.MustParseAddr("10.250.12.4")) == nil {
			t.Fatal("unexpected live list or reviewed worker bypass")
		}
	}
	check(true)
	w.restart()
	check(true)
	admin = w.admin()
	current := admin.must(200, "GET", deviceAddressPath, nil)
	if len(objects(deviceGroup(current, "production")["uses"])) != 1 {
		t.Fatal("connection missing from impact")
	}
	pinned := w.app.Service.Guard.Dialer(w.app.Deployer.Environments.DevicePolicy("production", false))
	backupOK(t, pinned.Pin(w.ctx, "10.250.12.3"))
	current = admin.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(current, "staging", "allow", "10.19.28.3")))
	backupOK(t, pinned.Pin(w.ctx, "10.250.12.3"))
	removed := admin.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(current, "production", "remove", "10.250.12.3")))
	if pinned.Pin(w.ctx, "10.250.12.3") == nil {
		t.Fatal("old pin survived withdrawal")
	}
	check(false)
	admin.must(409, "PUT", deviceAddressPath, confirmed(deviceEdit(removed, "lab", "allow", "10.250.12.3")))
	w.restart()
	check(false)
}

func TestDeviceAddressesRefusalsAndRollback(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, labNetworks: []string{"10.14.0.0/16"}, productionDevices: []string{"10.15.0.0/16"}})
	c := w.admin()
	view := c.must(200, "GET", deviceAddressPath, nil)
	grant := deviceEdit(view, "lab", "allow", "10.16.0.2")
	w.askAgain("always")
	c.must(400, "PUT", deviceAddressPath, grant)
	c.must(403, "PUT", deviceAddressPath, with(grant, "ownPassword", "wrong"))
	c.must(400, "PUT", deviceAddressPath, with(grant, "confirmWithSession", true))
	for _, s := range []string{"10.0.0.0/8", "10.12.5.3/32", "private.example.test", "127.0.0.1", "::1", "100.64.0.2", "fe80::1", "169.254.169.254", "8.8.8.8", "fd00:ec2::254", "::ffff:10.1.1.1", "fd00::1%dev", "64:ff9b::a01:101", "0.0.0.0", "10.16.0.2"} {
		c.must(400, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "lab", "allow", "10.16.0.2", s)))
	}
	c.must(400, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "lab", "allow", make([]string, 33)...)))
	c.must(409, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "lab", "allow", "10.15.0.2")))
	c.must(409, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "lab", "remove", "10.14.0.2")))
	service := w.app.Service
	if _, err := service.As(lifecycle.Actor{ID: w.userID("admin"), Role: authz.Admin}).ChangeDeviceAddresses(w.ctx, lifecycle.DeviceAddressChange{
		Revision: view["revision"].(string), Environment: "lab", Action: "allow", Addresses: []string{"10.16.0.2"},
	}); err == nil {
		t.Fatal("accepted a direct call without proof")
	}
	_, err := w.app.DB.SQL().ExecContext(w.ctx, `CREATE TRIGGER refuse_address_audit BEFORE INSERT ON audit_log WHEN NEW.action='device_addresses.allow'
      BEGIN SELECT RAISE(ABORT,'audit failure'); END`)
	backupOK(t, err)
	c.must(500, "PUT", deviceAddressPath, confirmed(grant))
	if w.count("SELECT count(*) FROM device_addresses") != 0 || service.Environments.Devices("lab").Allows("", netip.MustParseAddr("10.16.0.2")) {
		t.Fatal("failed change left a persistent or live grant")
	}
}

func TestDeviceAddressesRestoreAndConfigDrift(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	view := c.must(200, "GET", deviceAddressPath, nil)
	grant := confirmed(deviceEdit(view, "staging", "allow", "10.17.0.5"))
	c.must(200, "PUT", deviceAddressPath, grant)
	_, archive := w.copyBackup()
	held := func() map[string]any {
		t.Helper()
		view := w.admin().must(200, "GET", deviceAddressPath, nil)
		if len(anyStrings(deviceGroup(view, "staging")["held"])) != 1 || w.app.Service.WorkerSourceAllowed("staging", "10.17.0.5", "10.17.0.5") == nil {
			t.Fatal("a held address was not reserved and suspended")
		}
		return view
	}
	w.cfg.DeviceAllowCIDRs = []string{"10.10.0.0/16"}
	w.restart()
	held()
	w.cfg.DeviceAllowCIDRs = nil
	w.restart()
	held()
	w.restoreFrom(archive)
	view = held()
	c = w.admin()
	c.must(409, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "staging", "allow", "10.17.0.5")))
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true})
	held()
	c.must(409, "PUT", deviceAddressPath, grant)
	c.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "staging", "allow", "10.17.0.5")))
}

func TestDeviceAddressesDirectoryConfirmationBoundToSelection(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	change := deviceEdit(c.must(200, "GET", deviceAddressPath, nil), "production", "allow", "10.11.5.3")
	proof, _ := confirm(w, d, c, deviceAddressPath+"/reauth", change, entradouble.Admin)
	change["reauthId"] = proof
	c.must(403, "PUT", deviceAddressPath, with(change, "environment", "lab"))
	c.must(403, "PUT", deviceAddressPath, with(change, "addresses", []string{"10.11.5.4"}))
	c.must(200, "PUT", deviceAddressPath, change)
	c.must(403, "PUT", deviceAddressPath, change)
}

func TestDeviceAddressesOneConcurrentWriterAndWithdrawnAgent(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, workers: true})
	c, other := w.admin(), w.admin()
	view := c.must(200, "GET", deviceAddressPath, nil)
	out := make(chan int, 2)
	const ip = "10.77.88.99"
	for i, admin := range []*client{c, other} {
		env := []string{"production", "lab"}[i]
		go func() {
			status, _ := admin.do("PUT", deviceAddressPath, confirmed(deviceEdit(view, env, "allow", ip)), nil)
			out <- status
		}()
	}
	statuses := []int{<-out, <-out}
	slices.Sort(statuses)
	if !slices.Equal(statuses, []int{200, 409}) {
		t.Fatalf("concurrent writers returned %v", statuses)
	}
	env := "production"
	workers := w.app.Service.Workers
	if workers.CheckAddress("lab", ip) == nil {
		env = "lab"
	}
	code, _, err := workers.CreateEnrolment(w.ctx, w.userID("admin"), "agent.example.test", ip, env)
	backupOK(t, err)
	defer code.Zero()
	d, err := workerdouble.New("", "agent.example.test", w.app.CA.Certificate(), w.clk.Now)
	backupOK(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, d.Key)
	backupOK(t, err)
	receipt := vault.SecretString(d.Receipt)
	defer receipt.Zero()
	c.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(c.must(200, "GET", deviceAddressPath, nil), env, "remove", ip)))
	if _, err := workers.Enrol(w.ctx, d.Name, ip, code, receipt, csr); !errors.Is(err, workerchan.ErrSource) {
		t.Fatalf("old code after removal: %v", err)
	}
	if _, err := workers.RequestAdoption(w.ctx, d.Name, ip, receipt, csr); !errors.Is(err, workerchan.ErrSource) {
		t.Fatalf("adoption after removal: %v", err)
	}
}

func TestDeviceAddressesCorrectStagingForNewConsumer(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true})
	c := w.admin()
	const ip, other, withdrawn = "10.75.40.8", "10.75.40.9", "fd00:7500::10"
	move := func(view map[string]any, ips ...string) map[string]any {
		return with(deviceEdit(view, "production", "move", ips...), "fromEnvironment", "staging")
	}
	view := c.must(200, "GET", deviceAddressPath, nil)
	view = c.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "staging", "allow", ip, other, withdrawn)))
	view = c.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "staging", "remove", withdrawn)))
	// A typo can be fixed even if the administrator already clicked Remove.
	w.app.Service.Guard.Resolver = &addressAnswers{names: map[string][]string{"nas.example.test": {ip, withdrawn}}}
	check := c.must(200, "POST", deviceAddressPath+"/check", map[string]any{"environment": "production", "host": "nas.example.test"})
	if len(objects(check["answers"])) != 2 {
		t.Fatal("missing answers")
	}
	for _, row := range objects(check["answers"]) {
		if row["status"] != "blocked" || row["moveFrom"] != "staging" {
			t.Fatalf("no correction for %v", row)
		}
	}
	old := w.app.Service.Guard.Dialer(w.app.Deployer.Environments.DevicePolicy("staging", false))
	backupOK(t, old.Pin(w.ctx, ip))
	action := move(check, ip, withdrawn)
	w.askAgain("always")
	c.must(400, "PUT", deviceAddressPath, action)
	c.must(403, "PUT", deviceAddressPath, with(action, "ownPassword", "wrong"))
	c.must(400, "PUT", deviceAddressPath, confirmed(with(move(view, ip), "environment", "staging")))
	c.must(409, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "production", "allow", ip)))
	c.must(409, "PUT", deviceAddressPath, confirmed(move(view, ip, "10.75.40.7")))
	w.user("operator").must(403, "PUT", deviceAddressPath, confirmed(action))
	_, err := w.app.DB.SQL().ExecContext(w.ctx, "CREATE TRIGGER stop_move BEFORE INSERT ON audit_log WHEN NEW.action='device_addresses.move' BEGIN SELECT RAISE(ABORT,'audit failure'); END")
	backupOK(t, err)
	c.must(500, "PUT", deviceAddressPath, confirmed(action))
	backupOK(t, old.Pin(w.ctx, ip))
	_, err = w.app.DB.SQL().ExecContext(w.ctx, "DROP TRIGGER stop_move")
	backupOK(t, err)
	out := c.must(200, "PUT", deviceAddressPath, confirmed(action))
	c.must(200, "PUT", deviceAddressPath, confirmed(action))
	if !slices.Equal(anyStrings(deviceGroup(out, "staging")["allowed"]), []string{other}) ||
		!slices.Equal(anyStrings(deviceGroup(out, "production")["allowed"]), []string{ip, withdrawn}) ||
		w.count("SELECT count(*) FROM audit_log WHERE action='device_addresses.move' AND json_extract(detail,'$.fromEnvironment')='staging'") != 1 {
		t.Fatal("wrong lists or audit after correction")
	}
	if old.Pin(w.ctx, ip) == nil || w.app.Service.Workers.CheckAddress("staging", ip) == nil || w.app.Service.Workers.CheckAddress("production", ip) != nil {
		t.Fatal("wrong live permissions")
	}
	c.must(409, "PUT", deviceAddressPath, confirmed(deviceEdit(out, "staging", "allow", ip)))
	w.restart()
	c = w.admin()
	w.app.Service.Guard.Resolver = &addressAnswers{names: map[string][]string{"nas.example.test": {ip, withdrawn}}}
	w.app.Service.Adapters = adapters.NewRegistry(truenas.New())
	profile := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "NAS web", "adapter": truenas.Type, "environment": "production", "host": "nas.example.test", "port": 443, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token}))
	consumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Example NAS", "adapter": truenas.Type, "connectionProfileId": profile}))
	c = w.configureCA(options{certEnvironment: "production"})
	params := map[string]string{}
	w.approvePair(c, w.certID, consumer, truenas.WebUI, params)
	id(w, c.must(201, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": w.certID, "kind": truenas.WebUI, "params": params}))
}

func TestDeviceAddressesReuseInAnotherEnvironment(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, labNetworks: []string{"10.14.0.0/16"}})
	c := w.admin()
	const ip = "10.75.49.87"
	view := c.must(200, "GET", deviceAddressPath, nil)
	view = c.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "production", "allow", ip)))
	for _, pair := range [][2]string{{"production", "lab"}, {"lab", "production"}, {"production", "staging"}, {"staging", "lab"}, {"lab", "staging"}, {"staging", "production"}} {
		from, to := pair[0], pair[1]
		move := with(deviceEdit(view, to, "move", ip), "fromEnvironment", from)
		c.must(409, "PUT", deviceAddressPath, confirmed(with(move, "addresses", []string{"10.14.0.3"})))
		c.must(400, "PUT", deviceAddressPath, confirmed(with(move, "fromEnvironment", "")))
		c.must(400, "PUT", deviceAddressPath, confirmed(with(move, "action", "allow")))
		view = c.must(200, "PUT", deviceAddressPath, confirmed(move))
		if len(anyStrings(deviceGroup(view, from)["allowed"])) != 0 || !slices.Equal(anyStrings(deviceGroup(view, to)["allowed"]), []string{ip}) {
			t.Fatalf("failed to move %s to %s", from, to)
		}
	}
}

func TestDeviceAddressMoveConfirmationBoundToBothEnvironments(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	d := activateDirectory(w)
	c, _ := w.directorySignIn(d, entradouble.Admin)
	admin := w.admin()
	const ip = "10.75.40.10"
	view := admin.must(200, "GET", deviceAddressPath, nil)
	view = admin.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "production", "allow", ip)))
	change := with(deviceEdit(view, "lab", "move", ip), "fromEnvironment", "production")
	proof, _ := confirm(w, d, c, deviceAddressPath+"/reauth", change, entradouble.Admin)
	change["reauthId"] = proof
	c.must(403, "PUT", deviceAddressPath, with(change, "fromEnvironment", "staging"))
	c.must(403, "PUT", deviceAddressPath, with(change, "environment", "staging"))
	c.must(403, "PUT", deviceAddressPath, with(change, "addresses", []string{"10.75.40.11"}))
	c.must(200, "PUT", deviceAddressPath, change)
	c.must(403, "PUT", deviceAddressPath, change)
}

func TestDeviceAddressesMoveRechecksUses(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, workers: true})
	c := w.admin()
	const ip = "10.95.35.9"
	view := c.must(200, "GET", deviceAddressPath, nil)
	view = c.must(200, "PUT", deviceAddressPath, confirmed(deviceEdit(view, "staging", "allow", ip)))
	move := func(v map[string]any) map[string]any {
		return confirmed(with(deviceEdit(v, "production", "move", ip), "fromEnvironment", "staging"))
	}
	code, _, err := w.app.Service.Workers.CreateEnrolment(w.ctx, w.userID("admin"), "agent.example.test", ip, "staging")
	backupOK(t, err)
	defer code.Zero()
	c.must(409, "PUT", deviceAddressPath, move(view))
	check := c.must(200, "POST", deviceAddressPath+"/check", map[string]any{"environment": "production", "host": ip})
	if objects(check["answers"])[0]["moveFrom"] != nil {
		t.Fatal("offered to move an enrolled address")
	}
	c.must(409, "PUT", deviceAddressPath, move(check))
}
