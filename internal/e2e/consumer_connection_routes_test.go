package e2e_test

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/vernimpconsole"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	registerEndpointChecks(beforeSignOut, "connection editing", func(w *world, c *client) {
		const collection = "/api/v1/connection-profiles"
		connection := id(w, c.must(201, "POST", collection, map[string]any{
			"name": "unused lab connection", "adapter": fortios.Type, "environment": "lab",
			"host": w.dev.Host, "port": 1, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": true,
		}))
		path := collection + "/" + connection
		c.must(204, "PATCH", path, map[string]any{"name": "renamed lab connection"})
		c.must(204, "DELETE", path, map[string]any{"confirmName": "renamed lab connection"})
	})
}

func TestConsumerConnectionRoutesAfterRejectedConsumer(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	connection := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "lab firewall", "adapter": fortios.Type, "host": w.dev.Host, "port": w.dev.Port, "environment": "lab",
		"pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token, "allowLoopback": true,
	}))
	consumer := map[string]any{"name": "lab consumer", "adapter": hostagent.Type, "connectionProfileId": connection, "environment": "lab"}
	c.must(400, "POST", "/api/v1/consumers", consumer)
	if got := objects(c.must(200, "GET", "/api/v1/consumers", nil)["consumers"]); len(got) != 0 {
		t.Fatalf("the rejected consumer was saved: %v", got)
	}
	profiles := objects(c.must(200, "GET", "/api/v1/connection-profiles", nil)["connectionProfiles"])
	if len(profiles) != 1 || profiles[0]["id"] != connection {
		t.Fatal("the connection list lost the connection after the consumer was rejected")
	}
	if _, leaked := profiles[0]["token"]; leaked {
		t.Fatal("the connection list includes a credential field")
	}
	pins := c.must(200, "GET", "/api/v1/connection-profiles/"+connection+"/pins", nil)["pins"].([]any)
	if len(pins) != 1 || pins[0] != w.dev.FactoryPin() {
		t.Fatal("the pinned keys route did not return the saved pin")
	}
	consumer["adapter"] = fortios.Type
	for _, environment := range []string{"production", "qa"} {
		consumer["environment"] = environment
		rejected := c.must(400, "POST", "/api/v1/consumers", consumer)
		w.expectCause(rejected["cause"], "consumer_environment_mismatch", "warning")
	}
	for i, name := range []string{"first consumer", "second consumer", "third consumer"} {
		consumer["name"] = name
		switch i {
		case 0:
			delete(consumer, "environment")
		case 1:
			consumer["environment"] = "lab"
		case 2:
			consumer["environment"] = ""
		}
		consumerID := id(w, c.must(201, "POST", "/api/v1/consumers", consumer))
		detail := c.must(200, "GET", "/api/v1/consumers/"+consumerID, nil)
		w.expect(detail, "connection", net.JoinHostPort(w.dev.Host, strconv.Itoa(w.dev.Port)))
		w.expect(detail, "adapterType", fortios.Type)
		w.expect(detail, "environment", "lab")
	}
}

func TestConnectionProfileDeletionClosesAlerts(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	const collection = "/api/v1/connection-profiles"
	connection := id(w, c.must(201, "POST", collection, map[string]any{
		"name": "unused connection", "adapter": vernimpconsole.Type, "environment": "lab",
	}))
	conditions := []string{backup.ConditionNotContacted, deploy.ConditionDeviceIdentity,
		store.StatusCredentialRejected, cause.CertificateRegistrationUnconfirmed, "connection_certificate_expiry"}
	for _, condition := range conditions {
		if err := w.app.Service.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "connection_profile", connection, condition, "connection test alert"); err != nil {
			t.Fatal(err)
		}
	}
	c.must(409, "DELETE", collection+"/"+connection, map[string]any{"confirmName": "wrong name"})
	for _, condition := range conditions {
		w.expect(w.alertFor(condition), "state", "open")
	}
	c.must(204, "DELETE", collection+"/"+connection, map[string]any{"confirmName": "unused connection"})
	rows, err := w.app.Service.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	closed := map[string]any{}
	for _, row := range rows {
		if row.Action == "alert.closed" && row.ObjectType == "connection_profile" && row.ObjectID == connection {
			closed[row.Detail["condition"].(string)] = row.Detail["reason"]
		}
	}
	for _, condition := range conditions {
		w.expect(w.alertFor(condition), "state", "closed")
		w.expect(closed, condition, audit.ObjectRemoved)
	}
}

type connectionEditResolver func(context.Context, string, string) ([]netip.Addr, error)

func (r connectionEditResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return r(ctx, network, host)
}

func TestConnectionProfileEditRefusesConcurrentReclassification(t *testing.T) {
	w := newWorldWith(t, worldOptions{labNetworks: []string{"10.250.43.0/24", "127.0.0.0/8"}, stagingDevices: []string{"10.250.44.0/24"}})
	c := w.admin()
	w.app.Service.Guard.Resolver = connectionEditResolver(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.250.43.10")}, nil
	})
	connection := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "firewall", "adapter": fortios.Type, "environment": "lab", "host": "firewall.example.test",
		"port": 443, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token,
	}))
	// This resolver stands in for the outside address check. Its update commits
	// after the edit reads the old row and before the edit opens its transaction.
	w.app.Service.Guard.Resolver = connectionEditResolver(func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		if _, err := w.app.DB.SQL().ExecContext(ctx, `UPDATE connection_profiles SET environment='production' WHERE id=?`, connection); err != nil {
			return nil, err
		}
		return []netip.Addr{netip.MustParseAddr("10.250.44.10")}, nil
	})
	rejected := c.must(409, "PATCH", "/api/v1/connection-profiles/"+connection, map[string]any{"name": "stale edit", "environment": "staging"})
	w.expectCause(rejected["cause"], "connection_changed", "warning")
	p, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), connection)
	if err != nil || p.Environment != "production" || p.Name != "firewall" {
		t.Fatalf("concurrent edit was overwritten: %q, %q (%v)", p.Environment, p.Name, err)
	}
}

func TestConnectionProfileCannotLowerEnvironmentBelowBoundCertificate(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.cfg.Listen = "127.0.0.1:8443"
	w.restart()
	w.configure(options{noBinding: true, certEnvironment: "staging"})
	c := w.admin()
	bindReclassifiableConsole(w, c)
	path := "/api/v1/connection-profiles/" + w.connID
	c.must(204, "PATCH", path, map[string]any{"environment": "staging"})
	rejected := c.must(409, "PATCH", path, map[string]any{"environment": "lab"})
	w.expectCause(rejected["cause"], "connection_in_use_by_higher_environment", "warning")
	w.expect(c.must(200, "GET", "/api/v1/consumers/"+w.consumerID, nil), "environment", "staging")
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	c.must(204, "PATCH", path, map[string]any{"environment": "lab"})
	w.expect(c.must(200, "GET", "/api/v1/consumers/"+w.consumerID, nil), "environment", "lab")
}

func TestConnectionProfileQueuedDeliveryChecksProductionReclassification(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.cfg.Listen = "127.0.0.1:8443"
	w.restart()
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	c := w.admin()
	bindReclassifiableConsole(w, c)
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/deploy", map[string]any{"bindingId": w.bindingID})
	jobs := w.jobsOfKind(deploy.Kind)
	if len(jobs) != 1 || jobs[0]["state"] != "queued" {
		t.Fatalf("expected one queued delivery job: %v", jobs)
	}
	jobID := jobs[0]["id"].(string)
	c.must(204, "PATCH", "/api/v1/connection-profiles/"+w.connID, map[string]any{"environment": "production"})
	// Match the reclassified connection so it is the approval gate that
	// stops this job. The server and all test traffic stay on loopback.
	w.cfg.Listen = "10.13.0.4:8443"
	w.cfg.DeviceAllowCIDRs = []string{"10.13.0.4"}
	w.restart()
	if _, err := w.app.Engine.Tick(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.app.Engine.Wait()
	job, err := w.app.Engine.Job(w.ctx, jobID)
	if err != nil {
		t.Fatal(err)
	}
	if job.State != "needs_attention" || job.CauseCode != cause.ApprovalMissing || !strings.Contains(job.LastError, "connection profile "+w.connID) {
		t.Fatalf("queued delivery did not stop for approval: %s (%s), %s", job.State, job.CauseCode, job.LastError)
	}
}

func bindReclassifiableConsole(w *world, c *client) {
	w.t.Helper()
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "reclassifiable console", "adapter": vernimpconsole.Type, "environment": "lab",
	}))
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "reclassifiable consumer", "adapter": vernimpconsole.Type, "connectionProfileId": w.connID,
	}))
	w.bindingID = w.bindKind(vernimpconsole.KindName, map[string]string{vernimpconsole.ParamName: "console.lab.example.test"},
		[]endpoint{{w.dev.Port, "console.lab.example.test"}})
}

func TestCertificateEnvironmentFollowsCAAndDNS(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	const path = "/api/v1/certificates"
	body := map[string]any{"name": "environment check", "names": []string{"env.lab.example.test"}, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab"}
	// Raise the fixture profiles without contacting another issuer or resolver.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE ca_profiles SET environment='staging' WHERE id=?`, w.caID); err != nil {
		t.Fatal(err)
	}
	rejected := c.must(400, "POST", path, body)
	w.expect(rejected["cause"].(map[string]any), "code", "certificate_environment_too_low")
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE dns_profiles SET environment='production' WHERE id=?`, w.dnsID); err != nil {
		t.Fatal(err)
	}
	body["environment"] = "staging"
	rejected = c.must(400, "POST", path, body)
	w.expect(rejected["cause"].(map[string]any), "code", "certificate_environment_too_low")
	delete(body, "environment")
	created := id(w, c.must(201, "POST", path, body))
	w.expect(c.must(200, "GET", path+"/"+created, nil), "environment", "production")
}

func TestConnectionProfileEditAndDelete(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	const collection = "/api/v1/connection-profiles"
	create := map[string]any{"name": "console connection", "adapter": vernimpconsole.Type, "environment": "lab"}
	id := id(w, c.must(201, "POST", collection, create))
	path := collection + "/" + id
	w.user("operator").must(403, "PATCH", path, map[string]any{"name": "denied"})
	w.user("operator").must(403, "DELETE", path, map[string]any{"confirmName": "console connection"})
	c.must(204, "PATCH", path, map[string]any{"name": "updated connection", "environment": "staging"})
	c.must(409, "DELETE", path, map[string]any{"confirmName": "console connection"})
	c.must(204, "DELETE", path, map[string]any{"confirmName": "updated connection"})
	id = c.must(201, "POST", collection, create)["id"].(string)
	path = collection + "/" + id
	for _, name := range []string{"first console", "second console"} {
		c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": name, "adapter": vernimpconsole.Type, "connectionProfileId": id})
	}
	c.must(204, "PATCH", path, map[string]any{"name": "shared connection", "environment": "production"})
	consumers := objects(c.must(200, "GET", "/api/v1/consumers", nil)["consumers"])
	for _, consumer := range consumers {
		w.expect(consumer, "environment", "production")
	}
	c.must(409, "PATCH", path, map[string]any{"environment": "staging"})
	c.must(409, "DELETE", path, map[string]any{"confirmName": "shared connection"})
}
