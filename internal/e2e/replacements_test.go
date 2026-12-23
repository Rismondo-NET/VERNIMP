package e2e_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func init() {
	minimumRole["POST /api/v1/consumers/{id}/move"] = "admin"
	registerEndpointChecks(beforeSignOut, "Address corrections", func(w *world, c *client) {
		move := prepareMove(w, c)
		move["replacementName"] = "Prepared consumer"
		c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/move", move)
	})
}

func prepareMove(w *world, c *client) map[string]any {
	old, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID)
	if err != nil {
		w.t.Fatal(err)
	}
	in := map[string]any{"name": "Alternate port", "adapter": old.Adapter, "host": old.Host, "port": 2, "environment": old.Environment, "allowLoopback": true}
	c.must(400, "POST", "/api/v1/connection-profiles", in)
	in["pins"] = []string{w.dev.FactoryPin()}
	c.must(400, "POST", "/api/v1/connection-profiles", in)
	in["token"] = store.NewID("test")
	target := id(w, c.must(201, "POST", "/api/v1/connection-profiles", in))
	next, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), target)
	if err != nil || next.AuthSecretID == old.AuthSecretID || next.DeviceIdentity != "" {
		w.t.Fatal("destination inherited a credential or identity", err)
	}
	return map[string]any{"ownerTeamId": "", "environment": old.Environment, "currentConnectionProfileId": w.connID, "connectionProfileId": target}
}

func TestChangingManagementPortKeepsTheDevice(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/credential"
	// Simulate an existing device whose management listener has moved.
	w.exec("UPDATE connection_profiles SET port=2 WHERE id=?", w.connID)
	old := w.profile(w.connID)
	writes := len(w.dev.Writes())
	change := map[string]any{"host": old.Host, "current": old.Port, "port": w.dev.Port}
	body := map[string]any{"token": w.dev.Token, "portChange": change}
	w.user("operator").must(403, "PUT", path, body)
	change["current"] = 3
	c.must(409, "PUT", path, body)
	change["current"] = old.Port
	if err := w.app.Service.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "connection_profile", w.connID, deploy.ConditionDeviceIdentity, "The old listener changed"); err != nil {
		t.Fatal(err)
	}
	right := w.dev.Serial()
	w.dev.SetSerial("OTHER-DEVICE")
	c.must(409, "PUT", path, body)
	w.dev.SetSerial(right)
	if !slices.Contains(w.openAlerts(), deploy.ConditionDeviceIdentity) || !reflect.DeepEqual(old, w.profile(w.connID)) {
		t.Fatal("wrong listener changed the profile")
	}
	w.exec(`CREATE TRIGGER refuse_port_audit BEFORE INSERT ON audit_log WHEN NEW.action='connection_profile.port_changed'
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	c.must(500, "PUT", path, body)
	if !slices.Contains(w.openAlerts(), deploy.ConditionDeviceIdentity) || !reflect.DeepEqual(old, w.profile(w.connID)) {
		t.Fatal("failed audit changed the profile or its alert")
	}
	w.exec("DROP TRIGGER refuse_port_audit")
	c.must(204, "PUT", path, body)
	now := w.profile(w.connID)
	if slices.Contains(w.openAlerts(), deploy.ConditionDeviceIdentity) || now.Port != w.dev.Port || now.DeviceIdentity != old.DeviceIdentity || now.AuthSecretID == old.AuthSecretID || len(w.dev.Writes()) != writes || w.auditActions()["connection_profile.port_changed"] != 1 {
		t.Fatal("port change lost the device or changed the target")
	}
	c.must(409, "PUT", path, body)
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
}

func TestCorrectionsPreserveTheOriginalAndNeedFreshApproval(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c, op := w.admin(), w.user("operator")
	certPath, consumerPath := "/api/v1/certificates/"+w.certID, "/api/v1/consumers/"+w.consumerID
	oldCert, oldConsumer := w.get(certPath), w.get(consumerPath)
	ca, dev := w.outbound()
	move := prepareMove(w, c)
	bare := *c
	bare.csrf = ""
	for _, client := range []*client{op, &bare} {
		client.must(403, "POST", consumerPath+"/move", move)
	}
	c.must(409, "POST", consumerPath+"/move", move)
	move["replacementName"] = "Spare"
	key := map[string]string{"Idempotency-Key": "move-test"}
	status, out := c.do("POST", consumerPath+"/move", move, key)
	if status != 201 {
		t.Fatalf("move: %d %v", status, out)
	}
	replay, again := c.do("POST", consumerPath+"/move", move, key)
	if replay != 201 || again["id"] != out["id"] {
		t.Fatal("a replay created another consumer")
	}
	next := w.get("/api/v1/consumers/" + id(w, out))
	if next["connectionProfileId"] != move["connectionProfileId"] || next["paused"] != true || len(objects(next["bindings"])) != 0 {
		t.Fatal("replacement inherited links")
	}
	originalBinding := objects(oldConsumer["bindings"])[0]
	w.refusedFor(c, "POST", "/api/v1/consumers/"+id(w, out)+"/bindings", map[string]any{
		"certificateId": w.certID, "kind": originalBinding["kind"],
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.Port, "sni": "fw.lab.example.test"}},
	}, "single-use")
	after := w.get(certPath)
	if !reflect.DeepEqual(oldCert["versions"], after["versions"]) || !reflect.DeepEqual(oldCert["names"], after["names"]) ||
		!reflect.DeepEqual(oldConsumer["bindings"], w.get(consumerPath)["bindings"]) || w.get(consumerPath)["connectionProfileId"] != w.connID {
		t.Fatal("original changed")
	}
	unused := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Unused", "adapter": oldConsumer["adapterType"], "connectionProfileId": w.connID}))
	delete(move, "replacementName")
	route := "/api/v1/consumers/" + unused + "/move"
	if got := c.must(200, "POST", route, move); got["id"] != unused || w.get("/api/v1/consumers/" + unused)["connectionProfileId"] != move["connectionProfileId"] {
		t.Fatal("unused consumer did not move")
	}
	c.must(409, "POST", route, move)
	if w.auditActions()["consumer.moved"] != 1 {
		t.Fatal("expected exactly one direct move in audit history")
	}
	if ca2, dev2 := w.outbound(); ca != ca2 || dev != dev2 {
		t.Fatalf("corrections contacted the issuer or device: %d %d", ca2-ca, dev2-dev)
	}
}

func TestReplacementKeepsRetiredHistory(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false)
	w.issue()
	dep := w.refuseCredential()
	c := w.admin()
	path := "/api/v1/consumers/" + w.consumerID
	c.must(204, "DELETE", path+"/bindings/"+w.bindingID, nil)
	w.expect(w.get("/api/v1/deployments/"+id(w, dep)), "retired", true)
	actions := w.get(path)["actions"].(map[string]any)
	w.expect(actions["remove"].(map[string]any), "allowed", true)
	w.expect(actions["move"].(map[string]any), "allowed", false)
	move := prepareMove(w, c)
	c.must(409, "POST", path+"/move", move)
	move["replacementName"] = "Spare"
	c.must(201, "POST", path+"/move", move)
	w.expect(w.get(path), "connectionProfileId", w.connID)
	w.expect(w.get("/api/v1/deployments/"+id(w, dep)), "consumerId", w.consumerID)
}
