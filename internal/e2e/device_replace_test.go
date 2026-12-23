package e2e_test

import (
	"fmt"
	"io"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

func init() {
	minimumRole["POST /api/v1/connection-profiles/{id}/replacement"] = "admin"
	registerEndpointChecks(beforeSignOut, "Device replacement", func(w *world, c *client) {
		// The device of this world was not exchanged. Another one is only checked.
		body := w.replacement()
		body["pins"] = []string{w.probe(w.dev.Port).ServedLeafSPKI}
		c.must(409, "POST", w.replacePath(), body)
		serial := w.dev.Serial()
		w.dev.SetSerial("FGT-ANOTHER")
		c.must(200, "POST", w.replacePath(), body)
		w.dev.SetSerial(serial)
	})
}

// exchange puts another unit, with its own serial number, key and token, at the
// address of the recorded one. The double cannot take over a port, so the
// stored ports follow it. The recorded device is returned.
func (w *world) exchange() (old *fortiosdouble.Double) {
	w.t.Helper()
	old, w.dev = w.dev, fortiosdouble.Start(w.t)
	w.exec("UPDATE connection_profiles SET port=? WHERE id=?", w.dev.Port, w.connID)
	for from, to := range map[int]int{old.Port: w.dev.Port, old.ServicePort: w.dev.ServicePort} {
		w.exec("UPDATE bindings SET endpoints=replace(endpoints,?,?)", strconv.Itoa(from), strconv.Itoa(to))
	}
	return old
}

func (w *world) replacePath() string {
	return "/api/v1/connection-profiles/" + w.connID + "/replacement"
}

func (w *world) replacement() map[string]any {
	return map[string]any{"host": w.dev.Host, "port": w.dev.Port, "pins": []string{w.dev.FactoryPin()}, "token": w.dev.Token}
}

// confirmedReplacement is the replacement of the device that was shown.
func confirmedReplacement(body, shown map[string]any) map[string]any {
	for _, name := range []string{"device", "key", "recorded", "recordedAddress"} {
		body[name] = shown[name]
	}
	return body
}

func (w *world) approveReplacement(c *client, shown map[string]any) {
	w.t.Helper()
	need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "device_replace", "connectionProfileId": w.connID,
		"device": shown["device"], "deviceKey": shown["key"], "deviceRoots": shown["roots"]})
	if need["required"] != "single_use" || need["covered"] == true {
		w.t.Fatalf("a replacement needs its own approval: %v", need)
	}
	w.approve(c, map[string]any{"kind": "single_use", "action": "device_replace", "objects": need["named"]})
}

// Finding 18. The firewall was exchanged after a defect: other serial number,
// other key, other token, same address. The system keeps its places,
// certificates and history and gets its certificate again.
func TestExchangedDeviceIsConnectedInPlace(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	const branch = "branch-idp"
	w.dev.AddSAMLEntry(branch, fortiosdouble.FactoryName)
	gone := w.bindKind(fortios.KindSAMLCert, map[string]string{fortios.ParamEntry: branch}, []endpoint{})
	w.issue()
	w.drive()
	first := w.deployment()
	w.expect(first, "state", "succeeded")
	before := w.profile(w.connID)
	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/replacement"

	old := w.exchange()
	oldWrites := len(old.Writes())
	atExchange := w.profile(w.connID)
	shown := c.must(200, "POST", path, w.replacement())
	if shown["recorded"] != old.Serial() || shown["device"] != w.dev.Serial() || shown["key"] != w.dev.FactoryPin() || shown["connected"] != false {
		t.Fatalf("the check does not show both devices: %v", shown)
	}
	for _, p := range objects(shown["places"]) {
		if missing := p["problem"] != nil; missing != (p["bindingId"] == gone) {
			t.Errorf("place %v: problem %v", p["kind"], p["problem"])
		}
	}
	if !reflect.DeepEqual(atExchange, w.profile(w.connID)) || len(w.dev.Writes()) != 0 {
		t.Fatal("a check changed the connection or the device")
	}

	c.must(403, "POST", path, confirmedReplacement(w.replacement(), shown)) // no approval yet
	w.approveReplacement(c, shown)
	done := c.must(200, "POST", path, confirmedReplacement(w.replacement(), shown))
	if done["connected"] != true {
		t.Fatalf("not connected: %v", done)
	}
	if got := w.profile(w.connID).Pins; !slices.Equal(got, []string{w.dev.FactoryPin()}) {
		t.Errorf("trusted keys after the replacement: %v", got)
	}
	// What was seen and read on the old device says nothing about the new one.
	for _, p := range objects(w.get("/api/v1/systems/" + w.connID)["places"]) {
		if p["seen"] != "never" && p["seen"] != "cannot" || p["installedVersion"] != float64(0) || p["installed"] != "unknown" && p["installed"] != "undelivered" {
			t.Errorf("place %v of the new device: seen %v, installed %v version %v", p["label"], p["seen"], p["installed"], p["installedVersion"])
		}
	}
	w.drive()

	now := w.profile(w.connID)
	if now.ID != before.ID || now.Name != before.Name || now.DeviceIdentity != fortios.Type+":"+w.dev.Serial() || now.AuthSecretID == before.AuthSecretID {
		t.Errorf("the connection was not moved to the new device: %+v", now)
	}
	d := w.deployment()
	w.expect(d, "state", "succeeded")
	if d["id"] == first["id"] || w.probe(w.dev.ServicePort).ServedLeafFingerprint != w.fingerprint() {
		t.Error("the new device does not serve the certificate")
	}
	bindings := map[string]store.Binding{}
	all, err := store.ListConnectionBindings(w.ctx, w.app.DB.SQL(), w.connID)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range all {
		bindings[b.ID] = b
	}
	if bindings[w.bindingID].FirstDelivery != "" || bindings[gone].FirstDelivery != store.FirstDeliveryHold {
		t.Errorf("places after the replacement: %+v", bindings)
	}
	if w.bindingView(w.consumerID, gone)["notOnNewDevice"] != true || w.bindingView(w.consumerID, w.bindingID)["notOnNewDevice"] != nil {
		t.Error("the page does not say which place the new device does not have")
	}
	if got := w.openAlerts(); slices.Contains(got, deploy.ConditionDeviceIdentity) {
		t.Errorf("open alerts: %v", got)
	}

	// What was read from the old device is never written to the new one.
	c.must(409, "POST", "/api/v1/deployments/"+first["id"].(string)+"/rollback", nil)
	if len(old.Writes()) != oldWrites {
		t.Error("the old device was written to")
	}
}

func TestReplacementIsBoundToTheDeviceThatWasShown(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	old := w.exchange()
	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/replacement"
	stored := w.profile(w.connID)
	unchanged := func(when string) {
		t.Helper()
		if !reflect.DeepEqual(stored, w.profile(w.connID)) || len(w.dev.Writes()) != 0 || w.auditActions()["connection_profile.device_replaced"] != 0 {
			t.Fatalf("%s: the connection or the device changed", when)
		}
	}
	w.user("operator").must(403, "POST", path, w.replacement())

	// A failed test: wrong key, wrong token.
	body := w.replacement()
	body["pins"] = []string{old.FactoryPin()}
	c.must(409, "POST", path, body)
	if n := w.dev.Calls(""); n != 0 {
		t.Fatalf("%d calls reached a device whose key was not trusted", n)
	}
	body = w.replacement()
	body["token"] = old.Token
	c.must(409, "POST", path, body)
	unchanged("failed test")

	shown := c.must(200, "POST", path, w.replacement())
	w.approveReplacement(c, shown)
	// Another unit answers before the confirmation arrives.
	serial := w.dev.Serial()
	w.dev.SetSerial("FGT-SOMEONE-ELSE")
	c.must(409, "POST", path, confirmedReplacement(w.replacement(), shown))
	unchanged("other identity")
	// The approval names one device: it does not pay for another.
	other := c.must(200, "POST", path, w.replacement())
	c.must(403, "POST", path, confirmedReplacement(w.replacement(), other))
	unchanged("approval of another device")
	w.dev.SetSerial(serial)
	// The same unit with another key than the one shown.
	body = confirmedReplacement(w.replacement(), shown)
	body["key"] = old.FactoryPin()
	c.must(409, "POST", path, body)
	unchanged("other key")
	// Storing fails: credential, identity and trust stay together.
	w.exec(`CREATE TRIGGER refuse_audit BEFORE INSERT ON audit_log WHEN NEW.action='connection_profile.device_replaced'
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	c.must(500, "POST", path, confirmedReplacement(w.replacement(), shown))
	unchanged("failed store")
	w.exec("DROP TRIGGER refuse_audit")
	c.must(200, "POST", path, confirmedReplacement(w.replacement(), shown))
	// The recorded device is no replacement of itself.
	c.must(409, "POST", path, w.replacement())

	// The next unit takes over the same address. What was seen there today was
	// the unit before.
	w.drive()
	seen := func() any { return objects(w.get("/api/v1/systems/" + w.connID)["places"])[0]["seen"] }
	if seen() != "right" {
		t.Fatalf("before the exchange: %v", seen())
	}
	w.dev.SetSerial("FGT-NEXT")
	body = w.replacement()
	body["pins"] = []string{w.probe(w.dev.Port).ServedLeafSPKI}
	shown = c.must(200, "POST", path, body)
	w.approveReplacement(c, shown)
	c.must(200, "POST", path, confirmedReplacement(body, shown))
	if seen() != "never" {
		t.Errorf("a check of the old device counts for the new one: %v", seen())
	}
}

// The recorded device failed in the middle of a delivery. Neither its retry nor
// its rollback can reach the new one, and the new delivery is not held up.
func TestUnfinishedDeliveryOfTheOldDeviceEnds(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.setPolicy(false)
	w.dev.SetFaults(fortiosdouble.Faults{StaleListeners: true})
	w.issue()
	w.drive()
	stuck := w.deployment()
	w.expect(stuck, "state", "needs_attention")
	c := w.admin()
	w.approve(c, map[string]any{"kind": "single_use", "action": "credential_replace", "objects": []map[string]any{{"type": "connection_profile", "id": w.connID}}})
	w.exchange()
	path := "/api/v1/connection-profiles/" + w.connID + "/replacement"
	shown := c.must(200, "POST", path, w.replacement())
	w.approveReplacement(c, shown)
	c.must(200, "POST", path, confirmedReplacement(w.replacement(), shown))
	for _, a := range objects(w.get(approvals)["approvals"]) {
		if a["state"] == "active" {
			t.Errorf("an approval given for the old device is still open: %v", a)
		}
	}
	id := stuck["id"].(string)
	for _, action := range []string{"retry", "rollback"} {
		if status, _ := c.do("POST", "/api/v1/deployments/"+id+"/"+action, nil, nil); status != 409 {
			t.Errorf("%s of the old delivery: %d", action, status)
		}
	}
	w.drive()
	w.expect(w.get("/api/v1/deployments/"+id), "state", "superseded")
	w.expect(w.deployment(), "state", "succeeded")
	if got := w.probe(w.dev.ServicePort).ServedLeafFingerprint; got != w.fingerprint() {
		t.Error("the new device does not serve the certificate")
	}
	for _, a := range w.openAlerts() {
		if strings.HasPrefix(a, deploy.ConditionFailed) || a == deploy.ConditionDeviceIdentity {
			t.Errorf("alert %s of the old device stays open", a)
		}
	}
}

// The new unit got another address.
func TestReplacementAtAnotherAddress(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	old := w.dev
	w.dev = fortiosdouble.Start(t)
	c := w.admin()
	path := "/api/v1/connection-profiles/" + w.connID + "/replacement"
	shown := c.must(200, "POST", path, w.replacement())
	w.approveReplacement(c, shown)
	c.must(200, "POST", path, confirmedReplacement(w.replacement(), shown))
	now := w.profile(w.connID)
	if got := net.JoinHostPort(now.Host, strconv.Itoa(now.Port)); got != w.dev.Address() || now.DeviceIdentity != fortios.Type+":"+w.dev.Serial() {
		t.Errorf("connected to %s as %s", got, now.DeviceIdentity)
	}
	calls := old.Calls("")
	w.drive()
	if old.Calls("") != calls || len(w.dev.Writes()) == 0 {
		t.Error("the delivery did not go to the new device")
	}
}

// In production one approval names the new device and its places. It also covers
// their first delivery, with a standing approval or without one.
func TestReplacementInProductionNeedsOneApproval(t *testing.T) {
	for _, standing := range []bool{false, true} {
		t.Run(map[bool]string{false: "single use", true: "standing"}[standing], func(t *testing.T) {
			w := productionWorld(t, options{})
			c := w.admin()
			w.singleUse(c, "issue", [2]string{"certificate", w.certID})
			if standing {
				w.standing(c, 600, "renew", "deliver", "retry")
			} else {
				w.singleUse(c, "deliver", [2]string{"certificate", w.certID}, [2]string{"consumer", w.consumerID})
			}
			w.issue()
			w.drive()
			first := w.deployment()
			w.expect(first, "state", "succeeded")
			w.exchange()
			path := "/api/v1/connection-profiles/" + w.connID + "/replacement"
			shown := c.must(200, "POST", path, w.replacement())
			w.approveReplacement(c, shown)
			c.must(200, "POST", path, confirmedReplacement(w.replacement(), shown))
			w.drive()
			d := w.deployment()
			w.expect(d, "state", "succeeded")
			if d["id"] == first["id"] || len(w.dev.Writes()) == 0 {
				t.Error("the certificate was not delivered to the new device")
			}
			active := 0
			for _, a := range objects(w.get(approvals)["approvals"]) {
				if a["state"] == "active" {
					active++
				}
			}
			if want := map[bool]int{true: 1}[standing]; active != want {
				t.Errorf("%d approvals are open, want %d", active, want)
			}
			// A second exchange is a delivery of its own again.
			w.exchange()
			shown = c.must(200, "POST", path, w.replacement())
			w.approveReplacement(c, shown)
			c.must(200, "POST", path, confirmedReplacement(w.replacement(), shown))
			w.drive()
			if len(w.dev.Writes()) == 0 || w.deployment()["id"] == d["id"] {
				t.Error("the second replacement got no delivery")
			}
		})
	}
}

// The recorded device got a new address. It is recognised by what it reports:
// nothing was exchanged, so its deliveries, approvals and rollback stay.
func TestSameDeviceAtANewAddress(t *testing.T) {
	for _, env := range []string{"lab", "production"} {
		t.Run(env, func(t *testing.T) {
			var w *world
			if env == "lab" {
				w = newWorld(t)
				w.configure(options{})
			} else {
				w = productionWorld(t, options{})
			}
			c := w.admin()
			if env == "production" {
				w.singleUse(c, "issue", [2]string{"certificate", w.certID})
				w.standing(c, 600, "renew", "deliver", "retry")
			}
			w.issue()
			w.drive()
			first := w.deployment()
			w.expect(first, "state", "succeeded")
			w.approve(c, map[string]any{"kind": "single_use", "action": "credential_replace", "objects": []map[string]any{{"type": "connection_profile", "id": w.connID}}})
			before := w.profile(w.connID)

			old := w.exchange()
			w.exec("UPDATE connection_profiles SET port=? WHERE id=?", old.Port, w.connID)
			w.dev.SetSerial(old.Serial())
			path := "/api/v1/connection-profiles/" + w.connID + "/replacement"
			shown := c.must(200, "POST", path, w.replacement())
			if shown["device"] != shown["recorded"] {
				t.Fatalf("the recorded device was not recognised: %v", shown)
			}
			need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "device_replace", "connectionProfileId": w.connID,
				"device": shown["device"], "deviceKey": shown["key"]})
			if want := map[string]string{"lab": "none", "production": "single_use"}[env]; need["required"] != want {
				t.Fatalf("approval for the same device: %v, want %s", need["required"], want)
			}
			if env == "production" {
				c.must(403, "POST", path, confirmedReplacement(w.replacement(), shown))
				w.approveReplacement(c, shown)
			}
			// Another device answers after the check: what was not asked for the
			// recorded one is asked for it.
			w.dev.SetSerial("FGT-SOMEONE-ELSE")
			c.must(409, "POST", path, confirmedReplacement(w.replacement(), shown))
			other := c.must(200, "POST", path, w.replacement())
			c.must(403, "POST", path, confirmedReplacement(w.replacement(), other))
			w.dev.SetSerial(old.Serial())

			c.must(200, "POST", path, confirmedReplacement(w.replacement(), shown))
			now := w.profile(w.connID)
			if now.Port != w.dev.Port || now.DeviceIdentity != before.DeviceIdentity || now.AuthSecretID == before.AuthSecretID || !slices.Equal(now.Pins, []string{w.dev.FactoryPin()}) {
				t.Errorf("the address was not changed: %+v", now)
			}
			if d := w.deployment(); d["id"] != first["id"] || d["supersededBy"] != nil {
				t.Errorf("the delivery of the same device ended: %v", d)
			}
			open := 0
			for _, a := range objects(w.get(approvals)["approvals"]) {
				if a["state"] == "active" && a["action"] == "credential_replace" {
					open++
				}
			}
			if got := w.auditActions(); open != 1 || got["connection_profile.address_changed"] != 1 || got["connection_profile.device_replaced"] != 0 {
				t.Errorf("open approvals %d, audit %v", open, got)
			}
			// The same address again changes nothing: that is another action.
			c.must(409, "POST", path, w.replacement())
		})
	}
}

// The approval names the trust that is stored. A second key or certificate
// authority in the same request must not get further than one that was not sent.
func TestReplacementStoresOnlyTheApprovedTrust(t *testing.T) {
	for _, mode := range []string{"approved pin", "extra pin", "pin and roots", "two roots", "approved root"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{})
			w.issue()
			w.drive()
			w.exchange()
			c := w.admin()
			good, evil := w.dev, fortiosdouble.Start(t)
			checked, confirmed := w.replacement(), w.replacement()
			switch mode {
			case "extra pin":
				confirmed["pins"] = []string{good.FactoryPin(), evil.FactoryPin()}
			case "pin and roots":
				confirmed["trustedRootsPem"] = evil.FactoryCertPEM()
			case "two roots", "approved root":
				delete(checked, "pins")
				delete(confirmed, "pins")
				checked["trustedRootsPem"], confirmed["trustedRootsPem"] = good.FactoryCertPEM(), good.FactoryCertPEM()
			}
			if mode == "two roots" {
				confirmed["trustedRootsPem"] = good.FactoryCertPEM() + evil.FactoryCertPEM()
			}
			shown := c.must(200, "POST", w.replacePath(), checked)
			roots := shown["roots"].([]any)
			if strings.HasSuffix(mode, "root") && !reflect.DeepEqual(roots, []any{good.FactoryFingerprint()}) || strings.HasSuffix(mode, "pin") && len(roots) != 0 {
				t.Fatalf("roots of the check: %v", roots)
			}
			w.approveReplacement(c, shown)
			want := map[bool]int{true: 403, false: 200}[mode == "two roots"]
			c.must(want, "POST", w.replacePath(), confirmedReplacement(confirmed, shown))
			p := w.profile(w.connID)
			if want == 200 {
				if pin := []string{good.FactoryPin()}; mode != "approved root" && (!slices.Equal(p.Pins, pin) || p.TrustedRootsPEM != "") ||
					mode == "approved root" && (len(p.Pins) != 0 || p.TrustedRootsPEM != good.FactoryCertPEM()) {
					t.Errorf("stored trust: pins %v, roots %q", p.Pins, p.TrustedRootsPEM)
				}
				detail := w.auditDetail("connection_profile.device_replaced")
				if !reflect.DeepEqual(detail["roots"], shown["roots"]) || mode != "approved root" && !reflect.DeepEqual(detail["pins"], []any{good.FactoryPin()}) {
					t.Errorf("audited trust: %v", detail)
				}
			}
			// Another unit with a key nobody approved takes the address and
			// repeats the serial number.
			evil.SetSerial(good.Serial())
			evil.Token = good.Token
			w.exec("UPDATE connection_profiles SET port=? WHERE id=?", evil.Port, w.connID)
			w.drive()
			if n := evil.Calls(""); n != 0 {
				t.Errorf("%d calls, writes %v reached a key that was not approved", n, evil.Writes())
			}
		})
	}
}

// addPlace adds a place that asks for its first delivery by itself.
func (w *world) addPlace(c *client, certificate, entry string) string {
	w.t.Helper()
	return w.addPlaceOn(c, w.consumerID, certificate, entry)
}

func (w *world) addPlaceOn(c *client, consumer, certificate, entry string) string {
	w.t.Helper()
	w.dev.AddSAMLEntry(entry, fortiosdouble.FactoryName)
	params := map[string]string{fortios.ParamEntry: entry}
	w.approvePair(c, certificate, consumer, fortios.KindSAMLCert, params)
	added := id(w, c.must(201, "POST", "/api/v1/consumers/"+consumer+"/bindings", map[string]any{"certificateId": certificate, "kind": fortios.KindSAMLCert,
		"params": params, "endpoints": []any{}, "firstDelivery": store.FirstDeliveryHold}))
	w.exec("UPDATE bindings SET first_delivery=? WHERE id=?", store.FirstDeliveryAutomatic, added)
	return added
}

// delivered is the newest version of the certificate that the device got.
func (w *world) delivered(certificate string) (version int) {
	w.t.Helper()
	for _, d := range objects(w.get("/api/v1/deployments")["deployments"]) {
		if d["certificateId"] == certificate && d["supersededBy"] != store.DeviceReplaced {
			version = max(version, int(d["versionNumber"].(float64)))
		}
	}
	return version
}

func (w *world) replaceDevice(c *client) {
	w.t.Helper()
	shown := c.must(200, "POST", w.replacePath(), w.replacement())
	w.approveReplacement(c, shown)
	c.must(200, "POST", w.replacePath(), confirmedReplacement(w.replacement(), shown))
}

// "Deliver later" is a person's choice. The first delivery to a new device does
// not wait for it, every delivery after that does.
func TestDeliverLaterAfterAReplacement(t *testing.T) {
	for _, env := range []string{"lab", "production"} {
		for _, replaced := range []bool{false, true} {
			t.Run(env+map[bool]string{false: ", never replaced", true: ", replaced before"}[replaced], func(t *testing.T) {
				w := map[string]func() *world{
					"production": func() *world { return productionWorld(t, options{}) },
					"lab":        func() *world { w := newWorld(t); w.configure(options{}); return w },
				}[env]()
				c := w.admin()
				if env == "production" {
					w.singleUse(c, "issue", [2]string{"certificate", w.certID})
					w.standing(c, 600, "deliver")
				}
				w.issue()
				w.drive()
				if replaced {
					w.exchange()
					w.replaceDevice(c)
					w.drive()
				}
				if env == "production" {
					w.singleUse(c, "force_renew", [2]string{"certificate", w.certID})
				}
				c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", map[string]any{"delivery": "later"})
				w.drive()
				added := w.addPlace(c, w.certID, "branch")
				if env == "production" {
					w.approve(c, map[string]any{"kind": "standing", "certificateId": w.certID, "bindingIds": []string{w.bindingID, added},
						"actions": []string{"deliver"}, "expiresInMinutes": 600, "reason": "test"})
				}
				w.drive()
				if got := w.delivered(w.certID); got != 1 {
					t.Errorf("version %d was delivered, a person was to start it", got)
				}
			})
		}
	}
}

// Every certificate of a system has its own first delivery to the new device.
func TestDeliverLaterWithSeveralCertificatesAfterAReplacement(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	issue := func(certificate, delivery string) {
		t.Helper()
		c.must(202, "POST", "/api/v1/certificates/"+certificate+"/force-renew", map[string]any{"delivery": delivery})
		w.drive()
	}
	want := func(when string, versions map[string]int) {
		t.Helper()
		w.drive()
		for certificate, version := range versions {
			if got := w.delivered(certificate); got != version {
				t.Errorf("%s: %s has version %d, want %d", when, certificate, got, version)
			}
		}
	}
	served := w.certID
	waiting, gone := w.mustCert("waiting", []string{"waiting.lab.example.test"}, w.dnsID), w.mustCert("gone", []string{"gone.lab.example.test"}, w.dnsID)
	waits := w.addPlace(c, waiting, "waiting")
	w.addPlace(c, gone, "gone")
	for _, certificate := range []string{served, waiting, gone} {
		c.must(202, "POST", "/api/v1/certificates/"+certificate+"/issue", nil)
	}
	want("before", map[string]int{served: 1, waiting: 1, gone: 1})
	issue(served, "later")
	want("later", map[string]int{served: 1})

	w.exchange()
	w.dev.AddSAMLEntry("waiting", fortiosdouble.FactoryName)
	w.replaceDevice(c)
	// One of them does not get its delivery yet, as with a closed window.
	w.exec("UPDATE bindings SET first_delivery='hold' WHERE id=?", waits)
	want("connected", map[string]int{served: 2, waiting: 0, gone: 0})
	for _, certificate := range []string{served, gone} {
		issue(certificate, "later")
		w.addPlace(c, certificate, "second-"+certificate)
	}
	w.exec("UPDATE bindings SET first_delivery='automatic' WHERE id=?", waits)
	want("afterwards", map[string]int{served: 2, waiting: 1, gone: 0})
}

// Every call of a check has to end at one key, also where both are trusted.
func TestReplacementRefusesAKeyThatChangesDuringTheCheck(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.exchange()
	second := fortiosdouble.Start(t)
	second.SetSerial(w.dev.Serial())
	second.Token = w.dev.Token
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	first, other := w.dev.Address(), second.Address()
	go func() {
		for n := 0; ; n++ {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", map[bool]string{true: first, false: other}[n == 0])
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	body := w.replacement()
	body["port"], body["pins"] = l.Addr().(*net.TCPAddr).Port, []string{w.dev.FactoryPin(), second.FactoryPin()}
	out := w.admin().must(409, "POST", w.replacePath(), body)
	if n := second.Calls(""); n != 0 || !strings.Contains(out["error"].(string), "did not trust") {
		t.Errorf("%d calls reached the second key: %v", n, out)
	}
}

// A new device that asks for a pause gets one.
func TestReplacementRespectsARateLimit(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.exchange()
	c := w.admin()
	w.dev.SetFaults(fortiosdouble.Faults{Status: 429, RetryAfter: "300"})
	first := c.must(409, "POST", w.replacePath(), w.replacement())
	w.dev.SetFaults(fortiosdouble.Faults{})
	calls := w.dev.Calls("")
	out := c.must(409, "POST", w.replacePath(), w.replacement())
	for _, refused := range []map[string]any{first, out} {
		why, _ := refused["cause"].(map[string]any)
		evidence, _ := why["evidence"].(map[string]any)
		if at, err := time.Parse(time.RFC3339, fmt.Sprint(evidence["retryAt"])); err != nil || !at.After(w.clk.Now()) {
			t.Errorf("the answer does not say when to check again: %v", refused)
		}
	}
	if calls == 0 || w.dev.Calls("") != calls || !strings.Contains(out["error"].(string), "asked VERNIMP to wait") {
		t.Errorf("%d calls, then %d: %v", calls, w.dev.Calls(""), out)
	}
	w.clk.Advance(6 * time.Minute)
	c.must(200, "POST", w.replacePath(), w.replacement())
}

// What was approved and agreed for the recorded device ends with it.
func TestReplacementEndsWhatWasDecidedForTheOldDevice(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	w.standing(c, 600, "deliver")
	w.issue()
	w.drive()
	w.dev.AddSAMLEntry("branch", fortiosdouble.FactoryName)
	params := map[string]string{fortios.ParamEntry: "branch"}
	need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "pair", "certificateId": w.certID, "consumerId": w.consumerID, "bindingKind": fortios.KindSAMLCert, "bindingParams": params, "firstDelivery": true})
	w.approve(c, map[string]any{"kind": "single_use", "action": "pair", "reason": "test", "objects": need["named"]})
	added := id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindSAMLCert, "params": params, "endpoints": []any{}, "firstDelivery": "automatic"}))
	w.exec(`UPDATE bindings SET replaced='{"connectionId":"x","key":"k","current":[],"notice":"n","actor":"a"}'`)
	old := func() (state string) {
		// It has no end date (expires_ms=0) and is ended all the same.
		if err := w.app.DB.SQL().QueryRowContext(w.ctx, "SELECT state FROM approvals WHERE action='first_delivery' AND expires_ms=0 ORDER BY rowid LIMIT 1").Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	if old() != "active" {
		t.Fatal("no first delivery approval before the replacement")
	}
	w.exchange()
	w.replaceDevice(c)
	b, err := store.GetBinding(w.ctx, w.app.DB.SQL(), added)
	if old() != "revoked" || err != nil || b.Replaced != nil {
		t.Errorf("after the replacement: approval %s, agreed loss %v, %v", old(), b.Replaced, err)
	}
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
}

// Two people exchange the device of one connection. Who confirms second saw a
// device that is not connected any more.
func TestStaleReplacementIsRefused(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	c := w.admin()
	w.exchange()
	seen := w.dev
	body := w.replacement()
	shown := c.must(200, "POST", w.replacePath(), body)
	w.dev = fortiosdouble.Start(t)
	w.replaceDevice(c)
	now := w.profile(w.connID)
	w.dev = seen
	calls := seen.Calls("")
	w.approveReplacement(c, shown)
	c.must(409, "POST", w.replacePath(), confirmedReplacement(body, shown))
	if !reflect.DeepEqual(now, w.profile(w.connID)) || seen.Calls("") != calls || w.auditActions()[store.DeviceReplacedEvent] != 1 {
		t.Error("a stale confirmation reached a device or changed the connection")
	}
	// The same identity at another address than the one shown is stale too, and
	// so is a confirmation that does not say what it replaces.
	again := c.must(200, "POST", w.replacePath(), w.replacement())
	for _, name := range []string{"recordedAddress", "recorded"} {
		wrong := confirmedReplacement(w.replacement(), again)
		delete(wrong, name)
		c.must(409, "POST", w.replacePath(), wrong)
	}
	c.must(200, "POST", w.replacePath(), confirmedReplacement(w.replacement(), again))
}

// Every replacement judges the places anew. Only a person's own hold stays.
func TestEveryReplacementJudgesThePlacesAnew(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	gone, held := w.addPlace(c, w.certID, "gone"), w.addPlace(c, w.certID, "held")
	w.exec("UPDATE bindings SET first_delivery='hold' WHERE id=?", held)
	w.issue()
	w.drive()
	is := func(when, binding string, hold any, missing any) {
		t.Helper()
		if b := w.bindingView(w.consumerID, binding); b["firstDelivery"] != hold || b["notOnNewDevice"] != missing {
			t.Errorf("%s: first delivery %v, not on the new device %v", when, b["firstDelivery"], b["notOnNewDevice"])
		}
	}
	// Neither place is on the first new device, and only one is on the second.
	for _, when := range []string{"first", "second"} {
		w.exchange()
		if when == "second" {
			w.dev.AddSAMLEntry("held", fortiosdouble.FactoryName)
		}
		w.replaceDevice(c)
		w.drive()
		is(when, gone, "hold", true)
		is(when, held, "hold", nil)
	}
	w.exchange()
	w.dev.AddSAMLEntry("gone", fortiosdouble.FactoryName)
	w.dev.AddSAMLEntry("held", fortiosdouble.FactoryName)
	shown := c.must(200, "POST", w.replacePath(), w.replacement())
	for _, p := range objects(shown["places"]) {
		if p["problem"] != nil || p["held"] != (p["bindingId"] == held) {
			t.Errorf("place %v: problem %v, held %v", p["params"], p["problem"], p["held"])
		}
	}
	w.clk.Advance(time.Hour) // the place is old, but its delivery was asked for just now
	c = w.admin()
	w.replaceDevice(c)
	is("before the delivery", gone, "automatic", nil)
	if b := w.bindingView(w.consumerID, gone); b["delivered"] != false || b["waiting"].(map[string]any)["state"] == "person" {
		t.Errorf("right after the replacement: delivered %v, waiting %v", b["delivered"], b["waiting"])
	}
	w.drive()
	is("third", gone, nil, nil)
	is("third", held, "hold", nil)
	if b := w.bindingView(w.consumerID, gone); b["delivered"] != true || w.delivered(w.certID) != 1 {
		t.Error("the place that came back got no certificate")
	}
}

// Two systems use the connection, and one is paused for longer than a day. Its
// first delivery to the new device is still the one that was confirmed.
func TestReplacementServesAPausedSystemLater(t *testing.T) {
	w := productionWorld(t, options{})
	c := w.admin()
	other := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "branch portal", "adapter": fortios.Type, "connectionProfileId": w.connID}))
	place := w.addPlaceOn(c, other, w.certID, "branch")
	w.singleUse(c, "issue", [2]string{"certificate", w.certID})
	for _, consumer := range []string{w.consumerID, other} {
		w.singleUse(c, "deliver", [2]string{"certificate", w.certID}, [2]string{"consumer", consumer})
	}
	w.issue()
	w.drive()
	pause := func(c *client, paused bool) {
		t.Helper()
		c.must(204, "PUT", "/api/v1/consumers/"+other+"/paused", map[string]any{"paused": paused})
	}
	pause(c, true)
	w.exchange()
	w.dev.AddSAMLEntry("branch", fortiosdouble.FactoryName)
	w.replaceDevice(c)
	w.drive()
	if w.bindingView(w.consumerID, w.bindingID)["delivered"] != true {
		t.Error("the system that is not paused got no certificate")
	}
	waits, _ := w.bindingView(other, place)["waiting"].(map[string]any)
	if waits["state"] != "person" || waits["action"] != "resume" {
		t.Errorf("the paused system does not say what to resume: %v", waits)
	}
	w.clk.Advance(3 * 24 * time.Hour)
	pause(w.admin(), false)
	w.drive()
	if b := w.bindingView(other, place); b["delivered"] != true {
		t.Errorf("after the pause: %v, %s", b["waiting"], w.jobs())
	}
}
