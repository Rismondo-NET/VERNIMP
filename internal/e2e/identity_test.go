package e2e_test

import (
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func (w *world) profile(id string) store.ConnectionProfile {
	w.t.Helper()
	p, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), id)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

// Review item 1. The device says what it is at first contact and the profile
// records it. The lock of its jobs stays the profile's.
func TestDeviceIdentityIsRecordedAtFirstContactAndTheLockStays(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	if got := w.profile(w.connID).DeviceIdentity; got != "" {
		t.Fatalf("an identity before any contact: %q", got)
	}
	before := deploy.LockKey(w.profile(w.connID))
	if !strings.HasPrefix(before, "connection:") {
		t.Fatalf("before first contact the lock is the profile's: %q", before)
	}
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")

	p := w.profile(w.connID)
	if want := fortios.Type + ":" + w.dev.Serial(); p.DeviceIdentity != want {
		t.Fatalf("recorded identity %q, want %q", p.DeviceIdentity, want)
	}
	if got := deploy.LockKey(p); got != before {
		t.Fatalf("the lock changed at first contact: %q, was %q", got, before)
	}
	// The serial is not a secret, but it is also not for the API view of a profile
	// to invent: it is what the device said.
	if w.auditActions()["connection_profile.device_identified"] != 1 {
		t.Errorf("recording the identity is not audited once: %v", w.auditActions())
	}
}

// A job that exists when the device is identified, in whatever state, and a job
// submitted afterwards hold the same lock, so they never run side by side on
// one device. (The lock once moved to the device's identity and left parked
// jobs behind on the old one: review of M3, finding 1.)
func TestIdentifyingTheDeviceLeavesEveryJobOnOneLock(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	if err := w.driveUntil(func() bool { return w.versionCount() > 0 }); err != nil {
		t.Fatal(err)
	}
	w.app.Engine.Wait()
	if err := w.app.Service.Schedule(w.ctx); err != nil {
		t.Fatal(err)
	}
	active, err := w.app.Engine.Active(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var queued string
	for _, j := range active {
		if j.Kind == deploy.Kind {
			queued = j.ID
			if !strings.HasPrefix(j.LockKey, "connection:") {
				t.Fatalf("queued delivery before first contact has lock %q", j.LockKey)
			}
		}
	}
	if queued == "" {
		t.Fatal("no delivery is waiting")
	}
	err = w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		return store.RecordDeviceIdentity(w.ctx, tx, w.connID, fortios.Type+":SERIAL-1")
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := w.app.Engine.Job(w.ctx, queued)
	if err != nil {
		t.Fatal(err)
	}
	if after := deploy.LockKey(w.profile(w.connID)); job.LockKey != after || !strings.HasPrefix(after, "connection:") {
		t.Fatalf("a job from before the identification holds %q, a job submitted now would hold %q", job.LockKey, after)
	}
	// Also a job that is parked when the identity is recorded and retried later:
	// nothing rewrites lock keys, so its key is still the one new jobs get.
	var others int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT COUNT(*) FROM jobs WHERE lock_key LIKE 'device:%'`).Scan(&others); err != nil || others != 0 {
		t.Fatalf("%d jobs hold a device lock (%v): there must be one kind of lock per device", others, err)
	}
	// The same device again is nothing new; another one is refused.
	err = w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		return store.RecordDeviceIdentity(w.ctx, tx, w.connID, fortios.Type+":SERIAL-1")
	})
	if err != nil {
		t.Errorf("recording the same identity again: %v", err)
	}
	err = w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		return store.RecordDeviceIdentity(w.ctx, tx, w.connID, fortios.Type+":SERIAL-2")
	})
	if err == nil {
		t.Error("an identity recorded for a profile was replaced")
	}
}

// Review item 1. The address now answers as another unit: nothing is written,
// an alert says why, and once the right device is back the alert closes.
func TestDeviceThatChangedIdentityIsStoppedBeforeAnyWrite(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	writes := len(w.dev.Writes())
	calls := w.dev.Calls("")
	right := w.dev.Serial()

	w.dev.SetSerial("FGT-SOMEONE-ELSE")
	w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	if got := len(w.dev.Writes()); got != writes {
		t.Fatalf("a device with another identity was written to: %v", w.dev.Writes()[writes:])
	}
	// Only the identity was asked, nothing else was read from the stranger.
	if got := w.dev.Calls("") - calls; got != 1 {
		t.Errorf("%d calls reached the other device, want 1 (the identity): %v", got, w.dev.CallsList()[calls:])
	}
	if got := w.openAlerts(); !slices.Contains(got, deploy.ConditionDeviceIdentity) {
		t.Fatalf("open alerts: %v", got)
	}
	w.expect(w.deployment(), "state", "failed")
	w.expectCause(w.deployment()["failure"], "device_identity_changed", "error")
	// The connection says so too, for as long as the alert is open.
	answersAsAnother := func() any {
		t.Helper()
		for _, p := range objects(w.get("/api/v1/connection-profiles")["connectionProfiles"]) {
			if p["id"] == w.connID {
				return p["anotherDeviceAnswers"]
			}
		}
		t.Fatal("connection not found")
		return nil
	}
	if answersAsAnother() != true {
		t.Error("the connection does not say that another device answers")
	}
	if got := w.profile(w.connID).DeviceIdentity; got != fortios.Type+":"+right {
		t.Errorf("the recorded identity changed to %q", got)
	}

	w.dev.SetSerial(right)
	dep := w.deployment()
	w.admin().must(202, "POST", "/api/v1/deployments/"+dep["id"].(string)+"/retry", nil)
	w.drive()
	if got := w.openAlerts(); slices.Contains(got, deploy.ConditionDeviceIdentity) {
		t.Errorf("the alert stays open after the right device is back: %v", got)
	}
	if got := answersAsAnother(); got != nil {
		t.Errorf("the connection still says that another device answers: %v", got)
	}
}

// Review item 1. A second profile that reaches the device the first one reaches,
// by a name the creation check cannot compare, is stopped at first contact.
func TestSecondProfileForTheSameDeviceIsStoppedAtFirstContact(t *testing.T) {
	// "localhost" is also ::1, which the lab list must name for the name to be used.
	w := newWorldWith(t, worldOptions{labNetworks: []string{"127.0.0.0/8", "::1/128"}})
	w.configure(options{})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	first := w.profile(w.connID)

	// Created behind the API's back: another spelling of the same loopback device.
	second := first
	second.ID, second.Name, second.Host, second.DeviceIdentity = store.NewID("con"), "same box by another name", "localhost", ""
	err := w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error {
		sid, err := w.app.Keys.Put(w.ctx, tx, second.ID, keystore.PurposeDeviceToken, vault.SecretString(w.dev.Token))
		if err != nil {
			return err
		}
		second.AuthSecretID = sid
		return store.CreateConnectionProfile(w.ctx, tx, second)
	})
	if err != nil {
		t.Fatal(err)
	}
	c := w.admin()
	other := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "lab fw by another name", "adapter": fortios.Type,
		"connectionProfileId": second.ID, "environment": "lab"}))
	w.approvePair(c, w.certID, other, fortios.KindAuthCert, nil)
	b := id(w, c.must(201, "POST", "/api/v1/consumers/"+other+"/bindings", map[string]any{"certificateId": w.certID, "kind": fortios.KindAuthCert,
		"endpoints": []map[string]any{{"host": w.dev.Host, "port": w.dev.AuthPort, "sni": "auth.lab.example.test"}}}))
	writes := len(w.dev.Writes())
	c.must(202, "POST", "/api/v1/consumers/"+other+"/redeploy", map[string]any{"bindingId": b, "versionNumber": 1})
	w.drive()

	if got := len(w.dev.Writes()); got != writes {
		t.Fatalf("the second profile wrote to the device: %v", w.dev.Writes()[writes:])
	}
	if got := w.profile(second.ID).DeviceIdentity; got != "" {
		t.Errorf("the second profile was given the identity %q", got)
	}
	alerts := w.get("/api/v1/alerts")["alerts"]
	found := false
	for _, a := range objects(alerts) {
		if a["state"] == "open" && strings.HasPrefix(a["condition"].(string), deploy.ConditionDeviceIdentity) &&
			strings.Contains(a["message"].(string), first.Name) {
			found = true
		}
	}
	if !found {
		t.Errorf("no open alert names the profile that already reaches the device: %v", alerts)
	}
}
