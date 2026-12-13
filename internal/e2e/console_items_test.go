package e2e_test

import (
	"testing"
	"time"
)

// Server follow-up 4. The configured fingerprint and the time of its read-back
// are what the system itself showed at the last read-back, kept apart from what
// the probe saw served.
func TestEndpointsReportWhatTheLastReadBackShowed(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	// Nothing has been read back from the device yet.
	c := w.get("/api/v1/consumers/" + w.consumerID)
	for _, b := range objects(c["bindings"]) {
		for _, e := range objects(b["endpoints"]) {
			if e["configuredFingerprint"] != nil || e["configuredReadAt"] != nil {
				t.Fatalf("a read-back is reported before any was made: %v", e)
			}
		}
	}
	w.issue()
	w.drive()
	dep := w.deployment()
	w.expect(dep, "state", "succeeded")
	fp := w.fingerprint()
	for _, port := range []int{w.dev.Port, w.dev.ServicePort} {
		e := w.endpointOn(dep, port)
		w.expect(e, "configuredFingerprint", fp)
		if e["configuredReadAt"] == nil {
			t.Errorf("port %d: no time for the read-back: %v", port, e)
		}
	}
}

// Server follow-up 8. The consumer view says nothing about a maintenance window
// until there is such a feature.
func TestConsumerViewHasNoMaintenanceWindow(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	if _, ok := w.get("/api/v1/consumers/" + w.consumerID)["maintenanceWindow"]; ok {
		t.Error("the consumer detail still has a maintenance window")
	}
	for _, c := range objects(w.get("/api/v1/consumers")["consumers"]) {
		if _, ok := c["maintenanceWindow"]; ok {
			t.Errorf("the consumer list still has a maintenance window: %v", c)
		}
	}
}

// Server follow-up 10. A create repeated with the same key after a lost answer
// gets the first answer, not a name conflict; a key names one request; without
// a key a repeat is still the conflict it was.
func TestRepeatedCreateWithTheSameKeyGetsTheFirstAnswer(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	body := map[string]any{"name": "second fw", "adapter": "fortios", "connectionProfileId": w.connID, "environment": "lab"}
	key := map[string]string{"Idempotency-Key": "create-second-fw-1"}

	status, first := c.do("POST", "/api/v1/consumers", body, key)
	if status != 201 {
		t.Fatalf("first create: %d %v", status, first)
	}
	status, again := c.do("POST", "/api/v1/consumers", body, key)
	if status != 201 || again["id"] != first["id"] {
		t.Fatalf("the repeat: %d %v, want the first answer %v", status, again, first)
	}
	count := 0
	for _, x := range objects(w.get("/api/v1/consumers")["consumers"]) {
		if x["name"] == "second fw" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("%d consumers named second fw", count)
	}
	// Another body under the same key is not the same request.
	other := map[string]any{"name": "third fw", "adapter": "fortios", "connectionProfileId": w.connID, "environment": "lab"}
	if status, out := c.do("POST", "/api/v1/consumers", other, key); status != 409 {
		t.Errorf("the same key for another request: %d %v", status, out)
	}
	// Without a key, a repeat is the conflict it was.
	if status, out := c.do("POST", "/api/v1/consumers", body, nil); status != 409 {
		t.Errorf("a repeat without a key: %d %v", status, out)
	}
	// Another user's key is another key.
	if status, out := w.user("operator").do("POST", "/api/v1/consumers", body, key); status != 403 {
		t.Errorf("an operator creating a consumer: %d %v", status, out)
	}
	// Past its lifetime the key is free again.
	w.clk.Advance(25 * time.Hour)
	c = w.admin()
	if status, out := c.do("POST", "/api/v1/consumers", body, key); status != 409 {
		t.Errorf("after the key expired the create is a conflict with the object that exists: %d %v", status, out)
	}
}
