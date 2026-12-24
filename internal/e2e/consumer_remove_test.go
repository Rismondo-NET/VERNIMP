package e2e_test

import (
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func (w *world) consumerRemovalRefused(c *client, contains ...string) {
	w.t.Helper()
	out := c.must(409, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	msg, _ := out["error"].(string)
	for _, want := range contains {
		if !strings.Contains(msg, want) {
			w.t.Errorf("refusal %q does not say %q", msg, want)
		}
	}
	w.get("/api/v1/consumers/" + w.consumerID)
}

// A consumer created by mistake can be deleted once nothing uses it. Only the
// consumer goes: nothing reaches the device or the CA, and the connection and
// the certificate stay.
func TestRemovingAnUnusedConsumerDeletesOnlyTheConsumer(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	ca, device := w.outbound()
	w.user("operator").must(403, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	w.consumerRemovalRefused(c, "is still in use and was not removed", "it has a binding (remove it on the consumer first)")
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	// The used pairing approval that names the consumer is history; it does
	// not hold the consumer.
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	c.must(404, "GET", "/api/v1/consumers/"+w.consumerID, nil)
	c.must(404, "DELETE", "/api/v1/consumers/"+w.consumerID, nil)
	if ca2, device2 := w.outbound(); ca2 != ca || device2 != device {
		t.Fatalf("deleting a consumer reached the CA %d times and the device %d times", ca2-ca, device2-device)
	}
	if _, err := store.GetConnectionProfile(w.ctx, w.app.DB.SQL(), w.connID); err != nil {
		t.Fatalf("the connection went with the consumer: %v", err)
	}
	w.get("/api/v1/certificates/" + w.certID)
	if n := w.auditActions()["consumer.deleted"]; n != 1 {
		t.Fatalf("want one consumer.deleted audit event, got %d", n)
	}
}

// A consumer that received a delivery keeps it in its history: deleting it is
// refused even after its last binding is gone, and the refusal says what to do
// instead.
func TestRemovingAConsumerWithDeliveryHistoryIsRefused(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.expect(w.deployment(), "state", "succeeded")
	c := w.admin()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumerID+"/bindings/"+w.bindingID, nil)
	device := w.dev.Calls("")
	w.consumerRemovalRefused(c, "a delivery to it is recorded", "choose Remove from inventory on the consumer, which keeps the history")
	if w.dev.Calls("") != device {
		t.Fatal("a refused removal reached the device")
	}
	if n := w.auditActions()["consumer.deleted"]; n != 0 {
		t.Fatalf("a refused removal was audited as done %d times", n)
	}
}
