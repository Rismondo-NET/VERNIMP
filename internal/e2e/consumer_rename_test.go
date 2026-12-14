package e2e_test

import (
	"strings"
	"testing"
)

// Renaming a consumer changes only its label. The id and so the binding,
// history and approvals stay attached; nothing reaches the device or the CA.
// A stale, duplicate or badly formed name, a lower role and a missing CSRF
// token are refused and change nothing.
func TestRenamingAConsumerChangesOnlyItsLabel(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	c := w.admin()
	ca, device := w.outbound()
	path := "/api/v1/consumers/" + w.consumerID
	before := w.get(path)
	original := before["name"].(string)

	w.user("operator").must(403, "PUT", path+"/name", map[string]any{"name": "Renamed", "currentName": original})
	bare := *c
	bare.csrf = ""
	bare.must(403, "PUT", path+"/name", map[string]any{"name": "Renamed", "currentName": original})
	c.must(400, "PUT", path+"/name", map[string]any{"name": "-bad name", "currentName": original})
	c.must(400, "PUT", path+"/name", map[string]any{"name": "Renamed"})
	c.must(404, "PUT", "/api/v1/consumers/cns_missing/name", map[string]any{"name": "Renamed", "currentName": "x"})
	other := c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Taken name", "adapter": before["adapterType"], "connectionProfileId": w.connID})
	duplicate := c.must(409, "PUT", path+"/name", map[string]any{"name": "Taken name", "currentName": original})
	if msg, _ := duplicate["error"].(string); !strings.Contains(msg, `already named "Taken name"`) {
		t.Fatalf("duplicate refusal: %v", duplicate)
	}
	if n := w.auditActions()["consumer.renamed"]; n != 0 {
		t.Fatalf("a refused rename was audited %d times", n)
	}

	c.must(204, "PUT", path+"/name", map[string]any{"name": "Gateway 01", "currentName": original})
	after := w.get(path)
	if after["name"] != "Gateway 01" || after["id"] != w.consumerID {
		t.Fatalf("after rename: %v", after)
	}
	bindings := objects(after["bindings"])
	if len(bindings) != 1 || bindings[0]["id"] != w.bindingID {
		t.Fatalf("the binding did not stay with the renamed consumer: %v", bindings)
	}
	// A second administrator who still sees the old name is told the new one.
	stale := c.must(409, "PUT", path+"/name", map[string]any{"name": "Something else", "currentName": original})
	if msg, _ := stale["error"].(string); !strings.Contains(msg, `renamed this consumer to "Gateway 01"`) {
		t.Fatalf("stale refusal: %v", stale)
	}
	if w.get(path)["name"] != "Gateway 01" {
		t.Fatal("a stale rename overwrote the newer name")
	}
	if n := w.auditActions()["consumer.renamed"]; n != 1 {
		t.Fatalf("want one consumer.renamed audit event, got %d", n)
	}
	if ca2, device2 := w.outbound(); ca2 != ca || device2 != device {
		t.Fatalf("renaming reached the CA %d times and the device %d times", ca2-ca, device2-device)
	}
	c.must(204, "DELETE", "/api/v1/consumers/"+id(w, other), nil)
}
