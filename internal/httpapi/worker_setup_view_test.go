package httpapi

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestConsoleReportsWorkerSetupCapability(t *testing.T) {
	s := &Server{Service: &lifecycle.Service{Clock: clock.NewFake(time.Unix(0, 0))}}
	for version, supported := range map[string]bool{"1.1.30": false, "1.1.31": true, "1.1.32": true, "": false} {
		h := workerchan.Host{ID: "host", WindowsPayloadVersion: version}
		raw, err := json.Marshal(s.consoleWorker(h))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil || fields["id"] != h.ID || fields["supportsBindingInitialization"] != supported {
			t.Fatalf("wrong setup capability for %q: %v", version, err)
		}
		if fields["separatesHeldServices"] != false {
			t.Fatalf("%q cannot name a held service", version)
		}
	}
}
