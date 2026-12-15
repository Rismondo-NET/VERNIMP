package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestConsoleReportsWorkerSetupCapability(t *testing.T) {
	for version, supported := range map[string]bool{"1.1.30": false, "1.1.31": true, "1.1.32": true, "": false} {
		h := workerchan.Host{ID: "host", WindowsPayloadVersion: version}
		raw, err := json.Marshal(consoleWorker(h))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil || fields["id"] != h.ID || fields["supportsBindingInitialization"] != supported {
			t.Fatalf("wrong setup capability for %q: %v", version, err)
		}
	}
}
