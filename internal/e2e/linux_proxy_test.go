package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

// The double serves one leaf for every SNI. A wrong site name must be
// distinguishable from a different certificate or a failed file delivery.
func TestLinuxProxyListenerVerification(t *testing.T) {
	for _, unit := range []string{"envoy.service", "traefik.service"} {
		t.Run(unit, func(t *testing.T) {
			b := adapters.Binding{Kind: linuxbinding.Generic, Params: map[string]string{
				"unit": unit, "fullchain_path": "/etc/web-tls/site.pem", "key_path": "/etc/web-tls/site.key", "key_uid": "1234",
			}}
			w := workerSetupBinding(t, false, b)
			c := w.admin()
			found := false
			for _, manifest := range objects(c.must(200, "GET", "/api/v1/adapters", nil)["adapters"]) {
				for _, kind := range objects(manifest["binding_kinds"]) {
					if kind["kind"] != b.Kind {
						continue
					}
					for _, template := range objects(kind["pem_templates"]) {
						if template["unit"] == unit {
							w.expect(template, "proxy_listener", true)
							w.expect(template, "port", float64(443))
							found = true
						}
					}
				}
			}
			if !found {
				t.Fatal("proxy template absent from the console manifest")
			}
			path := endpointsPath(w.consumer, w.binding)
			c.must(400, "PUT", path, map[string]any{"endpoints": []any{}})
			w.issue()
			w.run(w.ended)
			if d := w.dep(); d.State != "succeeded" || d.Stage != "verified" {
				t.Fatalf("proxy delivery: %s %s", d.State, d.Stage)
			}
			for _, name := range []string{"other.lab.example.test", "agent.lab.example.test"} {
				c.must(204, "PUT", path, map[string]any{"endpoints": []map[string]any{
					{"host": w.worker.Source, "port": w.probePort, "sni": name},
				}})
				result := c.must(200, "POST", probePath(w.consumer, w.binding), nil)
				w.expect(result, "verified", true)
				seen := objects(result["endpoints"])
				if len(seen) != 1 {
					t.Fatalf("expected one proxy listener, got %d", len(seen))
				}
				w.expect(seen[0], "sni", name)
				w.expect(seen[0], "port", float64(w.probePort))
				w.expect(seen[0], "fingerprintMatch", true)
				w.expect(seen[0], "chainResult", "trusted")
				w.expect(seen[0], "nameMatch", name == "agent.lab.example.test")
			}
			if w.worker.Writes[workerchan.Bind] != 1 || w.worker.Writes[workerchan.ImportPFX] != 1 {
				t.Fatal("changing the checked site repeated a delivery")
			}
		})
	}
}
