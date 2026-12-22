package e2e_test

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider/recordapi"
)

// The DNS service stores the test record and then refuses to show it. The test
// must not end as if nothing had been written: the operator gets the exact
// record to remove, and the profile stays blocked until that is confirmed.
func TestDNSProfileTestFlagsRecordAfterFailedReadBack(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusUnauthorized} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var mu sync.Mutex
			var values []string
			later := 0 // requests after the record was stored
			srv := httptest.NewTLSServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if len(values) != 0 {
					later++
					out.Header().Set("Retry-After", "1800")
					out.WriteHeader(status)
					return
				}
				var in struct{ Action, Value string }
				_ = json.NewDecoder(r.Body).Decode(&in)
				if in.Action == "add" {
					values = append(values, in.Value)
					out.WriteHeader(http.StatusNoContent)
					return
				}
				_ = json.NewEncoder(out).Encode(map[string]any{"values": append([]string{}, values...)})
			}))
			t.Cleanup(srv.Close)

			hook := recordapi.Webhook()
			hook.LabOnly = true // like the other providers of these tests
			w := dnsWorldWith(t, worldOptions{dnsProviders: []dnsprovider.Definition{hook}})
			c := w.admin()
			p := id(w, c.must(201, "POST", "/api/v1/dns-profiles", map[string]any{"name": "hook", "provider": hook.ID,
				"environment": "lab", "zones": []string{"hook.example.test"}, "allowLoopback": true, "credential": map[string]any{
					"server": srv.URL, "signing_secret": strings.Repeat("synthetic-", 4),
					"roots_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))}}))
			w.serveZones("hook.example.test")
			path := "/api/v1/dns-profiles/" + p
			result := c.must(200, "POST", path+"/test", map[string]any{})
			w.expect(result, "ok", false)
			w.expect(result, "cleanupPending", true)

			mu.Lock()
			stored, after := slices.Clone(values), later
			mu.Unlock()
			if len(stored) != 1 || !strings.Contains(fmt.Sprint(result["steps"]), stored[0]) {
				t.Fatalf("stored %d records, steps %v", len(stored), result["steps"])
			}
			if status == http.StatusTooManyRequests && after != 1 {
				t.Errorf("%d requests although the service asked for a pause", after)
			}
			pending := w.dnsProfile(p)["testCleanup"].(map[string]any)
			w.expect(pending, "record", "_acme-challenge.hook.example.test")
			w.expect(pending, "value", stored[0])
			c.must(409, "DELETE", path, map[string]any{"confirmName": "hook"})
		})
	}
}
