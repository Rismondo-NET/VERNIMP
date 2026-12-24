package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/opnsense"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/packetfence"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/panos"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/redfish"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/opnsensedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/packetfencedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/panosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/redfishdouble"
)

// A delivery that reloads a service leaves its reload in the journal as
// applied. Such a system can be removed like any other, also when an earlier
// attempt already took its place away.
func TestSystemWithServiceReloadIsRemoved(t *testing.T) {
	deliver := func(w *world, binding string) {
		w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": binding, "versionNumber": 1})
	}
	for name, start := range map[string]func(*testing.T) *world{
		"f5": func(t *testing.T) *world {
			w, _, binding := bigIPTarget(t, "lab")
			deliver(w, binding)
			return w
		},
		"netscaler": func(t *testing.T) *world {
			w, _, binding := netScalerTarget(t, "lab")
			deliver(w, binding)
			return w
		},
		"panos": func(t *testing.T) *world {
			w, d := panosWorld(t, "lab")
			w.bindKind(panos.KindTLSProfile, map[string]string{"name": panosdouble.Gateway}, []endpoint{{d.Port, "gateway.lab.example.test"}})
			w.issue()
			return w
		},
		"opnsense": func(t *testing.T) *world {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			d := opnsensedouble.Start(t, w.clk)
			networkTarget(w, opnsense.New(), d.Port, d.Credential, d.Pin, "lab")
			w.bindKind(opnsense.KindOpenVPN, map[string]string{opnsense.ParamUUID: opnsensedouble.UUID(opnsense.KindOpenVPN)}, nil)
			w.issue()
			return w
		},
		"truenas": func(t *testing.T) *world {
			w, _ := trueNASWorld(t, "truenas", false)
			c := w.admin()
			c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", approveProxmoxPlan(w, c, 1))
			return w
		},
		"packetfence": func(t *testing.T) *world {
			w, c, d := packetFenceFixture(t, "lab")
			submitPacketFence(w, c, w.bindKind(packetfence.KindHTTP, nil, []endpoint{{d.PortalPort, packetfencedouble.DNSName}}), 1)
			wakePacketFencePolls(t, w)
			return w
		},
		"redfish": func(t *testing.T) *world {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			d := redfishdouble.Start(t, w.clk, true)
			pairM21CertificateDevice(w, redfish.New(), "bmc.lab.example.test", d.Port, d.FactoryPin(), d.Credential, redfishBinding("dmtf-reset"))
			m21Deliver(w, 1, true)
			return w
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := start(t)
			w.drive()
			c, path := w.admin(), "/api/v1/consumers/"+w.consumerID
			w.expect(w.deployment(), "state", "succeeded")
			if n := w.count(`SELECT count(*) FROM service_apply_journal WHERE state='applied'`); n == 0 {
				t.Fatal("the delivery recorded no service reload")
			}
			for _, b := range objects(w.get(path)["bindings"]) {
				c.must(204, "DELETE", path+"/bindings/"+b["id"].(string), nil)
			}
			c.must(204, "POST", path+"/archive", map[string]any{"name": w.get(path)["name"]})
			name := w.ids(`SELECT name FROM connection_profiles WHERE id=?`, w.connID)[0]
			c.must(204, "DELETE", "/api/v1/connection-profiles/"+w.connID, map[string]any{"confirmName": name})
			w.requireSound()
		})
	}
}
