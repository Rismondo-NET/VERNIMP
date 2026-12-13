package e2e_test

import (
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/entra"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// A scheduled, unattended renewal of one certificate delivered to a fleet: two
// firewall consumers and one Application Proxy consumer with two published
// applications behind a production connection, for a production certificate.
// One standing grant, reviewed in the preview, names all four bindings. A credential rotation on the Entra
// connection after the review does not drop any binding from the grant. When
// the renewal falls due, one firewall refuses every bind: the other firewall and
// both published applications receive and verify the new version meanwhile, and
// the failing one recovers without a second order or finalization.
//
// "brief": the outage ends inside the delivery's own retry window. "parked":
// the delivery parks with an alert, and the operator's retry, covered by the
// same grant, delivers the same version.
func TestScheduledRenewalFleetUnderOneStandingGrant(t *testing.T) {
	for _, mode := range []string{"brief", "parked"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true})
			w.configure(options{certEnvironment: "production", endpoints: []endpoint{{w.dev.Port, "fw.lab.example.test"}}})
			failing, failingBinding := w.consumerID, w.bindingID
			c := w.admin()

			healthy := fortiosdouble.Start(t)
			conn := id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{"name": "second fw", "adapter": fortios.Type,
				"host": healthy.Host, "port": healthy.Port, "environment": "lab", "pins": []string{healthy.FactoryPin()}, "token": healthy.Token, "allowLoopback": true}))
			healthyConsumer := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "second fw", "adapter": fortios.Type,
				"connectionProfileId": conn, "environment": "lab"}))
			w.approvePair(c, w.certID, healthyConsumer, fortios.KindAdminServerCert, nil)
			healthyBinding := id(w, c.must(201, "POST", "/api/v1/consumers/"+healthyConsumer+"/bindings", map[string]any{"certificateId": w.certID,
				"kind": fortios.KindAdminServerCert, "endpoints": []map[string]any{{"host": healthy.Host, "port": healthy.Port, "sni": "fw.lab.example.test"}}}))

			// Two published applications on one production Application Proxy
			// consumer. Application 2 of the double is not owned and is left out.
			graph, entraConn := configureEntra(w, c, graphdouble.Options{Delay: 45 * time.Second})
			proxy := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{"name": "Application Proxy fleet", "adapter": entra.New().Manifest().Type,
				"connectionProfileId": entraConn}))
			apps := []graphdouble.Application{graph.Apps[0], graph.Apps[2]}
			var proxyBindings []string
			for _, app := range apps {
				params := map[string]string{entra.ParamApplication: app.ID}
				w.approvePair(c, w.certID, proxy, entra.Kind, params)
				proxyBindings = append(proxyBindings, id(w, c.must(201, "POST", "/api/v1/consumers/"+proxy+"/bindings",
					map[string]any{"certificateId": w.certID, "kind": entra.Kind, "params": params})))
			}
			fleet := append([]string{failingBinding, healthyBinding}, proxyBindings...)

			// The review: the preview lists every binding, and the grant names all
			// of them, without an end date, as production renewals run.
			review := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": w.certID})
			if got := previewBindingIDs(review); !sameSet(got, fleet) {
				t.Fatalf("standing preview lists %v, want the whole fleet %v", got, fleet)
			}
			grantID := id(w, w.standingFor(c, 0, fleet, "renew", "deliver", "retry"))
			if got := stringsOf(w.approvals(c)[grantID]["bindingIds"]); !sameSet(got, fleet) {
				t.Fatalf("the grant names %v, want %v", got, fleet)
			}

			// The first issuance takes its own single-use approval; its delivery
			// to every consumer runs under the grant.
			w.singleUse(c, "issue", [2]string{"certificate", w.certID})
			w.issue()
			w.drive()
			first := w.fingerprint()
			if w.versionCount() != 1 || w.dev.ServedFingerprint() != first || healthy.ServedFingerprint() != first {
				t.Fatalf("initial delivery did not reach both firewalls\n%s", w.jobs())
			}
			if got := deliveryStates(w, first)[proxy]; got != "verified/succeeded" {
				t.Fatalf("initial Application Proxy delivery: %q\n%s", got, w.jobs())
			}
			for _, app := range apps {
				if graph.Thumbprint(app.ID) == "" || graph.Thumbprint(app.ID) != graph.Thumbprint(apps[0].ID) {
					t.Fatalf("application %s does not serve the delivered version", app.Name)
				}
			}

			// A change on the target side after the review: the Entra connection's
			// credential is rotated. The grant's scope is the certificate and its
			// pairings, so it stays whole. (The preview token also commits to the
			// prior grant, so compare against a preview taken after granting.)
			granted := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": w.certID})
			cred := "/api/v1/connection-profiles/" + entraConn + "/credential-certificate"
			c.must(204, "POST", cred+"/prepare", nil)
			graph.Register(downloadConnectionCertificate(w, c, cred+"/prepared"))
			w.singleUse(c, "credential_replace", [2]string{"connection_profile", entraConn})
			c.must(204, "POST", cred+"/activate", nil)
			c.must(204, "POST", "/api/v1/connection-profiles/"+entraConn+"/test-connection", nil)

			grant := w.approvals(c)[grantID]
			w.expect(grant, "state", "active")
			if got := stringsOf(grant["bindingIds"]); !sameSet(got, fleet) {
				t.Fatalf("after the credential rotation the grant names %v, want %v", got, fleet)
			}
			again := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "standing", "certificateId": w.certID})
			if again["scopeHash"] != granted["scopeHash"] || !sameSet(previewBindingIDs(again), fleet) {
				t.Fatalf("the rotation changed the reviewed scope: %v", again)
			}
			if prev, _ := again["previous"].(map[string]any); prev == nil || prev["id"] != grantID || prev["scopeChanged"] != false || !sameSet(stringsOf(prev["bindingIds"]), fleet) {
				t.Fatalf("the preview does not show the grant as still covering the fleet: %v", again["previous"])
			}

			at, view := renewalAt(w)
			if gap, _ := view["approvalGap"].(string); gap != "" {
				t.Fatalf("the forecast sees an approval gap %q although the grant covers every binding", gap)
			}
			orders, finals := w.ca.Requests(pebbletest.PathNewOrder), w.ca.Requests(pebbletest.PathFinalize)
			attempts0, uploads0, _, _ := graph.Counts()
			deploysBefore := len(w.jobsOfKind("deploy"))

			// The renewal falls due; the first firewall refuses every bind.
			w.clk.Set(at)
			w.dev.SetFaults(fortiosdouble.Faults{BindFails: true})
			scheduleRenewal(w)

			// Healthy peers verify the new version while the failing one is
			// still in its outage.
			peersVerified := func() bool {
				if w.versionCount() != 2 {
					return false
				}
				s := deliveryStates(w, w.fingerprint())
				return s[healthyConsumer] == "verified/succeeded" && s[proxy] == "verified/succeeded"
			}
			if mode == "brief" {
				if err := w.driveUntil(func() bool { return peersVerified() && failedBindAttempts(w, failing) > 0 }); err != nil {
					t.Fatal(err)
				}
				dep := deliveryOf(w, failing)
				if dep == nil || dep["state"] == "needs_attention" || dep["state"] == "failed" {
					t.Fatalf("the failing delivery gave up while its peers progressed: %v\n%s", dep, w.jobs())
				}
				if openFailureAlert(w, failing) != nil {
					t.Fatal("a temporary failure raised a parked-delivery alert before retry")
				}
			} else {
				w.drive()
				if !peersVerified() {
					t.Fatalf("the healthy peers were held back by the failing firewall: %v\n%s", deliveryStates(w, w.fingerprint()), w.jobs())
				}
				if openFailureAlert(w, failing) == nil {
					t.Fatalf("no open delivery alert for the parked firewall: %v", objects(w.get("/api/v1/alerts")["alerts"]))
				}
			}
			renewed := w.fingerprint()
			if renewed == first {
				t.Fatal("renewal did not produce a new certificate")
			}
			if healthy.ServedFingerprint() != renewed {
				t.Fatal("the healthy firewall does not serve the renewed certificate during the outage")
			}
			if w.dev.ServedFingerprint() != first {
				t.Fatal("the failing firewall changed what it serves during the outage")
			}
			for _, app := range apps {
				if graph.Thumbprint(app.ID) == graph.Thumbprint(graph.Apps[1].ID) || graph.Thumbprint(app.ID) != graph.Thumbprint(apps[0].ID) {
					t.Fatalf("application %s does not hold the renewed selection", app.Name)
				}
			}
			for _, consumer := range []string{healthyConsumer, proxy} {
				if a := openFailureAlert(w, consumer); a != nil {
					t.Fatalf("a healthy peer has an open delivery alert: %v", a)
				}
			}

			w.dev.SetFaults(fortiosdouble.Faults{})
			if mode == "parked" {
				parked, _ := deliveryOf(w, failing)["jobId"].(string)
				w.admin().must(202, "POST", "/api/v1/jobs/"+parked+"/retry", nil)
			}
			w.drive()

			if w.versionCount() != 2 || w.fingerprint() != renewed {
				t.Fatalf("scheduled renewal made %d versions, want 2\n%s", w.versionCount(), w.jobs())
			}
			states := deliveryStates(w, renewed)
			for _, consumer := range []string{failing, healthyConsumer, proxy} {
				if states[consumer] != "verified/succeeded" {
					t.Fatalf("states after recovery: %v\n%s", states, w.jobs())
				}
			}
			if got := w.probe(w.dev.Port).ServedLeafFingerprint; got != renewed {
				t.Errorf("recovered firewall serves %s on the wire, want %s", got, renewed)
			}
			if got := w.probe(healthy.Port).ServedLeafFingerprint; got != renewed {
				t.Errorf("healthy firewall serves %s on the wire, want %s", got, renewed)
			}
			if o, f := w.ca.Requests(pebbletest.PathNewOrder)-orders, w.ca.Requests(pebbletest.PathFinalize)-finals; o != 1 || f != 1 {
				t.Fatalf("the fleet renewal made %d orders and %d finalizations, want 1 and 1", o, f)
			}
			// One upload per published application; recovery elsewhere never
			// repeated an Entra write.
			if attempts, uploads, _, _ := graph.Counts(); attempts-attempts0 != len(apps) || uploads-uploads0 != len(apps) {
				t.Fatalf("Entra writes during the renewal: %d attempts, %d applied; want %d each", attempts-attempts0, uploads-uploads0, len(apps))
			}

			// Every renewal action ran under the one grant, which stays whole.
			issues := w.jobsOfKind("issue")
			if len(issues) == 0 || issues[0]["approvalId"] != grantID {
				t.Fatalf("the renewal order was not admitted under the standing grant: %v", issues)
			}
			deploys := w.jobsOfKind("deploy")
			if len(deploys)-deploysBefore < 3 {
				t.Fatalf("want a renewal delivery per consumer, got %d new delivery jobs\n%s", len(deploys)-deploysBefore, w.jobs())
			}
			for _, j := range deploys[:len(deploys)-deploysBefore] { // newest first
				if j["approvalId"] != grantID {
					t.Fatalf("renewal delivery %v ran without the standing grant", j)
				}
			}
			grant = w.approvals(w.admin())[grantID]
			w.expect(grant, "state", "active")
			if got := stringsOf(grant["bindingIds"]); !sameSet(got, fleet) {
				t.Fatalf("after the renewal the grant names %v, want %v", got, fleet)
			}
			for _, consumer := range []string{failing, healthyConsumer, proxy} {
				if a := openFailureAlert(w, consumer); a != nil {
					t.Errorf("delivery alert still open after recovery: %v", a)
				}
			}
			for _, cond := range w.openAlerts() {
				if cond == "approval_missing" || cond == "approval_due" {
					t.Errorf("open approval alert %q although the grant covers the fleet", cond)
				}
			}
		})
	}
}

func previewBindingIDs(preview map[string]any) []string {
	var out []string
	for _, b := range objects(preview["bindings"]) {
		if s, ok := b["id"].(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
