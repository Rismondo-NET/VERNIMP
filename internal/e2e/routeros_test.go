package e2e_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/builtin"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/routeros"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/routerosdouble"
)

// routerWorld connects the double through the registered adapter and gives the
// certificate two places: the web server VERNIMP comes in through and api-ssl,
// which had no certificate.
func routerWorld(t *testing.T, autoRollback bool) (*world, *routerosdouble.Double, *client) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.setPolicy(autoRollback)
	c := w.issue()
	w.drive()
	d := routerosdouble.Start(t, w.clk)
	a, err := builtin.Registry().Get(routeros.Type)
	if err != nil {
		t.Fatal(err)
	}
	registry := adapters.NewRegistry(fortios.New(), a)
	w.app.Service.Adapters, w.app.Deployer.Adapters = registry, registry
	w.connID = id(w, c.must(201, "POST", "/api/v1/connection-profiles", map[string]any{
		"name": "branch router", "adapter": routeros.Type, "environment": store.EnvLab, "host": d.Host, "port": d.Port,
		"pins": []string{d.CurrentPin()}, "token": d.Credential, "allowLoopback": true,
	}))
	w.consumerID = id(w, c.must(201, "POST", "/api/v1/consumers", map[string]any{
		"name": "branch router", "adapter": routeros.Type, "connectionProfileId": w.connID, "environment": store.EnvLab,
	}))
	for _, kind := range []string{routeros.KindWeb, routeros.KindAPI} {
		w.approvePair(c, w.certID, w.consumerID, kind, nil)
		body := map[string]any{"certificateId": w.certID, "kind": kind, "params": map[string]string{}}
		if kind == routeros.KindAPI {
			body["endpoints"] = []map[string]any{{"host": d.Host, "port": d.APIPort, "sni": "router.lab.example.test"}}
		}
		w.bindingID = id(w, c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", body))
	}
	return w, d, c
}

func deliverRouter(w *world, c *client) store.Deployment {
	w.t.Helper()
	c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy", map[string]any{"bindingId": w.bindingID, "versionNumber": 1})
	w.drive()
	return w.deploymentFor(w.consumerID)
}

func TestRouterOSDeliverySurvivesLostAnswersAndAnOutage(t *testing.T) {
	w, d, c := routerWorld(t, false)
	d.SetFaults(routerosdouble.Faults{LostFile: true, LostImport: true, LostSelection: true, Outage: 6 * time.Second})
	dep := deliverRouter(w, c)
	fp := w.fingerprint()
	if dep.Stage != "verified" || dep.State != deploy.StateSucceeded || d.CurrentFingerprint() != fp || d.Selected("api-ssl") != dep.ObjectName {
		t.Fatalf("delivery ended %s/%s\n%s", dep.Stage, dep.State, w.jobs())
	}
	// api-ssl and www-ssl are selected once each, and the certificate and its
	// intermediate are imported once, although one answer was lost.
	if n := d.Counts(); n.Imports != 2 || n.Selects != 2 || n.Outages == 0 || len(d.Files()) != 0 {
		t.Fatalf("%+v, files %v", n, d.Files())
	}
	obs, err := store.ListObservations(w.ctx, w.app.DB.SQL(), dep.ID)
	for _, port := range []int{d.Port, d.APIPort} {
		if err != nil || !slices.ContainsFunc(obs, func(o store.Observation) bool {
			return o.Purpose == "deploy" && o.FingerprintMatch && o.Port == port && o.ServedLeafFP == fp
		}) {
			t.Fatalf("port %d was not observed: %v", port, err)
		}
	}
	if !slices.Equal(w.connection().Pins, []string{d.CurrentPin()}) {
		t.Fatal("the pin of the connection did not follow")
	}
	password := strings.SplitN(d.Credential, ":", 2)[1]
	for _, said := range []string{w.answers.String(), w.logs.String()} {
		if strings.Contains(said, password) || strings.Contains(said, "PRIVATE KEY") {
			t.Fatal("a secret appeared in API answers or logs")
		}
	}
	n := d.Counts()
	if dep = deliverRouter(w, c); dep.Stage != "verified" || d.Counts() != n {
		t.Fatalf("a repeated delivery wrote again: %+v", d.Counts())
	}
}

// Someone changes the router while a delivery runs or after it. VERNIMP then
// leaves the router as it is.
func TestRouterOSKeepsWhatSomeoneElseChanged(t *testing.T) {
	t.Run("service turned off before the upload", func(t *testing.T) {
		w, d, c := routerWorld(t, false)
		// The plan reads the clock last.
		d.Before(func(_, path string) {
			if path == "/system/clock" {
				d.SetService("api-ssl", "disabled", "true")
			}
		})
		if dep := deliverRouter(w, c); dep.State == deploy.StateSucceeded || d.Counts() != (routerosdouble.Counts{}) {
			t.Fatalf("%s/%s %+v\n%s", dep.Stage, dep.State, d.Counts(), w.jobs())
		}
		if !strings.Contains(w.jobs(), "the RouterOS listener api-ssl is not running") {
			t.Fatal(w.jobs())
		}
	})
	t.Run("service turned off after the certificate arrived", func(t *testing.T) {
		w, d, c := routerWorld(t, false)
		d.Before(func(_, _ string) {
			if d.Counts().Imports == 1 {
				d.SetService("api-ssl", "disabled", "true")
			}
		})
		if dep := deliverRouter(w, c); dep.State == deploy.StateSucceeded || d.Counts() != (routerosdouble.Counts{Files: 1, Imports: 1}) {
			t.Fatalf("%s/%s %+v\n%s", dep.Stage, dep.State, d.Counts(), w.jobs())
		}
	})
	t.Run("certificate replaced before the selection", func(t *testing.T) {
		w, d, c := routerWorld(t, false)
		other := routerosdouble.Start(t, w.clk).Certificates()[0]
		d.Before(func(_, path string) {
			// The first look at the services after the certificate and its
			// intermediate were imported.
			if path == "/ip/service" && d.Counts().Imports == 2 {
				d.Replace(d.Certificates()[1].Name, other.Leaf, other.Key)
			}
		})
		if dep := deliverRouter(w, c); dep.State == deploy.StateSucceeded || d.Counts().Selects != 0 {
			t.Fatalf("%s/%s %+v\n%s", dep.Stage, dep.State, d.Counts(), w.jobs())
		}
	})
	t.Run("former certificate replaced before the undo", func(t *testing.T) {
		w, d, c := routerWorld(t, false)
		former, other := routerosdouble.Start(t, w.clk).Certificates()[0], routerosdouble.Start(t, w.clk).Certificates()[0]
		d.Put("by-hand", former.Leaf, former.Key)
		d.SetService("api-ssl", "certificate", "by-hand")
		dep := deliverRouter(w, c)
		if dep.Stage != "verified" {
			t.Fatal(w.jobs())
		}
		undo := func() {
			c.must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/rollback", map[string]any{"bindingId": w.bindingID})
			w.drive()
		}
		n := d.Counts()
		d.Replace("by-hand", other.Leaf, other.Key)
		undo()
		if d.Selected("api-ssl") != dep.ObjectName || d.Counts() != n || !strings.Contains(w.jobs(), "no longer holds the certificate to select") {
			t.Fatalf("api-ssl %s\n%s", d.Selected("api-ssl"), w.jobs())
		}
	})
}

func TestRouterOSRollbackAfterAFailedCheck(t *testing.T) {
	w, d, c := routerWorld(t, true)
	before := d.CurrentFingerprint()
	d.SetFaults(routerosdouble.Faults{KeepServing: true})
	dep := deliverRouter(w, c)
	if dep.State != deploy.StateRolledBack || d.Selected("www-ssl") != "webfig" || d.Selected("api-ssl") != "none" || d.CurrentFingerprint() != before {
		t.Fatalf("%s/%s, www-ssl %s, api-ssl %s\n%s", dep.Stage, dep.State, d.Selected("www-ssl"), d.Selected("api-ssl"), w.jobs())
	}
	if !slices.Contains(w.connection().Pins, d.CurrentPin()) {
		t.Fatal("the connection no longer accepts the certificate the router serves")
	}
}
