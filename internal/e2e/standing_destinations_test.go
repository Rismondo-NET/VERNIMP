package e2e_test

import (
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/graphdouble"
)

// The standing preview names each Entra binding's published application and
// connection. The origin comes only from that binding's latest delivery plan:
// never invented before the first delivery and never copied to a sibling.
// Showing it does not change the IDs or the approval scope.
func TestStandingPreviewNamesEachPublishedApplication(t *testing.T) {
	w, c, graph, conn, consumer := entraDeliveryFixture(t, graphdouble.Options{Delay: 45 * time.Second}, 0, 2)
	question := map[string]any{"action": "standing", "certificateId": w.certID}
	apps := map[string]graphdouble.Application{}
	preview := func() (map[string]any, map[string]map[string]any) {
		t.Helper()
		p := c.must(200, "POST", "/api/v1/approvals/preview", question)
		out := map[string]map[string]any{}
		for _, b := range objects(p["bindings"]) {
			app, ok := b["publishedApplication"].(map[string]any)
			if !ok {
				t.Fatalf("binding %v has no published application", b["id"])
			}
			out[b["id"].(string)] = app
		}
		if len(out) != 2 {
			t.Fatalf("want two Entra bindings in the preview, got %v", p["bindings"])
		}
		return p, out
	}

	first, before := preview()
	seen := map[string]bool{}
	for binding, app := range before {
		w.expect(app, "connectionProfileId", conn)
		for _, i := range []int{0, 2} {
			if app["objectId"] == graph.Apps[i].ID {
				apps[binding] = graph.Apps[i]
			}
		}
		if _, ok := apps[binding]; !ok || seen[apps[binding].ID] {
			t.Fatalf("binding %s names the wrong application: %v", binding, app)
		}
		seen[apps[binding].ID] = true
		if origin, ok := app["origin"]; ok && origin != nil && origin != "" {
			t.Fatalf("origin %v shown before any delivery", origin)
		}
	}
	again, _ := preview()
	if again["scopeHash"] != first["scopeHash"] {
		t.Fatal("a repeated preview changed the scope")
	}

	submitEntraDelivery(w, c, consumer)
	driveEntraJobs(w)
	if dep := w.deploymentFor(consumer); dep.Stage != "verified" {
		t.Fatalf("local delivery did not verify: %s/%s (%s)\n%s", dep.Stage, dep.State, dep.FailureCode, w.jobs())
	}

	after, delivered := preview()
	for binding, app := range delivered {
		want := apps[binding]
		w.expect(app, "objectId", want.ID)
		w.expect(app, "connectionProfileId", conn)
		w.expect(app, "origin", "https://"+want.Host)
	}
	if after["scopeHash"] != first["scopeHash"] {
		t.Fatal("showing the delivered origins changed the scope")
	}
}
