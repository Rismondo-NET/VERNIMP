package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/awsacm"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/packetfence"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/routeros"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/packetfencedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/routerosdouble"
)

// The selector, a single change and a CA-wide replacement must agree.
func checkKeyReviews(w *world, c *client, key, reason string) {
	w.t.Helper()
	orders := w.orders()
	path := "/api/v1/certificates/" + w.certID
	dst := objects(c.must(200, "GET", path+"?include=destinations", nil)["destinations"])[0]
	refusals, _ := objects(dst["bindings"])[0]["keyRefusals"].(map[string]any)
	draft := changeOf(w, []string{"web.lab.example.test"})
	draft["keyPolicy"] = key
	change := c.must(200, "POST", path+"/change/review", draft)
	bulk := c.must(200, "POST", reissuePath(w.caID)+"/review", map[string]any{"targetCaProfileId": w.caID, "keyPolicy": key})
	for where, value := range map[string]any{
		"selector": refusals[key], "change": objects(change["places"])[0]["problem"], "replacement": objects(bulk["items"])[0]["blocker"],
	} {
		message, _ := value.(string)
		if !strings.Contains(message, reason) || reason == "" && message != "" || strings.HasSuffix(message, "..") {
			w.t.Fatalf("%s, key %s: got %q, want %q", where, key, message, reason)
		}
	}
	if reason != "" {
		result := c.must(409, "POST", path+"/change", map[string]any{"change": draft, "review": change["review"], "ownPassword": adminPassword})
		if !strings.Contains(result["error"].(string), reason) {
			w.t.Fatalf("change refused for the wrong reason: %v", result["error"])
		}
	}
	if w.orders() != orders || w.versionCount() != 1 {
		w.t.Fatal("review or refused change ordered a certificate")
	}
}

func TestRouterOSSSTPKeyChoicesBeforeOrdering(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true, noDev: true})
	c := w.configureCA(options{keyPolicy: "rsa-3072"})
	w.issue()
	w.drive()
	d := routerosdouble.Start(t, w.clk)
	networkTarget(w, routeros.New(), d.Port, d.Credential, d.CurrentPin(), "lab")
	w.approvePair(c, w.certID, w.consumerID, routeros.KindSSTP, nil)
	c.must(201, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{
		"certificateId": w.certID, "kind": routeros.KindSSTP,
		"endpoints": []map[string]any{{"host": d.Host, "port": d.Port, "sni": "web.lab.example.test"}},
	})
	checkKeyReviews(w, c, "ecdsa-p384", "RSA key")
	checkKeyReviews(w, c, "rsa-4096", "")
	if d.Counts().Imports != 0 {
		t.Fatal("review imported a certificate")
	}
}

func TestACMKeyChoicesBeforeOrdering(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, _ := configureACM(w, c, acmdouble.Options{}, false)
	params := map[string]string{awsacm.ParamSlot: "web"}
	consumer := cloudPair(w, c, awsacm.Type, conn, awsacm.Kind, params, nil)
	// No delivery or setup information yet. The policy on the certificate
	// alone does not say what ACM holds.
	checkKeyReviews(w, c, "ecdsa-p384", "")
	if n, _, _, _ := d.Counts(); n != 0 {
		t.Fatal("review imported a certificate")
	}

	base := "/api/v1/consumers/" + consumer
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	w.standing(c, 180, "deliver", "retry")
	acmAcknowledgement(w, c, base, input)
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	assertCloudReadBack(w, dep)

	c = w.admin()
	checkKeyReviews(w, c, "ecdsa-p256", "")
	checkKeyReviews(w, c, "ecdsa-p384", "ACM replaces a certificate")
	checkKeyReviews(w, c, "rsa-4096", "ECDSA P-256")
	if n, _, _, _ := d.Counts(); n != 1 {
		t.Fatal("review repeated the import")
	}

	// A later selection which VERNIMP cannot identify must not inherit the
	// key of the delivered version.
	places, err := store.ListDeploymentBindings(w.ctx, w.app.DB.SQL(), dep.ID)
	backupOK(t, err)
	backupOK(t, store.SetDeploymentBindingConfigured(w.ctx, w.app.DB.SQL(), dep.ID, places[0].Key, strings.Repeat("a", 64), w.clk.Now()))
	checkKeyReviews(w, c, "ecdsa-p384", "")
}

func TestACMKeyFromSetupBeforeFirstDelivery(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, _ := configureACM(w, c, acmdouble.Options{}, false)
	params := map[string]string{awsacm.ParamARN: d.Seed(foreignACMLeaf(w))}
	consumer := cloudPair(w, c, awsacm.Type, conn, awsacm.Kind, params, nil)
	checkKeyReviews(w, c, "rsa-4096", "")
	place := store.SetupPlace{Kind: awsacm.Kind, Params: params, BindingID: w.bindingID, ConsumerID: consumer, KeepsKey: "ecdsa-p256"}
	backupOK(t, store.CreateSystemSetup(w.ctx, w.app.DB.SQL(), store.SystemSetup{
		ID: "inspected", ConnectionProfileID: conn, CertificateID: w.certID, State: store.SetupOpen,
		Created: w.clk.Now(), Updated: w.clk.Now(), Plan: store.SetupPlan{Places: []store.SetupPlace{place}},
	}))
	checkKeyReviews(w, c, "rsa-4096", "ECDSA P-256")
	if n, _, _, _ := d.Counts(); n != 0 {
		t.Fatal("the setup review changed ACM")
	}
}

func TestPacketFenceKeyChoicesBeforeOrdering(t *testing.T) {
	w, c, d := packetFenceFixture(t, "lab")
	choices := c.must(200, "GET", "/api/v1/session", nil)["leafKeys"].([]any)
	if len(choices) != len(leafChoices) {
		t.Fatal(choices)
	}
	for i, k := range leafChoices {
		choice := choices[i].(map[string]any)
		if choice["value"] != k || choice["label"] != pki.KeyPolicy(k).Words() {
			t.Fatal(choice)
		}
	}
	check := func(place map[string]any) {
		t.Helper()
		reasons := place["keyRefusals"].(map[string]any)
		if len(reasons) != 2 || reasons["ecdsa-p256"] != reasons["ecdsa-p384"] || !strings.Contains(reasons["ecdsa-p256"].(string), "PacketFence requires an RSA key") {
			t.Fatal(reasons)
		}
	}
	found := 0
	for _, entry := range c.must(200, "GET", "/api/v1/adapters", nil)["adapters"].([]any) {
		adapter := entry.(map[string]any)
		if adapter["type"] == packetfence.Type {
			for _, k := range adapter["binding_kinds"].([]any) {
				check(k.(map[string]any))
				found++
			}
		}
	}
	if found != 2 {
		t.Fatal("expected both PacketFence places")
	}
	for _, key := range leafChoices[2:] {
		cert := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
			"name": key, "names": []string{"web.example.test"}, "environment": "lab",
			"caProfileId": w.caID, "dnsProfileId": w.dnsID, "keyPolicy": key,
		}))
		w.approvePair(c, cert, w.consumerID, packetfence.KindRADIUS, nil)
		got := c.must(400, "POST", "/api/v1/consumers/"+w.consumerID+"/bindings", map[string]any{
			"certificateId": cert, "kind": packetfence.KindRADIUS,
		})
		if !strings.Contains(got["error"].(string), "PacketFence requires an RSA key") || len(d.Writes()) != 0 {
			t.Fatal(got)
		}
	}
	w.bindKind(packetfence.KindRADIUS, nil, nil)
	dst := c.must(200, "GET", "/api/v1/certificates/"+w.certID+"?include=destinations", nil)["destinations"].([]any)[0].(map[string]any)
	check(dst["bindings"].([]any)[0].(map[string]any))
	review := c.must(200, "POST", reissuePath(w.caID)+"/review", map[string]any{"targetCaProfileId": w.caID, "keyPolicy": "ecdsa-p384"})
	for _, item := range objects(review["items"]) {
		if item["certificateId"] == w.certID {
			if blocker := item["blocker"].(string); !strings.Contains(blocker, "PacketFence requires an RSA key") || !strings.Contains(blocker, "RADIUS") {
				t.Fatal(item["blocker"])
			}
			return
		}
	}
	t.Fatal("the replacement review omitted the PacketFence certificate")
}

func TestPacketFenceHeldPairingAllowsRenewal(t *testing.T) {
	for _, action := range []string{"scheduled", "renew now", "after expiry", "team approval"} {
		t.Run(action, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{loopback: true, noDev: true})
			c := w.configureCA(options{keyPolicy: "ecdsa-p256"})
			w.issue()
			w.drive()
			path := "/api/v1/certificates/" + w.certID
			c.must(204, "PUT", path+"/paused", map[string]any{"paused": false})
			d := packetfencedouble.Start(t, w.clk, w.ca.IssuerRootPEM)
			networkTarget(w, packetfence.New(), d.Port, d.Credential, d.Pin, "lab")
			// Restore a pairing saved before the adapter checked the key at pairing.
			backupOK(t, store.CreateBinding(w.ctx, w.app.DB.SQL(), store.Binding{ID: "previous", Kind: packetfence.KindRADIUS,
				CertificateID: w.certID, ConsumerID: w.consumerID, ConnectionProfileID: w.connID, Created: w.clk.Now(), FirstDelivery: store.FirstDeliveryHold}))
			v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
			backupOK(t, err)
			switch action {
			case "scheduled":
				review := c.must(200, "POST", reissuePath(w.caID)+"/review", map[string]any{"targetCaProfileId": w.caID})
				w.expect(objects(review["items"])[0], "blocker", "")
				plan := c.must(200, "POST", path+"/change/review", changeOf(w, []string{"new.lab.example.test"}))
				if problem := objects(plan["places"])[0]["problem"]; problem != nil {
					t.Fatal(problem)
				}
				w.clk.Set(v.NotAfter.Add(-24 * time.Hour))
				backupOK(t, w.app.Service.Schedule(w.ctx))
			case "renew now":
				c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "force_renew", "certificateId": w.certID})
				c.must(202, "POST", path+"/force-renew", nil)
			case "after expiry":
				w.clk.Set(v.NotAfter.Add(time.Hour))
				w.admin().must(202, "POST", path+"/issue", nil)
			case "team approval":
				manager, requester := w.user("scoped"), w.user("requester")
				team := portalTeam(w, c)
				c.must(204, "PUT", "/api/v1/connection-profiles/"+w.connID+"/available-teams", map[string]any{"teamIds": []string{team}})
				c.must(204, "PUT", "/api/v1/consumers/"+w.consumerID+"/owner-team", map[string]any{"teamId": team})
				c.must(204, "PUT", path+"/owner-team", map[string]any{"teamId": team})
				request := id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
				requestPath := "/api/v1/requests/" + request
				manager.must(200, "POST", requestPath+"/approve", nil)
				w.drive()
				if got := requester.must(200, "GET", requestPath, nil); got["state"] != "done" {
					t.Fatal(got["state"])
				}
			}
			w.drive()
			job, err := w.app.Engine.LatestJobOf(w.ctx, "issue", w.certID)
			backupOK(t, err)
			if job.State != engine.JobSucceeded || w.versionCount() != 2 {
				t.Fatalf("held place stopped renewal: %d versions\n%s", w.versionCount(), w.jobs())
			}
			checkIssuedKey(w, w.certID, "ecdsa-p256")
			binding, err := store.GetBinding(w.ctx, w.app.DB.SQL(), "previous")
			backupOK(t, err)
			if binding.FirstDelivery != store.FirstDeliveryHold || len(d.Writes()) != 0 {
				t.Fatal("renewal must leave the held place alone")
			}
		})
	}
}
