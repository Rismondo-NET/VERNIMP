package e2e_test

import (
	"crypto/x509"
	"encoding/asn1"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	wire "github.com/smallstep/scep"
)

// policyWorld is an installation with one production CA for servers, which
// issues for up to 40 days, and one certificate that renews by itself.
func policyWorld(t *testing.T) (w *world, c *client, caID string) {
	w = newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c = w.admin()
	caID = w.productionCA(c, "Example Servers CA", nil)
	w.certID = w.policyCertificate(c, caID, "Intranet", "intranet.lab.example.test")
	return w, c, caID
}

func (w *world) productionCA(c *client, name string, more map[string]any) string {
	w.t.Helper()
	body := map[string]any{"name": name, "environment": "production", "leafValidityDays": 40, "caValidityDays": 3650}
	maps.Copy(body, more)
	caID := id(w, c.must(201, "POST", issuingCAsPath, body))
	input, _ := approveRootActivation(w, c, caID, map[string]any{})
	c.must(200, "POST", issuingCAsPath+"/"+caID+"/activate", input)
	return caID
}

func (w *world) policyCertificate(c *client, caID, name, dns string) string {
	w.t.Helper()
	certID := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": name, "caProfileId": caID, "names": []string{dns}, "keyPolicy": "rsa-3072", "renewBeforeDays": 13}))
	w.approveRenewals(c, certID)
	w.approveReviewed(c, "issue", certID)
	c.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	w.drive()
	return certID
}

func (w *world) approveRenewals(c *client, certID string) {
	w.t.Helper()
	w.approve(c, map[string]any{"kind": "standing", "certificateId": certID, "bindingIds": []string{}, "actions": []string{"renew"}, "expiresInMinutes": 60 * 24 * 400})
}

// leafDays is issuedLeaf, and how many days that certificate is valid.
func (w *world) leafDays(caID string, days int, uses ...x509.ExtKeyUsage) *x509.Certificate {
	w.t.Helper()
	leaf := w.issuedLeaf(caID, w.certID, uses...)
	if got := int(leaf.NotAfter.Sub(leaf.NotBefore).Round(24*time.Hour) / (24 * time.Hour)); got != days {
		w.t.Fatalf("the certificate is valid for %d days, want %d", got, days)
	}
	return leaf
}

// withoutTemplates leaves out the templates that every new CA has.
func withoutTemplates(review map[string]any) []map[string]any {
	return slices.DeleteFunc(objects(review["effects"]), func(e map[string]any) bool { return e["kind"] == "template" })
}

// certificateAlerts leaves out that nobody made a backup of the test.
func certificateAlerts(w *world) []string {
	return slices.DeleteFunc(w.openAlerts(), func(condition string) bool { return condition == "backup_stale" })
}

func usersOf(review map[string]any) []string {
	return slices.DeleteFunc(effectsOf(review), func(e string) bool { return strings.HasPrefix(e, "template ") })
}

var (
	wider    = map[string]any{"ekuTemplate": "tls_both", "leafValidityDays": 60}
	narrower = map[string]any{"ekuTemplate": "tls_server", "leafValidityDays": 40}
)

// Whatever keeps, replaces or moves an approval gives it no newer policy than
// the one that a person reviewed for it. The issued certificate says so.
func TestCAPolicyStaysAsReviewedInEveryApproval(t *testing.T) {
	type step func(w *world, c *client, caID string)
	path := func(w *world) string { return "/api/v1/certificates/" + w.certID }
	change := func(w *world, c *client, caID string, names ...string) {
		draft := map[string]any{"caProfileId": caID, "dnsProfileIds": []string{}, "names": names, "keyPolicy": "rsa-3072"}
		plan := c.must(200, "POST", path(w)+"/change/review", draft)
		c.must(202, "POST", path(w)+"/change", map[string]any{"change": draft, "review": plan["review"], "ownPassword": adminPassword})
	}
	widen := func(w *world, c *client, caID string) { w.changePolicy(c, caID, wider) }
	reissue := func(w *world, c *client, caID string) {
		review := c.must(200, "POST", reissuePath(caID)+"/review", map[string]any{})
		c.must(200, "POST", reissuePath(caID), with(reissueBody(review, "", ""), "ownPassword", adminPassword))
	}
	rename := func(w *world, c *client, _ string) {
		c.must(204, "PUT", path(w)+"/name", renameBody(w, c, "Intranet", "Intranet of the office"))
	}
	for name, tc := range map[string]struct {
		steps []step
		order bool // the steps issue one
		both  bool // for both uses
		after bool // so is every renewal
	}{
		"renamed after": {steps: []step{widen, rename}},
		"wider, narrower, wider": {steps: []step{widen, func(w *world, c *client, caID string) { w.changePolicy(c, caID, narrower) },
			func(w *world, c *client, caID string) { w.changePolicy(c, caID, with(wider, "leafValidityDays", 70)) }, rename}},
		"changed before, ordered after":  {order: true, steps: []step{func(w *world, c *client, caID string) { change(w, c, caID, "office.lab.example.test") }, widen}},
		"changed after":                  {order: true, both: true, after: true, steps: []step{widen, func(w *world, c *client, caID string) { change(w, c, caID, "office.lab.example.test") }}},
		"reissued before, ordered after": {order: true, steps: []step{reissue, widen}},
		"reissued after":                 {order: true, both: true, steps: []step{widen, reissue}},
		"approved again after":           {after: true, steps: []step{widen, func(w *world, c *client, _ string) { w.approveRenewals(c, w.certID) }}},
	} {
		t.Run(name, func(t *testing.T) {
			w, c, caID := policyWorld(t)
			check := func(both bool) *x509.Certificate {
				t.Helper()
				if both {
					return w.leafDays(caID, 60, forServers, forClients)
				}
				return w.leafDays(caID, 40, forServers)
			}
			last := w.leafDays(caID, 40, forServers)
			for _, step := range tc.steps {
				step(w, c, caID)
			}
			w.drive()
			if tc.order {
				next := check(tc.both)
				if next.Equal(last) {
					t.Fatalf("nothing was issued\n%s", w.jobs())
				}
				last = next
			}
			for range 2 {
				w.clk.Set(last.NotAfter.Add(-10 * 24 * time.Hour))
				w.drive()
				next := check(tc.after)
				if next.Equal(last) {
					t.Fatalf("not renewed\n%s", w.jobs())
				}
				last = next
			}
		})
	}
	t.Run("moved to another CA", func(t *testing.T) {
		w, c, caID := policyWorld(t)
		next := w.productionCA(c, "Example Office CA", nil)
		w.changePolicy(c, next, wider)
		change(w, c, next, "intranet.lab.example.test")
		w.changePolicy(c, next, map[string]any{"leafValidityDays": 80})
		w.drive()
		last := w.leafDays(next, 60, forServers, forClients)
		w.changePolicy(c, caID, wider)
		w.clk.Set(last.NotAfter.Add(-10 * 24 * time.Hour))
		w.drive()
		if w.leafDays(next, 60, forServers, forClients).Equal(last) {
			t.Fatalf("not renewed\n%s", w.jobs())
		}
	})
	t.Run("through the portal", func(t *testing.T) {
		w := newWorld(t)
		w.configure(options{noBinding: true})
		c, requester := w.admin(), w.user("requester")
		w.user("scoped")
		caID := w.productionCA(c, "Example Servers CA", nil)
		w.caID, w.certID = caID, w.policyCertificate(c, caID, "Intranet", "intranet.lab.example.test")
		c.must(204, "PUT", path(w)+"/owner-team", map[string]any{"teamId": portalTeam(w, c)})
		first := w.leafDays(caID, 40, forServers)
		request := "/api/v1/requests/" + id(w, requester.must(201, "POST", "/api/v1/requests", map[string]any{"type": "renew", "certificateId": w.certID}))
		seen := c.must(200, "GET", request, nil)["policyVersion"]
		if requester.must(200, "GET", request, nil)["policyVersion"] != nil {
			t.Fatal("the requester sees the version of the policy")
		}
		review := w.changePolicy(c, caID, wider)
		if got, want := usersOf(review), []string{"certificate Intranet: kept", "request Intranet: changed"}; !slices.Equal(got, want) {
			t.Fatalf("effects %q, want %q", got, want)
		}
		c.must(409, "POST", request+"/approve", map[string]any{"ownPassword": adminPassword, "policyVersion": seen})
		now := c.must(200, "GET", request, nil)["policyVersion"]
		c.must(200, "POST", request+"/approve", map[string]any{"ownPassword": adminPassword, "policyVersion": now})
		w.changePolicy(c, caID, map[string]any{"leafValidityDays": 80})
		w.drive()
		if w.leafDays(caID, 60, forServers, forClients).Equal(first) {
			t.Fatalf("not issued\n%s", w.jobs())
		}
	})
	t.Run("by a program", func(t *testing.T) {
		w, c, caID := policyWorld(t)
		first := w.leafDays(caID, 40, forServers)
		w.changePolicy(c, caID, wider)
		setMCPModes(c, map[string]any{"enabled": true, "productionApprovalRequired": false})
		token, _ := createMCPToken(t, c, map[string]any{})
		if out, failed := mcpTool(t, w.newClient(), token, "renew_certificate", map[string]any{"certificateId": w.certID}); failed {
			t.Fatalf("%v", out)
		}
		w.drive()
		if w.leafDays(caID, 40, forServers).Equal(first) {
			t.Fatalf("not issued\n%s", w.jobs())
		}
	})
}

// A shorter validity moves every renewal after it, and stops none: at any time
// from the change until long after the old expiry a valid certificate is there.
func TestCAPolicyShorterValidityKeepsRenewing(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example Lab CA", "environment": "lab", "leafValidityDays": 90, "caValidityDays": 3650}))
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Intranet", "caProfileId": caID, "names": []string{"intranet.lab.example.test"}, "keyPolicy": "ecdsa-p256", "renewBeforeDays": 30}))
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	first := w.leafDays(caID, 90, forServers)
	review := w.changePolicy(c, caID, map[string]any{"leafValidityDays": 10})
	if e := withoutTemplates(review); len(e) != 1 || e[0]["effect"] != "changed" || !strings.Contains(e[0]["text"].(string), "is valid for 10 days. It then renews 3 days before it ends, because 30 days do not fit.") {
		t.Fatalf("effects %v", e)
	}
	versions := w.versionCount()
	for end := first.NotAfter.Add(30 * 24 * time.Hour); w.clk.Now().Before(end); w.clk.Advance(6 * time.Hour) {
		w.drive()
		v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
		backupOK(t, err)
		if !w.clk.Now().Before(v.NotAfter) {
			t.Fatalf("the certificate ended at %s\n%s", v.NotAfter, w.jobs())
		}
	}
	w.leafDays(caID, 10, forServers)
	// The first renews 30 days before its end. From then on one renews about every seven days.
	if n := w.versionCount() - versions; n < 7 || n > 12 {
		t.Fatalf("%d renewals in 60 days", n)
	}
	if open := certificateAlerts(w); len(open) != 0 {
		t.Fatalf("alerts %v", open)
	}
}

// Only the end of the chain makes a renewal wait for the CA. A shorter validity
// that fits before that end wakes it, without a new certificate of the CA.
func TestCAPolicyWakesWhatWaitsForTheCA(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example Lab CA", "environment": "lab", "leafValidityDays": 60, "caValidityDays": 70}))
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Intranet", "caProfileId": caID, "names": []string{"intranet.lab.example.test"}, "keyPolicy": "ecdsa-p256", "renewBeforeDays": 30}))
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	first := w.leafDays(caID, 60, forServers)
	w.clk.Set(first.NotAfter.Add(-5 * 24 * time.Hour)) // the chain ends in 15 days
	w.drive()
	waits := func() (parked, jobs int) {
		return w.count(`SELECT count(*) FROM jobs WHERE state='needs_attention' AND cause_code='issuing_ca_expiring'`), w.count(`SELECT count(*) FROM jobs`)
	}
	parked, jobs := waits()
	for range 3 {
		w.clk.Advance(time.Hour)
		w.drive()
	}
	if p, n := waits(); parked != 1 || p != 1 || n != jobs || !w.issuedLeaf(caID, w.certID, forServers).Equal(first) {
		t.Fatalf("the renewal does not wait for the CA\n%s", w.jobs())
	}
	w.changePolicy(w.admin(), caID, map[string]any{"leafValidityDays": 9})
	w.drive()
	w.leafDays(caID, 9, forServers)
}

// An approval that does not cover what the CA issues now stops the renewal once,
// with one alert that says why, and a fitting approval lets it go on.
func TestCAPolicyRenewalWaitsOnceForAnApproval(t *testing.T) {
	w, c, caID := policyWorld(t)
	first := w.leafDays(caID, 40, forServers)
	review := w.changePolicy(c, caID, map[string]any{"ekuTemplate": "tls_client"})
	if e := withoutTemplates(review); !slices.Equal(usersOf(review), []string{"certificate Intranet: refused"}) || !strings.Contains(e[0]["text"].(string), "Approve it again after the change.") {
		t.Fatalf("effects %v", review["effects"])
	}
	w.clk.Set(first.NotAfter.Add(-10 * 24 * time.Hour))
	type tried struct{ jobs, steps, alerts, history int }
	count := func() tried {
		return tried{w.count(`SELECT count(*) FROM jobs`), w.count(`SELECT COALESCE(sum(attempts),0) FROM steps`),
			len(certificateAlerts(w)), w.count(`SELECT count(*) FROM audit_log WHERE action NOT LIKE 'session.%'`)}
	}
	w.drive()
	before := count()
	if before.alerts != 1 {
		t.Fatalf("%d alerts, want one: %v\n%s", before.alerts, w.openAlerts(), w.jobs())
	}
	for range 6 {
		w.clk.Advance(20 * time.Minute)
		w.drive()
	}
	if after := count(); after != before {
		t.Fatalf("while it waits: %+v, before %+v\n%s", after, before, w.jobs())
	}
	const why = "This CA issues more than when the approval was given. Approve it again."
	alerts := store.JSONString(objects(w.get("/api/v1/alerts")["alerts"]))
	if !strings.Contains(alerts, why) && !strings.Contains(alerts, "the CA issues more than when the current approval was given") {
		t.Fatalf("the alert does not say why: %s", alerts)
	}
	w.restart()
	w.drive()
	if !w.issuedLeaf(caID, w.certID, forServers).Equal(first) {
		t.Fatal("issued without an approval that covers it")
	}
	w.approveRenewals(w.admin(), w.certID)
	w.drive()
	w.leafDays(caID, 40, forClients)
	if open := certificateAlerts(w); len(open) != 0 {
		t.Fatalf("alerts %v", open)
	}
}

// The review asks what signing asks, for each thing that will be signed.
func TestCAPolicyReviewNamesWhatIsOnItsWay(t *testing.T) {
	texts := func(review map[string]any) map[string]string {
		out := map[string]string{}
		for _, e := range withoutTemplates(review) {
			out[e["kind"].(string)+" "+e["name"].(string)+": "+e["effect"].(string)] = e["text"].(string)
		}
		return out
	}
	review := func(w *world, c *client, caID string, change map[string]any) (body map[string]any, effects map[string]string) {
		body = w.wantedPolicy(c, caID, change)
		out := c.must(200, "POST", caPolicyPath(caID)+"/review", body)
		return with(body, "reviewed", out["reviewed"]), texts(out)
	}
	t.Run("a pending change and a move", func(t *testing.T) {
		w, c, caID := policyWorld(t)
		next := w.productionCA(c, "Example Office CA", nil)
		only := map[string]any{"allowedNamePatterns": []string{"intranet.lab.example.test"}}
		change := func(certID, ca, name string) {
			path := "/api/v1/certificates/" + certID + "/change"
			draft := map[string]any{"caProfileId": ca, "dnsProfileIds": []string{}, "names": []string{name}, "keyPolicy": "rsa-3072"}
			plan := c.must(200, "POST", path+"/review", draft)
			c.must(202, "POST", path, map[string]any{"change": draft, "review": plan["review"], "ownPassword": adminPassword})
		}
		moving := w.policyCertificate(c, caID, "Wiki", "wiki.lab.example.test")
		body, effects := review(w, c, next, only)
		if len(effects) != 0 {
			t.Fatalf("effects %v", effects)
		}
		w.approvePolicy(c, next, body)
		change(moving, next, "wiki.lab.example.test") // between the review and saving
		if got := c.must(409, "PUT", caPolicyPath(next), body); !strings.Contains(got["error"].(string), "Review it again") {
			t.Fatal(got)
		}
		_, effects = review(w, c, next, only)
		if want := map[string]string{"order Wiki: refused": "The CA would not allow wiki.lab.example.test."}; !maps.Equal(effects, want) {
			t.Fatalf("effects %v", effects)
		}
		change(w.certID, caID, "office.lab.example.test")
		_, effects = review(w, c, caID, only)
		if effects["order Intranet: refused"] != "The CA would not allow office.lab.example.test." || effects["certificate Intranet: refused"] != "" {
			t.Fatalf("effects %v", effects)
		}
	})
	t.Run("key usages", func(t *testing.T) {
		w, c, caID := policyWorld(t)
		w.changePolicy(c, caID, map[string]any{"keyUsages": []string{"digital_signature", "key_encipherment"}})
		w.approveRenewals(c, w.certID)
		_, effects := review(w, c, caID, map[string]any{"keyUsages": []string{"digital_signature"}})
		if want := map[string]string{"certificate Intranet: changed": "The next certificate has the key usage digital signature."}; !maps.Equal(effects, want) {
			t.Fatalf("effects %v", effects)
		}
	})
	t.Run("some names of a profile", func(t *testing.T) {
		w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
		w.enableEnrollment()
		c := w.admin()
		caID := w.labRoot(c, "Example Lab CA")
		input := enrollmentProfileInput("Linux servers", caID)
		input["identifiers"] = []string{"one.lab.example.test", "two.lab.example.test"}
		profile := c.must(201, "POST", "/api/v1/acme-profiles", input)
		path := "/api/v1/acme-profiles/" + id(w, profile)
		profile = c.must(200, "POST", path+"/activate", nil)
		core := newACMERouteClient(t, w, profile["directory"].(string), c.must(201, "POST", path+"/eab", map[string]any{"label": "web01"}))
		if _, err := core.Orders.New([]string{"two.lab.example.test"}); err != nil {
			t.Fatal(err)
		}
		_, effects := review(w, c, caID, map[string]any{"allowedNamePatterns": []string{"one.lab.example.test"}})
		if got := effects["acme Linux servers: partly"]; got != "The CA would not allow two.lab.example.test. It still allows one.lab.example.test." && got != "The CA would not allow two.lab.example.test." {
			t.Fatalf("effects %v", effects)
		}
		if len(effects) != 2 || !slices.ContainsFunc(slices.Collect(maps.Keys(effects)), func(k string) bool { return strings.HasPrefix(k, "acme_order ") && strings.HasSuffix(k, ": refused") }) {
			t.Fatalf("the open order is missing: %v", effects)
		}
	})
	t.Run("a device that waits", func(t *testing.T) {
		w := newWorld(t)
		w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
		enableSCEP(w)
		c := w.admin()
		caID := w.labRoot(c, "Example Devices CA")
		profile := c.must(201, "POST", scepProfiles, scepBody(caID, "Printers", "manual"))
		newSCEPDevice(w, profile["url"].(string)).enroll("two.lab.example.test", "")
		_, effects := review(w, c, caID, map[string]any{"allowedNamePatterns": []string{"one.lab.example.test"}})
		if want := map[string]string{"scep_request two.lab.example.test: refused": "The CA would not allow two.lab.example.test.",
			"scep Printers: partly": "The CA would not allow *.lab.example.test. It still allows one.lab.example.test."}; !maps.Equal(effects, want) {
			t.Fatalf("effects %v", effects)
		}
	})
	t.Run("a second ACME order for the same name", func(t *testing.T) {
		w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
		w.enableEnrollment()
		c := w.admin()
		caID := w.labRoot(c, "Example Lab CA")
		input := enrollmentProfileInput("Linux servers", caID)
		input["identifiers"] = []string{"one.lab.example.test"}
		profile := c.must(201, "POST", "/api/v1/acme-profiles", input)
		path := "/api/v1/acme-profiles/" + id(w, profile)
		profile = c.must(200, "POST", path+"/activate", nil)
		first := newACMERouteClient(t, w, profile["directory"].(string), c.must(201, "POST", path+"/eab", map[string]any{"label": "web01"}))
		second := newACMERouteClient(t, w, profile["directory"].(string), c.must(201, "POST", path+"/eab", map[string]any{"label": "web02"}))
		if _, err := first.Orders.New([]string{"one.lab.example.test"}); err != nil {
			t.Fatal(err)
		}
		change := map[string]any{"allowedNamePatterns": []string{"two.lab.example.test"}}
		body := w.wantedPolicy(c, caID, change)
		before := c.must(200, "POST", caPolicyPath(caID)+"/review", body)
		body["reviewed"] = before["reviewed"]
		// A second account opens an order for the same name after the review.
		if _, err := second.Orders.New([]string{"one.lab.example.test"}); err != nil {
			t.Fatal(err)
		}
		if got := c.must(409, "PUT", caPolicyPath(caID), body); !strings.Contains(got["error"].(string), "Review it again") {
			t.Fatal(got)
		}
		after := c.must(200, "POST", caPolicyPath(caID)+"/review", w.wantedPolicy(c, caID, change))
		var ids []string
		for _, e := range withoutTemplates(after) {
			if e["kind"] == "acme_order" && e["effect"] == "refused" {
				itemID, _ := e["itemId"].(string)
				if itemID == "" {
					t.Fatalf("missing itemId on acme_order effect: %v", e)
				}
				ids = append(ids, itemID)
			}
		}
		if len(ids) != 2 || ids[0] == ids[1] {
			t.Fatalf("want two distinct acme_order itemIds, got %v in %v", ids, after["effects"])
		}
	})
}

// H1: a wildcard profile whose approval only allows one exact name reports
// losing that name when the CA moves to another name, and partial loss when a
// second grant still works.
func TestCAPolicyWildcardApprovalLoss(t *testing.T) {
	t.Run("SCEP loses its last working name", func(t *testing.T) {
		w := newWorld(t)
		w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
		enableSCEP(w)
		c := w.admin()
		caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example Devices CA", "environment": "production",
			"allowedNamePatterns": []string{"one.lab.example.test"}, "issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
		input, _ := approveRootActivation(w, c, caID, map[string]any{})
		c.must(200, "POST", issuingCAsPath+"/"+caID+"/activate", input)
		profile := c.must(201, "POST", scepProfiles, scepBody(caID, "Printers", "static")) // for *.lab.example.test
		path := scepProfiles + "/" + id(w, profile)
		need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "scep_grant_create", "scepProfileId": id(w, profile)})
		w.approve(c, map[string]any{"kind": "single_use", "action": "scep_grant_create", "objects": need["named"], "policyVersion": need["policyVersion"]})
		c.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30})
		w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"*.lab.example.test"}})
		review := w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"two.lab.example.test"}})
		got := withoutTemplates(review)
		if len(got) != 1 || got[0]["kind"] != "scep" || got[0]["effect"] != "refused" || !strings.Contains(got[0]["text"].(string), "one.lab.example.test") {
			t.Fatalf("effects %v", got)
		}
		for _, name := range []string{"one.lab.example.test", "two.lab.example.test"} {
			if reply := newSCEPDevice(w, profile["url"].(string)).enroll(name, profile["challenge"].(string)); reply.PKIStatus != wire.FAILURE {
				t.Fatalf("%s enrolled after CA moved away: %q", name, string(reply.PKIStatus))
			}
		}
	})
	t.Run("ACME partial loss across two grants", func(t *testing.T) {
		w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
		w.enableEnrollment()
		c := w.admin()
		caID := w.productionCA(c, "Example ACME CA", map[string]any{"allowedNamePatterns": []string{"one.lab.example.test"}})
		input := enrollmentProfileInput("Fleet", caID)
		input["identifiers"] = []string{"*.lab.example.test"}
		input["challenges"] = []string{"dns-01"}
		profile := c.must(201, "POST", "/api/v1/acme-profiles", input)
		path := "/api/v1/acme-profiles/" + id(w, profile)
		w.singleUse(c, "acme_profile_activate", [2]string{"acme_profile", id(w, profile)})
		c.must(200, "POST", path+"/activate", nil)
		eab := func(label string) {
			need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "acme_eab_create", "acmeProfileId": id(w, profile)})
			w.approve(c, map[string]any{"kind": "single_use", "action": "acme_eab_create", "objects": need["named"], "policyVersion": need["policyVersion"]})
			c.must(201, "POST", path+"/eab", map[string]any{"label": label, "grantDays": 90})
		}
		eab("web01")
		w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"*.lab.example.test"}})
		eab("web02")
		review := c.must(200, "POST", caPolicyPath(caID)+"/review", w.wantedPolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"two.lab.example.test"}}))
		got := withoutTemplates(review)
		if len(got) != 1 || got[0]["kind"] != "acme" || got[0]["effect"] != "partly" || !strings.Contains(got[0]["text"].(string), "two.lab.example.test") {
			t.Fatalf("effects %v", got)
		}
	})
}

// H2: the review shares the renewal headroom decision with signing, at day one
// (for the planned renewal start) and at day seven (when renewal is due).
func TestCAPolicyRenewalHeadroomMatchesSigning(t *testing.T) {
	setup := func(t *testing.T) (w *world, c *client, caID string) {
		t.Helper()
		w = newWorldWith(t, worldOptions{noCA: true, noDev: true})
		c = w.admin()
		caID = id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Short Lab CA", "environment": "lab", "leafValidityDays": 10, "caValidityDays": 11}))
		w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Intranet", "caProfileId": caID, "names": []string{"intranet.lab.example.test"}, "keyPolicy": "ecdsa-p256"}))
		c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
		w.drive()
		if w.versionCount() != 1 {
			t.Fatalf("versions=%d, want 1", w.versionCount())
		}
		return w, c, caID
	}
	checkReview := func(t *testing.T, w *world, c *client, caID string) {
		t.Helper()
		review := c.must(200, "POST", caPolicyPath(caID)+"/review", w.wantedPolicy(c, caID, map[string]any{"leafValidityDays": 9}))
		got := withoutTemplates(review)
		if len(got) != 1 || got[0]["kind"] != "certificate" || got[0]["effect"] != "refused" {
			t.Fatalf("effects %v", got)
		}
		text := got[0]["text"].(string)
		if !strings.Contains(text, "Renew the certificate of the CA first") || !strings.Contains(text, "longer validity") {
			t.Fatalf("unexpected remedy: %q", text)
		}
	}

	// Control: limit 10 renews to version 2 at day 7 with zero parked jobs.
	t.Run("control limit 10 renews", func(t *testing.T) {
		w, c, caID := setup(t)
		w.clk.Advance(24 * time.Hour) // day 1
		c = w.admin()
		checkReview(t, w, c, caID)
		w.clk.Advance(6 * 24 * time.Hour) // day 7
		c = w.admin()
		checkReview(t, w, c, caID)
		w.drive()
		if w.versionCount() != 2 {
			t.Fatalf("control did not renew: versions=%d\n%s", w.versionCount(), w.jobs())
		}
		if n := w.count(`SELECT count(*) FROM jobs WHERE state='needs_attention' AND cause_code='issuing_ca_expiring'`); n != 0 {
			t.Fatalf("control parked %d jobs", n)
		}
	})

	// The end of the CA already shortens the renewal at day 7 to little more than four days.
	t.Run("limit 4 ends hours earlier", func(t *testing.T) {
		w, c, caID := setup(t)
		w.clk.Advance(24 * time.Hour)
		c = w.admin()
		got := withoutTemplates(c.must(200, "POST", caPolicyPath(caID)+"/review", w.wantedPolicy(c, caID, map[string]any{"leafValidityDays": 4})))
		if len(got) != 1 || got[0]["effect"] != "changed" || !strings.Contains(got[0]["text"].(string), "ends less than a day earlier") {
			t.Fatalf("effects %v", got)
		}
	})

	// Reduced to limit 9 at day 1 or day 7: review warns, then renewal parks.
	for name, changeAtDay := range map[string]int{"changed at day 1": 1, "changed at day 7": 7} {
		t.Run(name, func(t *testing.T) {
			w, c, caID := setup(t)
			w.clk.Advance(time.Duration(changeAtDay) * 24 * time.Hour)
			c = w.admin()
			checkReview(t, w, c, caID)
			w.changePolicy(c, caID, map[string]any{"leafValidityDays": 9})
			// A renewal that waits already doesn't hide that the CA refuses the name.
			// It keeps the certificate from being renewed by hand too.
			gone := withoutTemplates(c.must(200, "POST", caPolicyPath(caID)+"/review", w.wantedPolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"other.lab.example.test"}})))
			if len(gone) != 1 || gone[0]["effect"] != "refused" || !strings.Contains(gone[0]["text"].(string), "would not allow intranet.lab.example.test") {
				t.Fatalf("refusal of a waiting certificate: %v", gone)
			}
			// Already waiting under limit 9: reviewing limit 8 reports no new wait.
			further := withoutTemplates(c.must(200, "POST", caPolicyPath(caID)+"/review", w.wantedPolicy(c, caID, map[string]any{"leafValidityDays": 8})))
			if len(further) != 0 {
				t.Fatalf("already-waiting certificate listed as effect: %v", further)
			}
			if changeAtDay < 7 {
				w.clk.Advance(time.Duration(7-changeAtDay) * 24 * time.Hour)
				c = w.admin()
			}
			w.drive()
			if w.versionCount() != 1 {
				t.Fatalf("limit 9 renewed unexpectedly: versions=%d", w.versionCount())
			}
			if n := w.count(`SELECT count(*) FROM jobs WHERE state='needs_attention' AND cause_code='issuing_ca_expiring'`); n != 1 {
				t.Fatalf("parked jobs=%d, want 1\n%s", n, w.jobs())
			}
			// Force renewal keeps its exemption.
			c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
			w.drive()
			if w.versionCount() != 2 {
				t.Fatalf("force renewal did not bypass replacement wait: versions=%d\n%s", w.versionCount(), w.jobs())
			}
		})
	}
}

// M3: same-CA replacement review names when later renewals follow an older
// standing approval with other limits, and clears once re-approved.
func TestCAPolicySameCAReplacementNamesOlderApproval(t *testing.T) {
	w, c, caID := policyWorld(t)
	note := func() string {
		review := c.must(200, "POST", reissuePath(caID)+"/review", map[string]any{})
		items := objects(review["items"])
		if len(items) != 1 {
			t.Fatalf("items=%v", items)
		}
		got, _ := items[0]["renewalApproval"].(string)
		return got
	}
	if got := note(); got != "" {
		t.Fatalf("unexpected note before widening: %q", got)
	}
	w.changePolicy(c, caID, wider)
	got := note()
	if !strings.Contains(got, "server authentication") || !strings.Contains(got, "40 days") {
		t.Fatalf("renewalApproval=%q, want server authentication and 40 days", got)
	}
	w.approveRenewals(c, w.certID)
	if got := note(); got != "" {
		t.Fatalf("unexpected note after re-approving: %q", got)
	}
}

// M2: a production approval from before migration 0159 for a Domain controller
// template opens one approval_due alert before renewal is due, and renewal goes
// on after a new approval.
func TestCAPolicyMigratedWindowsSignInApproval(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	caID := w.productionCA(c, "Example AD CA", map[string]any{"ekuTemplate": "tls_both", "leafValidityDays": 90})
	w.singleUse(c, "ca_template_logon", [2]string{"ca_profile", caID})
	c.must(204, "POST", issuingCAsPath+"/"+caID+"/template-logon", map[string]any{})
	var dcTemplate string
	for _, tpl := range objects(c.must(200, "GET", "/api/v1/ca-profiles/"+caID+"/templates", nil)["templates"]) {
		if tpl["name"] == "Domain controller" {
			dcTemplate = tpl["id"].(string)
		}
	}
	if dcTemplate == "" {
		t.Fatal("Domain controller template missing")
	}
	certID := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
		"name": "DC01", "caProfileId": caID, "templateId": dcTemplate, "environment": "production",
		"keyPolicy": "ecdsa-p256", "names": []string{"dc01.lab.example.test"},
	}))
	w.certID = certID
	w.approveRenewals(c, certID)
	w.approveReviewed(c, "issue", certID)
	c.must(202, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("initial DC issuance failed\n%s", w.jobs())
	}

	// Simulate migration 0159 on a standing approval created before 0159:
	// revision 1 lacks allowKerberosLogon, revision 2 keeps it, old approval points to revision 1.
	if _, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE approvals SET ca_policy=? WHERE kind='standing' AND certificate_id=?`, caID+":1", certID); err != nil {
		t.Fatal(err)
	}
	// Renewal for a 90-day cert is at day 60; advance to day 56 (4 days before due,
	// inside the default 7-day approvalNoticeDays window).
	w.clk.Advance(56 * 24 * time.Hour)
	c = w.admin()
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("renewal ran early: versions=%d", w.versionCount())
	}
	alerts := certificateAlerts(w)
	if !slices.Equal(alerts, []string{"approval_due"}) {
		t.Fatalf("alerts before renewal due = %v, want [approval_due]", alerts)
	}
	alertJSON := store.JSONString(objects(w.get("/api/v1/alerts")["alerts"]))
	if !strings.Contains(alertJSON, "the CA issues more than when the current approval was given") {
		t.Fatalf("alert does not explain the cause: %s", alertJSON)
	}
	certView := c.must(200, "GET", "/api/v1/certificates/"+certID, nil)
	if certView["approvalGap"] != "renew" {
		t.Fatalf("certificate approvalGap=%v, want renew", certView["approvalGap"])
	}

	// Approving unattended renewal again closes the alert and lets renewal proceed.
	w.approveRenewals(c, certID)
	w.drive()
	if open := certificateAlerts(w); len(open) != 0 {
		t.Fatalf("alerts did not close after new approval: %v", open)
	}
	w.clk.Advance(5 * 24 * time.Hour) // past day 60
	w.drive()
	if w.versionCount() != 2 {
		t.Fatalf("renewal did not proceed after new approval: versions=%d\n%s", w.versionCount(), w.jobs())
	}
	leaf := w.issuedLeaf(caID, certID, forServers, forClients)
	wantKDC := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}
	wantSC := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
	if !slices.ContainsFunc(leaf.UnknownExtKeyUsage, wantKDC.Equal) || !slices.ContainsFunc(leaf.UnknownExtKeyUsage, wantSC.Equal) {
		t.Fatalf("renewed DC certificate lost Windows sign-in EKUs: %v", leaf.UnknownExtKeyUsage)
	}
	if open := certificateAlerts(w); len(open) != 0 {
		t.Fatalf("alerts after renewal: %v", open)
	}
}
