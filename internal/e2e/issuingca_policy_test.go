package e2e_test

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	wire "github.com/smallstep/scep"
)

func caPolicyPath(caID string) string { return issuingCAsPath + "/" + caID + "/policy" }

// wantedPolicy is the present policy with these values changed, as the form sends it.
func (w *world) wantedPolicy(c *client, caID string, change map[string]any) map[string]any {
	w.t.Helper()
	now := c.must(200, "GET", caPolicyPath(caID), nil)
	policy := now["policy"].(map[string]any)
	for k, v := range change {
		policy[k] = v
	}
	return map[string]any{"revision": now["revision"], "policy": policy}
}

func (w *world) approvePolicy(c *client, caID string, body map[string]any) {
	w.t.Helper()
	need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "ca_policy_change", "caProfileId": caID, "caPolicy": body})
	if need["required"] != "single_use" {
		w.t.Fatalf("a production CA changes without an approval: %v", need)
	}
	w.approve(c, map[string]any{"kind": "single_use", "action": "ca_policy_change", "objects": need["named"]})
}

// changePolicy goes the whole way of the console and returns the review.
func (w *world) changePolicy(c *client, caID string, change map[string]any) map[string]any {
	w.t.Helper()
	body := w.wantedPolicy(c, caID, change)
	review := c.must(200, "POST", caPolicyPath(caID)+"/review", body)
	if review["production"] == true {
		w.approvePolicy(c, caID, body)
	}
	body["reviewed"] = review["reviewed"]
	c.must(204, "PUT", caPolicyPath(caID), body)
	return review
}

// approveReviewed gives the single-use approval as the console does: with the
// limits of the CA that its preview showed.
func (w *world) approveReviewed(c *client, action, certificate string) map[string]any {
	w.t.Helper()
	need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": action, "certificateId": certificate})
	return w.approve(c, map[string]any{"kind": "single_use", "action": action, "objects": need["named"], "policyVersion": need["policyVersion"]})
}

func effectsOf(review map[string]any) []string {
	out := []string{}
	for _, e := range objects(review["effects"]) {
		out = append(out, fmt.Sprintf("%s %s: %s", e["kind"], e["name"], e["effect"]))
	}
	slices.Sort(out)
	return out
}

// issuedLeaf is the last certificate, checked against the chain of its CA for
// exactly these uses.
func (w *world) issuedLeaf(caID, certID string, uses ...x509.ExtKeyUsage) *x509.Certificate {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID)
	if err != nil {
		w.t.Fatalf("%v\n%s", err, w.jobs())
	}
	bundle, err := pki.ParseBundle([]byte(v.LeafPEM))
	backupOK(w.t, err)
	g, err := store.ActiveIssuingCAGeneration(w.ctx, w.app.DB.SQL(), caID)
	backupOK(w.t, err)
	issuer, err := x509.ParseCertificate(g.CertDER)
	backupOK(w.t, err)
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(issuer)
	if g.ChainPEM != "" {
		chain, err := pki.ParseBundle([]byte(g.ChainPEM))
		backupOK(w.t, err)
		all := append([]*x509.Certificate{chain.Leaf}, chain.Chain...)
		roots = x509.NewCertPool()
		roots.AddCert(all[len(all)-1])
		inter.AddCert(issuer)
		for _, parent := range all[:len(all)-1] {
			inter.AddCert(parent)
		}
	}
	if !slices.Equal(slices.Sorted(slices.Values(bundle.Leaf.ExtKeyUsage)), slices.Sorted(slices.Values(uses))) {
		w.t.Fatalf("the certificate has the uses %v, want %v", bundle.Leaf.ExtKeyUsage, uses)
	}
	for _, use := range uses {
		if _, err := bundle.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: w.clk.Now(), KeyUsages: []x509.ExtKeyUsage{use}}); err != nil {
			w.t.Fatal(err)
		}
	}
	return bundle.Leaf
}

const (
	forServers = x509.ExtKeyUsageServerAuth
	forClients = x509.ExtKeyUsageClientAuth
)

// The use of an active root goes from servers to both, back, and to clients.
// A certificate after each change is what the CA now issues.
func TestCAPolicyOfARootChanges(t *testing.T) { exerciseCAPolicy(t) }

func exerciseCAPolicy(t *testing.T) *world {
	t.Helper()
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.enableEnrollment()
	c := w.admin()
	caID := w.labRoot(c, "Example Lab CA")
	before, _, _ := issuingGeneration(w, caID+"-g1")
	first := w.ownKey(c, caID, "one.example.test")
	leaf := w.issuedLeaf(caID, first, forServers)
	for i, step := range []struct {
		eku  string
		uses []x509.ExtKeyUsage
	}{{"tls_both", []x509.ExtKeyUsage{forServers, forClients}}, {"tls_server", []x509.ExtKeyUsage{forServers}}, {"tls_client", []x509.ExtKeyUsage{forClients}}} {
		review := w.changePolicy(c, caID, map[string]any{"ekuTemplate": step.eku})
		w.expect(review, "production", false)
		w.issuedLeaf(caID, w.ownKey(c, caID, fmt.Sprintf("next%d.example.test", i)), step.uses...)
	}
	// Shorter and for one name only: the request is refused, the old certificate is not touched.
	w.changePolicy(c, caID, map[string]any{"leafValidityDays": 10, "allowedNamePatterns": []string{"*.example.test"}})
	c.must(400, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, "long.example.test"), "validityDays": 11})
	if again := w.issuedLeaf(caID, first, forServers); !again.Equal(leaf) {
		t.Fatal("a certificate that was issued before changed")
	}
	after, _, _ := issuingGeneration(w, caID+"-g1")
	if string(after.CertDER) != string(before.CertDER) || after.KeySecretID != before.KeySecretID {
		t.Fatal("the certificate of the CA changed")
	}
	got := c.must(200, "GET", caPolicyPath(caID), nil)
	history := objects(got["history"])
	w.expect(got, "revision", 5.0)
	if len(history) != 5 || len(objects(history[4]["changes"])) != 0 || history[0]["createdByName"] == nil {
		t.Fatalf("history: %v", history)
	}
	last := objects(history[3]["changes"])
	if len(last) != 1 || last[0]["field"] != "ekuTemplate" || last[0]["before"] != "tls_server" || last[0]["after"] != "tls_both" {
		t.Fatalf("first change: %v", last)
	}
	if n := w.count(`SELECT count(*) FROM audit_log WHERE action='issuing_ca.policy_changed' AND object_id=? AND json_extract(detail,'$.before.ekuTemplate')<>'' AND json_extract(detail,'$.after.ekuTemplate')<>''`, caID); n != 4 {
		t.Fatalf("%d entries with before and after", n)
	}
	return w
}

// The case that started this: a production subordinate that a parent outside
// VERNIMP signed issues server certificates only, and has to issue client
// certificates too. Nothing that was approved before gets wider by itself.
func TestCAPolicyOfASignedSubordinateChanges(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.enableEnrollment()
	c := w.admin()
	root, _ := newTestCAChain(w, 1)
	caID, _ := w.subordinate(c, root, 180)
	w.expect(c.must(200, "GET", issuingCAsPath+"/"+caID, nil), "environment", "production")

	managed := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Intranet", "caProfileId": caID, "names": []string{"svc.lab.example.test"}, "keyPolicy": "ecdsa-p256", "renewBeforeDays": 10}))
	standing := func() {
		w.approve(c, map[string]any{"kind": "standing", "certificateId": managed, "bindingIds": []string{}, "actions": []string{"renew"}})
	}
	standing()
	w.singleUse(c, "issue", [2]string{"certificate", managed})
	c.must(202, "POST", "/api/v1/certificates/"+managed+"/issue", nil)
	w.drive()
	first := w.issuedLeaf(caID, managed, forServers)

	input := enrollmentProfileInput("Linux servers", caID)
	input["identifiers"] = []string{"route.lab.example.test"}
	profile := c.must(201, "POST", "/api/v1/acme-profiles", input)
	path := "/api/v1/acme-profiles/" + id(w, profile)
	w.singleUse(c, "acme_profile_activate", [2]string{"acme_profile", id(w, profile)})
	profile = c.must(200, "POST", path+"/activate", nil)
	w.singleUse(c, "acme_eab_create", [2]string{"acme_profile", id(w, profile)})
	core := newACMERouteClient(t, w, profile["directory"].(string), c.must(201, "POST", path+"/eab", map[string]any{"label": "web01", "grantDays": 90}))
	enrolled := func(uses ...x509.ExtKeyUsage) {
		t.Helper()
		order := acmesFinalizeRouteOrder(t, w, core, "route.lab.example.test")
		raw, _, err := core.Certificates.Get(order.Certificate, true)
		backupOK(t, err)
		bundle, err := pki.ParseBundle(raw)
		backupOK(t, err)
		if !slices.Equal(bundle.Leaf.ExtKeyUsage, uses) {
			t.Fatalf("ACME issues for %v, want %v", bundle.Leaf.ExtKeyUsage, uses)
		}
	}
	unchanged := func() string {
		standing := map[string]any{}
		for id, a := range w.approvals(c) {
			if a["kind"] == "standing" {
				standing[id] = a
			}
		}
		return store.JSONString([]any{w.count(`SELECT count(*) FROM versions`), c.must(200, "GET", "/api/v1/acme-profiles", nil), c.must(200, "GET", "/api/v1/certificates/"+managed, nil), standing})
	}

	// Server to both.
	both := w.wantedPolicy(c, caID, map[string]any{"ekuTemplate": "tls_both"})
	review := c.must(200, "POST", caPolicyPath(caID)+"/review", both)
	w.expect(review, "production", true)
	if got, want := effectsOf(review), []string{"acme Linux servers: kept", "certificate Intranet: kept"}; !slices.Equal(got, want) {
		t.Fatalf("effects %q, want %q in %v", got, want, review["effects"])
	}
	both["reviewed"] = review["reviewed"]
	c.must(403, "PUT", caPolicyPath(caID), both)
	w.approvePolicy(c, caID, w.wantedPolicy(c, caID, map[string]any{"ekuTemplate": "tls_client"}))
	c.must(403, "PUT", caPolicyPath(caID), both) // approved is another policy
	w.approvePolicy(c, caID, both)
	state := unchanged()
	c.must(409, "PUT", caPolicyPath(caID), with(both, "reviewed", "something else"))
	c.must(204, "PUT", caPolicyPath(caID), both)
	c.must(409, "PUT", caPolicyPath(caID), both) // somebody has the old page open
	spent := w.count(`SELECT count(*) FROM approvals WHERE action='ca_policy_change' AND state='used'`)
	if spent != 1 {
		t.Fatalf("%d approvals spent", spent)
	}
	w.expect(c.must(200, "GET", issuingCAsPath+"/"+caID, nil)["policy"].(map[string]any), "ekuTemplate", "tls_both")
	if now := unchanged(); now != state {
		t.Fatalf("the change touched a certificate, a profile or a standing approval:\n%s\n%s", state, now)
	}

	// A new request gets both. The older grant and the older approval do not.
	request := c.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, "door.lab.example.test"), "validityDays": 30})["certificateId"].(string)
	stale := map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]any{{"type": "certificate", "id": request}}, "password": adminPassword}
	c.must(409, "POST", approvals, stale) // it does not say which limits the person saw
	w.approveReviewed(c, "issue", request)
	c.must(200, "POST", "/api/v1/csr-requests/"+request+"/sign", nil)
	w.issuedLeaf(caID, request, forServers, forClients)
	enrolled(forServers)
	renew := func() {
		w.clk.Advance(21 * 24 * time.Hour)
		c = w.admin()
		w.drive()
	}
	renew()
	second := w.issuedLeaf(caID, managed, forServers)
	if second.Equal(first) {
		t.Fatalf("not renewed\n%s", w.jobs())
	}
	standing()
	renew()
	if third := w.issuedLeaf(caID, managed, forServers, forClients); third.Equal(second) {
		t.Fatal("not renewed after the new approval")
	}

	// Both to clients only: what is for servers is refused, also under a newer approval.
	review = w.changePolicy(c, caID, map[string]any{"ekuTemplate": "tls_client"})
	if got, want := effectsOf(review), []string{"acme Linux servers: refused", "certificate Intranet: changed", "template Web server: refused"}; !slices.Equal(got, want) {
		t.Fatalf("effects %q, want %q in %v", got, want, review["effects"])
	}
	renew()
	w.issuedLeaf(caID, managed, forClients)
	// The grant was for servers. An order can start, but nothing is signed.
	n := w.versionCount()
	if order, err := core.Orders.New([]string{"route.lab.example.test"}); err == nil {
		if _, err = core.Orders.UpdateForCSR(order.Finalize, acmesMustStapleCSR(t, "route.lab.example.test")); err == nil {
			t.Fatal("a grant for servers issued a client certificate")
		}
	}
	if w.versionCount() != n {
		t.Fatal("a grant for servers issued a client certificate")
	}
}

// A SCEP grant keeps the limits that it was given under. Another name that the
// CA allows since then needs a new approval.
func TestCAPolicyLeavesASCEPGrantAsItWas(t *testing.T) {
	w := newWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	enableSCEP(w)
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example Devices CA", "environment": "production", "allowedNamePatterns": []string{"one.lab.example.test"},
		"issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
	input, _ := approveRootActivation(w, c, caID, map[string]any{})
	c.must(200, "POST", issuingCAsPath+"/"+caID+"/activate", input)
	profile := c.must(201, "POST", scepProfiles, scepBody(caID, "Printers", "static")) // for *.lab.example.test
	path := scepProfiles + "/" + id(w, profile)
	approve := func() {
		need := c.must(200, "POST", approvals+"/preview", map[string]any{"action": "scep_grant_create", "scepProfileId": id(w, profile)})
		w.approve(c, map[string]any{"kind": "single_use", "action": "scep_grant_create", "objects": need["named"], "policyVersion": need["policyVersion"]})
	}
	grant := func() { c.must(200, "POST", path+"/grant", map[string]any{"grantDays": 30}) }
	enroll := func(name string, want wire.PKIStatus) {
		t.Helper()
		if reply := newSCEPDevice(w, profile["url"].(string)).enroll(name, profile["challenge"].(string)); reply.PKIStatus != want {
			t.Fatalf("%s answers %q %q, want %q", name, string(reply.PKIStatus), string(reply.FailInfo), string(want))
		}
	}
	granted := func() any { return c.must(200, "GET", path, nil)["grantId"] }
	approve()
	grant()
	first := granted()
	enroll("one.lab.example.test", wire.SUCCESS)
	enroll("two.lab.example.test", wire.FAILURE)
	w.changePolicy(c, caID, map[string]any{"ekuTemplate": "tls_both", "allowedNamePatterns": []string{"*.lab.example.test"}})
	enroll("one.lab.example.test", wire.SUCCESS)
	enroll("two.lab.example.test", wire.FAILURE)
	if granted() != first || first == "" {
		t.Fatalf("the grant is another one: %v, %v", first, granted())
	}
	// An approval from before a change gives a grant with the limits from then.
	c.must(204, "DELETE", path+"/grant", nil)
	w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"one.lab.example.test"}})
	approve()
	w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"*.lab.example.test"}})
	grant()
	enroll("two.lab.example.test", wire.FAILURE)
	enroll("one.lab.example.test", wire.SUCCESS)
	c.must(204, "DELETE", path+"/grant", nil)
	approve()
	grant()
	enroll("two.lab.example.test", wire.SUCCESS)
	// Narrower holds at once, for the new grant too.
	w.changePolicy(c, caID, map[string]any{"allowedNamePatterns": []string{"one.lab.example.test"}})
	enroll("two.lab.example.test", wire.FAILURE)
	enroll("one.lab.example.test", wire.SUCCESS)
}

// What the certificate of the CA or of a parent forbids is refused with its
// name and the field, and nothing changes.
func TestCAPolicyStaysWithinTheChain(t *testing.T) {
	for name, tc := range map[string]struct {
		own, parent   []x509.ExtKeyUsage
		parentNames   []string
		change        map[string]any
		field, phrase string
	}{
		"use, this CA":          {own: []x509.ExtKeyUsage{forServers}, change: map[string]any{"ekuTemplate": "tls_both"}, field: "ekuTemplate", phrase: "The certificate of this CA does not allow client certificates"},
		"use, parent":           {parent: []x509.ExtKeyUsage{forServers}, change: map[string]any{"ekuTemplate": "tls_client"}, field: "ekuTemplate", phrase: `The certificate of the parent CA "Lab intermediate" does not allow client certificates`},
		"name outside":          {change: map[string]any{"allowedNamePatterns": []string{"www.example.org"}}, field: "allowedNamePatterns", phrase: "The certificate of this CA does not allow the name www.example.org"},
		"name excluded":         {change: map[string]any{"allowedNamePatterns": []string{"a.blocked.lab.example.test"}}, field: "allowedNamePatterns", phrase: "The certificate of this CA does not allow"},
		"name outside a parent": {parentNames: []string{"one.lab.example.test"}, change: map[string]any{"allowedNamePatterns": []string{"two.lab.example.test"}}, field: "allowedNamePatterns", phrase: `parent CA "Lab intermediate"`},
		"no name":               {change: map[string]any{"allowedNamePatterns": []string{"not a name"}}, field: "allowedNamePatterns", phrase: "not a DNS name"},
		"longer than the CA":    {change: map[string]any{"leafValidityDays": 181}, field: "leafValidityDays", phrase: "ends in 179 days"},
		"sign-in to Windows":    {change: map[string]any{"allowKerberosLogon": true}, field: "allowKerberosLogon", phrase: "certificate templates"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
			c := w.admin()
			root, _ := newTestCAChain(w, 2)
			inter := testCA{key: testSigningKey(t)}
			parent := *root.cert
			parent.Subject.CommonName, parent.RawSubject, parent.MaxPathLen = "Lab intermediate", nil, 1
			parent.SerialNumber, parent.ExtKeyUsage, parent.PermittedDNSDomains = root.cert.SerialNumber, tc.parent, tc.parentNames
			inter.cert = signTestCertificate(t, &parent, root.cert, root.key, inter.key.Public())
			caID, csr := createSubordinate(w, c, "lab")
			template := signedSubordinateTemplate(w, csr)
			template.ExtKeyUsage = tc.own
			bundle := uploadBundle(signTestCertificate(t, template, inter.cert, inter.key, csr.PublicKey), inter.cert, root.cert)
			approveIssuingCA(w, c, caID, bundle)
			c.must(200, "PUT", issuingCAsPath+"/"+caID+"/signed-certificate", bundle)

			limits := c.must(200, "GET", caPolicyPath(caID), nil)["limits"].(map[string]any)
			w.expect(limits, "days", 179.0)
			w.expect(limits, "pathLength", 0.0)
			if own := objects(limits["names"])[0]; store.JSONString([]any{own["permitted"], own["excluded"]}) != `[[".lab.example.test"],["blocked.lab.example.test"]]` {
				t.Fatalf("the names of its certificate: %v", own)
			}
			w.expect(limits["clientAuth"].(map[string]any), "allowed", tc.own == nil && tc.parent == nil)
			body := w.wantedPolicy(c, caID, tc.change)
			for _, call := range [][2]string{{"POST", caPolicyPath(caID) + "/review"}, {"PUT", caPolicyPath(caID)}} {
				got := c.must(400, call[0], call[1], body)
				if got["field"] != tc.field || !strings.Contains(got["error"].(string), tc.phrase) {
					t.Fatalf("%s: %v", call[0], got)
				}
			}
			// The path length and the domains are part of the certificate.
			for _, fixed := range []string{"pathLength", "permittedDNSDomains", "keyPolicy", "caValidityDays"} {
				c.must(400, "POST", caPolicyPath(caID)+"/review", map[string]any{"revision": 1, "policy": map[string]any{fixed: 1}})
			}
			if w.count(`SELECT count(*) FROM issuing_ca_policy_versions WHERE ca_profile_id=?`, caID) != 1 {
				t.Fatal("a refused change was stored")
			}
		})
	}
}

// Only an administrator changes it, and of two at once only one does.
func TestCAPolicyChangeIsOneAdministratorsAtATime(t *testing.T) {
	w := newWorld(t)
	c, other := w.admin(), w.admin()
	caID := w.labRoot(c, "Example Lab CA")
	body := w.wantedPolicy(c, caID, map[string]any{"ekuTemplate": "tls_both"})
	for _, role := range []string{"viewer", "operator"} {
		person := w.user(role)
		got := person.must(200, "GET", caPolicyPath(caID), nil)
		if got["limits"] == nil {
			t.Fatalf("%s does not see what the CA may issue: %v", role, got)
		}
		person.must(403, "POST", caPolicyPath(caID)+"/review", body)
		person.must(403, "PUT", caPolicyPath(caID), body)
	}
	second := w.wantedPolicy(other, caID, map[string]any{"ekuTemplate": "tls_client"})
	body["reviewed"] = c.must(200, "POST", caPolicyPath(caID)+"/review", body)["reviewed"]
	second["reviewed"] = other.must(200, "POST", caPolicyPath(caID)+"/review", second)["reviewed"]
	codes := make([]int, 2)
	var wg sync.WaitGroup
	wg.Go(func() { codes[0], _ = c.do("PUT", caPolicyPath(caID), body, nil) })
	wg.Go(func() { codes[1], _ = other.do("PUT", caPolicyPath(caID), second, nil) })
	wg.Wait()
	slices.Sort(codes)
	if !slices.Equal(codes, []int{204, 409}) || w.count(`SELECT count(*) FROM issuing_ca_policy_versions WHERE ca_profile_id=?`, caID) != 2 {
		t.Fatalf("two changes at once answer %v", codes)
	}
	// Something that uses the CA came after the review.
	late := w.wantedPolicy(c, caID, map[string]any{"leafValidityDays": 5})
	late["reviewed"] = c.must(200, "POST", caPolicyPath(caID)+"/review", late)["reviewed"]
	c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Late", "caProfileId": caID, "names": []string{"late.example.test"}, "keyPolicy": "ecdsa-p256"})
	if got := c.must(409, "PUT", caPolicyPath(caID), late); !strings.Contains(got["error"].(string), "Review it again") {
		t.Fatal(got)
	}
	// Neither a CA that waits for its certificate nor a retired one.
	draft, _ := createSubordinate(w, c, "lab")
	if c.must(200, "GET", caPolicyPath(draft), nil)["limits"] != nil {
		t.Fatal("a CA without a certificate has limits")
	}
	c.must(409, "POST", caPolicyPath(draft)+"/review", body)
	unused := w.labRoot(c, "Unused CA")
	c.must(204, "POST", caProfile(unused)+"/retire", map[string]any{"confirmName": "Unused CA"})
	c.must(200, "GET", caPolicyPath(unused), nil)
	c.must(409, "POST", caPolicyPath(unused)+"/review", body)
}

// A backup brings the policy back that it was made with, and the history of it.
func TestCAPolicyTravelsWithABackup(t *testing.T) {
	w := newWorld(t)
	w.cfg.Listen = "127.0.0.1:0"
	c := w.admin()
	caID := w.labRoot(c, "Example Lab CA")
	w.changePolicy(c, caID, map[string]any{"ekuTemplate": "tls_both"})
	_, archive := w.copyBackup()
	w.changePolicy(c, caID, map[string]any{"ekuTemplate": "tls_client"})
	w.restoreFrom(archive)
	w.enableEnrollment()
	c = w.admin()
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	got := c.must(200, "GET", caPolicyPath(caID), nil)
	w.expect(got, "revision", 2.0)
	w.issuedLeaf(caID, w.ownKey(c, caID, "one.example.test"), forServers, forClients)
	w.changePolicy(c, caID, map[string]any{"ekuTemplate": "tls_server"})
	w.issuedLeaf(caID, w.ownKey(c, caID, "two.example.test"), forServers)
}

func TestTenantCAPolicy(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	beta := cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	mine := id(s.world, alpha.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Alpha secret project", "environment": "lab"}))
	now := alpha.must(t, 200, "GET", caPolicyPath(mine), nil)
	policy := now["policy"].(map[string]any)
	policy["ekuTemplate"] = "tls_both"
	body := map[string]any{"revision": now["revision"], "policy": policy}
	for _, call := range []struct {
		method, path string
		body         any
	}{{"GET", caPolicyPath(mine), nil}, {"POST", caPolicyPath(mine) + "/review", body}, {"PUT", caPolicyPath(mine), body}} {
		if code, out := beta.status(t, call.method, call.path, call.body); code != 404 || strings.Contains(strings.ToLower(out), "alpha") {
			t.Fatalf("%s from another tenant: %d %s", call.path, code, out)
		}
		if call.method != "GET" {
			for _, role := range []authz.Role{authz.Viewer, authz.Operator} {
				person := s.person(call.method+string(role), map[string]authz.Role{"alpha": role, "beta": authz.Admin}, "alpha")
				if code, _ := person.status(t, call.method, call.path, call.body); code != 403 {
					t.Fatalf("%s as %s: %d", call.path, role, code)
				}
			}
		}
	}
	// The administrator of the tenant changes its own CA.
	owner := s.person("owner", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	body["reviewed"] = owner.must(t, 200, "POST", caPolicyPath(mine)+"/review", body)["reviewed"]
	if code, out := owner.status(t, "PUT", caPolicyPath(mine), body); code != 204 {
		t.Fatalf("%d %s", code, out)
	}
	if s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='issuing_ca.policy_changed' AND object_id=?`, mine) != 1 {
		t.Fatal("no entry in the history of the tenant")
	}
}
