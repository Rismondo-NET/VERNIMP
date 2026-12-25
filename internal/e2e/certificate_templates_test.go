package e2e_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestCertificateTemplates(t *testing.T) {
	w := newWorldWith(t, worldOptions{loopback: true})
	w.configure(options{noBinding: true})
	admin := setScanAllowlist(w, "127.0.0.1/32")
	caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{
		"name": "Template lab CA", "environment": "lab", "ekuTemplate": "tls_both",
		"issuerUrl": "http://ca.example.test/issuer.crt", "crlUrl": "http://ca.example.test/issuer.crl",
	}))
	admin.must(204, "POST", issuingCAsPath+"/"+caID+"/template-logon", map[string]any{})
	path := "/api/v1/ca-profiles/" + caID + "/templates"
	viewer := w.user("viewer")
	listed := objects(viewer.must(200, "GET", path, nil)["templates"])
	if len(listed) != 5 {
		t.Fatalf("templates: %v", listed)
	}
	for _, name := range []string{"CA defaults", "Web server", "Client authentication", "Domain controller", "RDP"} {
		if !slices.ContainsFunc(listed, func(m map[string]any) bool { return m["name"] == name }) {
			t.Fatalf("missing seed %q", name)
		}
	}
	def := map[string]any{"name": "Lab RDP", "extendedKeyUsages": []string{"server_auth", "rdp"},
		"keyUsages": []string{"digital_signature"}, "keyPolicies": []string{"ecdsa-p256"},
		"sanTypes": []string{"dns", "ip"}, "validityDays": 45, "subjectFields": map[string]string{"O": "required", "C": "optional"},
		"allowedNamePatterns": []string{"*.example.test", "127.0.0.0/8"}}
	viewer.must(403, "POST", path, def)
	tpl := id(w, admin.must(201, "POST", path, def))
	tplPath := path + "/" + tpl
	def["expectedVersionId"] = viewer.must(200, "GET", tplPath, nil)["versionId"]
	viewer.must(404, "GET", "/api/v1/ca-profiles/"+w.caID+"/templates/"+tpl, nil)
	def["validityDays"] = 91
	admin.must(400, "PUT", tplPath, def)
	def["validityDays"] = 45

	certPath := "/api/v1/certificates"
	input := map[string]any{"name": "Certificate using template", "caProfileId": caID, "templateId": tpl,
		"environment": "lab", "keyPolicy": "ecdsa-p256",
		"sans":    []map[string]string{{"type": "ip", "value": "127.0.0.1"}, {"type": "dns", "value": "node.example.test"}},
		"subject": map[string]string{"country": "at"}}
	bad := admin.must(400, "POST", certPath, input)
	w.expect(bad["cause"].(map[string]any), "code", "certificate_template_refused")
	input["subject"] = map[string]string{"organization": "Example", "country": "at"}
	input["commonName"] = "elsewhere.example.test"
	admin.must(400, "POST", certPath, input)
	input["commonName"] = ""
	crt := id(w, admin.must(201, "POST", certPath, input))
	detail := viewer.must(200, "GET", certPath+"/"+crt, nil)
	w.expect(detail, "templateId", tpl)
	w.expect(detail, "commonName", "")
	admin.must(409, "DELETE", tplPath, nil)
	issue := func() engine.Job {
		t.Helper()
		jobID := admin.must(202, "POST", certPath+"/"+crt+"/issue", nil)["jobId"].(string)
		w.drive()
		job, err := w.app.Engine.Job(w.ctx, jobID)
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	if job := issue(); job.State != engine.JobSucceeded {
		t.Fatalf("issue: %+v", job)
	}
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), crt)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := pki.ParseBundle([]byte(v.LeafPEM))
	if err != nil {
		t.Fatal(err)
	}
	leaf := bundle.Leaf
	if leaf.VerifyHostname("127.0.0.1") != nil || leaf.VerifyHostname("node.example.test") != nil || leaf.VerifyHostname("127.0.0.2") == nil ||
		leaf.Subject.CommonName != "" || !slices.Equal(leaf.Subject.Organization, []string{"Example"}) || !slices.Equal(leaf.Subject.Country, []string{"AT"}) {
		t.Fatalf("certificate identity: %v, %v, %v", leaf.Subject, leaf.DNSNames, leaf.IPAddresses)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) ||
		len(leaf.UnknownExtKeyUsage) != 1 || !leaf.UnknownExtKeyUsage[0].Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 54, 1, 2}) ||
		leaf.NotAfter.Sub(leaf.NotBefore) != 45*24*time.Hour {
		t.Fatalf("certificate usages or validity: %v, %v, %v, %v", leaf.KeyUsage, leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage, leaf.NotAfter)
	}
	probeTemplateLeaf(t, w, admin, v, leaf)
	def["disabled"] = true
	def["validityDays"] = 30
	admin.must(200, "PUT", tplPath, def)
	input["name"] = "Disabled template leaf"
	admin.must(400, "POST", certPath, input)
	jobID := admin.must(202, "POST", certPath+"/"+crt+"/force-renew", nil)["jobId"].(string)
	w.drive()
	job, err := w.app.Engine.Job(w.ctx, jobID)
	if err != nil || job.State != engine.JobSucceeded {
		t.Fatalf("disabled renewal = %+v, %v", job, err)
	}
	renewed, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), crt)
	if err != nil || renewed.ID == v.ID || renewed.NotAfter.Sub(renewed.NotBefore) != 45*24*time.Hour {
		t.Fatalf("disabled renewal did not retain the original validity: %+v, %v", renewed, err)
	}
	def["name"] = "Unused template"
	delete(def, "expectedVersionId")
	unused := id(w, admin.must(201, "POST", path, def))
	admin.must(204, "DELETE", path+"/"+unused, nil)
	admin.must(404, "GET", path+"/"+unused, nil)

	for _, builtIn := range listed {
		if builtIn["name"] != "Domain controller" {
			continue
		}
		dc := id(w, admin.must(201, "POST", certPath, map[string]any{
			"name": "Lab domain controller", "caProfileId": caID, "templateId": builtIn["id"],
			"environment": "lab", "keyPolicy": "ecdsa-p256", "commonName": "dc.example.test",
			"sans": []map[string]string{{"type": "dns", "value": "dc.example.test"}},
		}))
		admin.must(202, "POST", certPath+"/"+dc+"/issue", nil)
		w.drive()
		got, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), dc)
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := pki.ParseBundle([]byte(got.LeafPEM))
		if err != nil {
			t.Fatal(err)
		}
		uses := bundle.Leaf.UnknownExtKeyUsage
		if !slices.Equal(bundle.Leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}) ||
			len(uses) != 2 || !uses[0].Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 2, 3, 5}) ||
			!uses[1].Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}) {
			t.Fatalf("domain controller certificate has unexpected EKUs %v, %v", bundle.Leaf.ExtKeyUsage, uses)
		}
	}
}

func probeTemplateLeaf(t *testing.T, w *world, admin *client, v store.Version, leaf *x509.Certificate) {
	t.Helper()
	secret, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Zero()
	key, err := pki.ParsePKCS8(secret)
	if err != nil {
		t.Fatal(err)
	}
	listener := listenForDiscovery(t, tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key}, nil, nil)
	dialer := (&netguard.Guard{}).Dialer(netguard.Policy{AllowLoopback: true})
	prober := &tlsprobe.Prober{Now: w.clk.Now}
	probe := prober.Probe(w.ctx, dialer, tlsprobe.Request{Host: "127.0.0.1", Port: listener.port, Expected: v.Fingerprint})
	if !probe.NameMatch || !probe.FingerprintMatch {
		t.Fatalf("delivery probe missed the IP SAN: %+v", probe)
	}
	path := discoveryAPI + "/monitored-endpoints"
	endpoint := admin.must(201, "POST", path, map[string]any{"address": net.JoinHostPort("127.0.0.1", strconv.Itoa(listener.port))})["id"].(string)
	w.drive()
	latest := admin.must(200, "GET", path+"/"+endpoint, nil)["endpoint"].(map[string]any)["latest"].(map[string]any)
	w.expect(latest["facts"].(map[string]any), "nameMatches", true)
}

func TestACMECertificateTemplateProfile(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID + "/templates"
	save := func(name, profile string) string {
		t.Helper()
		return id(w, admin.must(201, "POST", path, map[string]any{
			"name": name, "acmeProfile": profile, "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
		}))
	}
	request := func(name, templateID string) engine.Job {
		t.Helper()
		crt := id(w, admin.must(201, "POST", "/api/v1/certificates", map[string]any{
			"name": name, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "templateId": templateID,
			"environment": "lab", "keyPolicy": "ecdsa-p256", "commonName": "second.example.test",
			"sans": []map[string]string{{"type": "dns", "value": "first.example.test"}, {"type": "dns", "value": "second.example.test"}},
		}))
		jobID := admin.must(202, "POST", "/api/v1/certificates/"+crt+"/issue", nil)["jobId"].(string)
		w.drive()
		job, err := w.app.Engine.Job(w.ctx, jobID)
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	supported := save("Pebble profile", "default")
	unsupported := save("Unavailable profile", "missing")
	if job := request("Explicit profile", supported); job.State != engine.JobSucceeded || !slices.Equal(w.ca.OrderProfiles(), []string{"default"}) {
		t.Fatalf("advertised profile: %s (%s), sent %v", job.State, job.CauseCode, w.ca.OrderProfiles())
	}
	if job := request("Unavailable ACME profile", unsupported); job.CauseCode != "acme_profile_unavailable" || w.ca.Requests(pebbletest.PathNewOrder) != 1 {
		t.Fatalf("unadvertised profile: %s (%s)", job.State, job.CauseCode)
	}
	w.ca.HideProfiles()
	if job := request("Profile metadata absent", supported); job.CauseCode != "acme_profile_unavailable" || w.ca.Requests(pebbletest.PathNewOrder) != 1 {
		t.Fatalf("directory without profiles: %s (%s)", job.State, job.CauseCode)
	}
	if job := request("Implicit ACME profile", "default"); job.State != engine.JobSucceeded || !slices.Equal(w.ca.OrderProfiles(), []string{"default", ""}) {
		t.Fatalf("implicit profile: %s (%s), sent %v", job.State, job.CauseCode, w.ca.OrderProfiles())
	}
}

func TestADCSTemplateStoresIssuerNameAndLocalPolicy(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	caID := store.NewID("ca")
	if err := store.CreateCAProfile(w.ctx, w.app.DB.SQL(), store.CAProfile{
		ID: caID, Name: "Lab AD CS", Source: store.CASourceADCS, Environment: "lab", Created: w.clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/ca-profiles/" + caID + "/templates"
	tpl := id(w, admin.must(201, "POST", path, map[string]any{
		"name": "Lab server authentication", "adcsTemplate": "WebServer", "validityDays": 45,
		"keyPolicies": []string{"rsa-3072"}, "sanTypes": []string{"dns"},
		"allowedNamePatterns": []string{"*.example.test"}, "subjectFields": map[string]string{"O": "required"},
	}))
	saved, err := store.GetCertificateTemplate(w.ctx, w.app.DB.SQL(), caID, tpl)
	if err != nil || saved.ADCSTemplate != "WebServer" || saved.ValidityDays != 45 ||
		saved.SubjectFields["O"] != "required" || !slices.Equal(saved.AllowedNamePatterns, []string{"*.example.test"}) {
		t.Fatalf("AD CS template policy: %+v, %v", saved, err)
	}
}

// The early check asks what the signature will ask: a CA without rules signs
// addresses, a CA with a list of allowed names signs none.
func TestEarlyNameCheckAgreesWithTheCAAboutAddresses(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	type san = map[string]string
	type sans = []san
	v6, v4 := san{"type": "ip", "value": "2001:db8::10"}, san{"type": "ip", "value": "192.0.2.10"}
	name, other := san{"type": "dns", "value": "node.example.test"}, san{"type": "dns", "value": "node.elsewhere.test"}
	for _, ca := range []struct {
		name     string
		patterns []string
		signed   []sans
		refused  map[string]sans
	}{
		{name: "Open lab CA", patterns: []string{}, signed: []sans{{v6}, {name, v6, v4}}},
		{name: "Named lab CA", patterns: []string{"*.example.test"}, signed: []sans{{name}}, refused: map[string]sans{
			"does not allow 2001:db8::10.":                      {name, v6},
			"does not allow node.elsewhere.test, 2001:db8::10.": {v6, other, name},
		}},
	} {
		caID := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": ca.name, "environment": "lab", "allowedNamePatterns": ca.patterns}))
		template := id(w, admin.must(201, "POST", "/api/v1/ca-profiles/"+caID+"/templates", map[string]any{"name": "With addresses",
			"extendedKeyUsages": []string{"server_auth"}, "keyUsages": []string{"digital_signature"}, "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns", "ip"}, "validityDays": 45}))
		body := func(s sans) map[string]any {
			return map[string]any{"name": fmt.Sprint(ca.name, " ", len(s)), "caProfileId": caID, "templateId": template, "environment": "lab", "keyPolicy": "ecdsa-p256", "sans": s}
		}
		for _, s := range ca.signed {
			path := "/api/v1/certificates/" + id(w, admin.must(201, "POST", "/api/v1/certificates", body(s)))
			job := admin.must(202, "POST", path+"/issue", nil)["jobId"].(string)
			w.drive()
			if got, err := w.app.Engine.Job(w.ctx, job); err != nil || got.State != engine.JobSucceeded {
				t.Fatalf("%s, %v: %+v, %v", ca.name, s, got, err)
			}
		}
		for text, s := range ca.refused {
			if got := admin.must(400, "POST", "/api/v1/certificates", body(s)); !strings.Contains(fmt.Sprint(got["error"]), ca.name+" "+text) {
				t.Fatalf("%s, %v: %v", ca.name, s, got)
			}
		}
	}
}
