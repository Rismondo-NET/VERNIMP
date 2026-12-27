package e2e_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestACMELeafKeyOptions(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID + "/templates"
	keys := []string{"rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384", "rsa-2048"}
	defaults := admin.must(200, "GET", path+"/default", nil)
	if got := anyStrings(defaults["keyPolicies"]); !slices.Equal(got, keys) {
		t.Fatalf("ACME default key choices = %v", got)
	}
	named := id(w, admin.must(201, "POST", path, map[string]any{
		"name": "All ACME leaf keys", "acmeProfile": "default", "keyPolicies": keys, "sanTypes": []string{"dns"},
	}))
	const certs = "/api/v1/certificates"
	for _, tc := range []struct {
		key, template string
		rsaBits       int
		curve         elliptic.Curve
	}{
		{key: "rsa-3072", rsaBits: 3072}, // omit keyPolicy to exercise the API default
		{key: "ecdsa-p256", curve: elliptic.P256()},
		{key: "rsa-2048", rsaBits: 2048},
		{key: "rsa-4096", template: "default", rsaBits: 4096},
		{key: "ecdsa-p384", template: named, curve: elliptic.P384()},
	} {
		host := tc.key + ".example.test"
		in := map[string]any{"name": tc.key, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab"}
		if tc.key != "rsa-3072" {
			in["keyPolicy"] = tc.key
		}
		if tc.template == "" {
			in["names"] = []string{host}
		} else {
			in["templateId"] = tc.template
			in["sans"] = []map[string]string{{"type": "dns", "value": host}}
		}
		crt := id(w, admin.must(201, "POST", certs, in))
		w.expect(admin.must(200, "GET", certs+"/"+crt, nil), "keyPolicy", tc.key)
		admin.must(202, "POST", certs+"/"+crt+"/issue", nil)
		w.drive()
		v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), crt)
		if err != nil {
			t.Fatalf("%s issuance: %v\n%s", tc.key, err, w.jobs())
		}
		bundle, err := pki.ParseBundle([]byte(v.LeafPEM))
		if err != nil {
			t.Fatal(err)
		}
		leaf := bundle.Leaf
		if leaf.VerifyHostname(host) != nil || leaf.IsCA {
			t.Fatalf("%s: wrong leaf certificate", tc.key)
		}
		switch key := leaf.PublicKey.(type) {
		case *rsa.PublicKey:
			if key.N.BitLen() != tc.rsaBits {
				t.Fatalf("%s: got RSA-%d", tc.key, key.N.BitLen())
			}
		case *ecdsa.PublicKey:
			if key.Curve != tc.curve {
				t.Fatalf("%s: got ECDSA %s", tc.key, key.Curve.Params().Name)
			}
		default:
			t.Fatalf("%s: unexpected leaf public key %T", tc.key, key)
		}
	}
	w.expect(admin.must(200, "GET", certs+"/"+w.certID, nil), "keyPolicy", "ecdsa-p256")
}

func TestACMELeafKeyRefusals(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID + "/templates"
	save := func(name string, keys ...string) string {
		t.Helper()
		tpl := id(w, admin.must(201, "POST", path, map[string]any{
			"name": name, "acmeProfile": "default", "keyPolicies": keys, "sanTypes": []string{"dns"},
		}))
		if got := anyStrings(admin.must(200, "GET", path+"/"+tpl, nil)["keyPolicies"]); !slices.Equal(got, keys) {
			t.Fatalf("named key choices = %v, want %v", got, keys)
		}
		return tpl
	}
	restricted := save("Original sizes", "rsa-3072", "ecdsa-p256")
	large := save("Larger sizes", "ecdsa-p384", "rsa-4096")
	const certs = "/api/v1/certificates"
	before := w.count("SELECT COUNT(*) FROM certificates")
	in := map[string]any{"name": "Refused", "caProfileId": w.caID, "dnsProfileId": w.dnsID, "names": []string{"refused.example.test"}}
	for _, key := range []string{"rsa-1024", "ecdsa-p521"} {
		in["keyPolicy"] = key
		admin.must(400, "POST", certs, in)
	}
	for _, tc := range []struct{ template, key string }{
		{restricted, "rsa-4096"}, {restricted, "ecdsa-p384"},
		{large, ""}, // the omitted API default is still RSA-3072
	} {
		in["templateId"] = tc.template
		if tc.key == "" {
			delete(in, "keyPolicy")
		} else {
			in["keyPolicy"] = tc.key
		}
		refused := admin.must(400, "POST", certs, in)
		cause, _ := refused["cause"].(map[string]any)
		w.expect(cause, "code", "certificate_template_refused")
		evidence, _ := cause["evidence"].(map[string]any)
		w.expect(evidence, "reason", "key_policy")
		w.expect(evidence, "field", "keyPolicy")
	}
	if w.count("SELECT COUNT(*) FROM certificates") != before || w.ca.Requests(pebbletest.PathNewOrder) != 0 {
		t.Fatal("a refused key created a certificate or opened an ACME order")
	}
}

func TestRSA2048StaysScopedToACME(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	extra := []string{"rsa-2048", "rsa-1024", "ecdsa-p521"}
	for _, key := range extra {
		admin.must(400, "POST", "/api/v1/certificates/manual", map[string]any{
			"name": key, "names": []string{"manual.example.test"}, "keyPolicy": key, "environment": "lab",
		})
	}
	local := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Local CA", "environment": "lab"}))
	adcs := store.NewID("ca")
	if err := store.CreateCAProfile(w.ctx, w.app.DB.SQL(), store.CAProfile{
		ID: adcs, Name: "Lab AD CS", Source: store.CASourceADCS, Environment: "lab", Created: w.clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	for _, caID := range []string{local, adcs} {
		path := "/api/v1/ca-profiles/" + caID + "/templates"
		defaults := admin.must(200, "GET", path+"/default", nil)
		if got := anyStrings(defaults["keyPolicies"]); !slices.Equal(got, []string{"rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384"}) {
			t.Fatalf("non-ACME default key choices = %v", got)
		}
		template := map[string]any{"name": "Server", "sanTypes": []string{"dns"}}
		if caID == adcs {
			template["adcsTemplate"] = "WebServer"
		} else {
			template["keyUsages"] = []string{"digital_signature"}
			template["extendedKeyUsages"] = []string{"server_auth"}
		}
		for _, key := range extra {
			template["keyPolicies"] = []string{key}
			admin.must(400, "POST", path, template)
			admin.must(400, "POST", "/api/v1/certificates", map[string]any{
				"name": key, "names": []string{"host.example.test"}, "caProfileId": caID, "keyPolicy": key,
			})
		}
	}
}
