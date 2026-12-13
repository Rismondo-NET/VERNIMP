package e2e_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func discoveryAdoptionLeaf(t *testing.T, w *world, name string) (pki.Bundle, crypto.Signer) {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(41), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(60 * 24 * time.Hour)}
	leaf := signDiscoveryCertificate(t, tpl, tpl, key, key)
	return pki.Bundle{Leaf: leaf}, key
}

func claimDiscoveryLeaf(w *world, c *client, name, env string) (id, cert string, b pki.Bundle, key crypto.Signer) {
	w.t.Helper()
	b, key = discoveryAdoptionLeaf(w.t, w, name)
	got, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
		Place: "tls://127.0.0.1:443", Host: "127.0.0.1", Port: 443, Protocol: "tls", Served: true,
		Certificates: []*x509.Certificate{b.Leaf}})
	backupOK(w.t, err)
	id = got.ID
	path := discoveryAPI + "/sightings/" + id
	claimed := c.must(201, "POST", path+"/claim", map[string]any{"name": name, "environment": env, "caProfileId": w.caID,
		"dnsProfileIds": []string{w.dnsID}, "draft": map[string]any{}})
	cert = claimed["certificateId"].(string)
	if claimed["draft"].(map[string]any)["mode"] != "monitor_only" {
		w.t.Fatalf("unknown endpoint did not become a monitor-only draft: %v", claimed["draft"])
	}
	if v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), cert); !errors.Is(err, store.ErrNotFound) {
		w.t.Fatalf("claim created a version: %s %v", v.ID, err)
	}
	return
}

func exerciseDiscoveryAdoption(w *world) {
	c := w.admin()
	c.must(200, "GET", discoveryAPI+"/summary", nil)
	id, cert, b, key := claimDiscoveryLeaf(w, c, "takeover.lab.example.test", "lab")
	priv, err := pki.MarshalPKCS8(key)
	backupOK(w.t, err)
	defer priv.Zero()
	c.must(201, "POST", discoveryAPI+"/sightings/"+id+"/import-key",
		map[string]any{"certificateId": cert, "keyPem": string(priv.Reveal()), "chainPem": string(b.PEM())})
}

const wrongPFXCanary = "CANARY-pfx-wrong-c92f"

func TestDiscoveryClaimAndImportPFX(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	writes := len(w.dev.Writes())
	id, certID, b, key := claimDiscoveryLeaf(w, c, "takeover.lab.example.test", "production")
	path := discoveryAPI + "/sightings/" + id
	candidate := c.must(200, "GET", path, nil)
	if candidate["match"].(map[string]any)["status"] != "candidate" {
		t.Fatalf("claim did not create a candidate: %v", candidate["match"])
	}
	password := vault.SecretString("CANARY-discovery-pfx-01cf")
	defer password.Zero()
	pfx, err := pki.EncodePFX(key, b, password)
	backupOK(t, err)
	priv, err := pki.MarshalPKCS8(key)
	backupOK(t, err)
	defer priv.Zero()
	input := map[string]any{"certificateId": certID, "pfx": base64.StdEncoding.EncodeToString(pfx), "password": string(password.Reveal())}
	c.must(403, "POST", path+"/import-key", input)
	if _, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("production refusal stored a version: %v", err)
	}
	c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "import_existing", "certificateId": certID})
	grant := w.approve(c, map[string]any{"kind": "single_use", "action": "import_existing",
		"objects": []map[string]any{{"type": "certificate", "id": certID}}})
	wrong := map[string]any{"certificateId": certID, "pfx": input["pfx"], "password": wrongPFXCanary}
	refused := c.must(400, "POST", path+"/import-key", wrong)
	if refused["cause"].(map[string]any)["code"] != "discovery_pfx_password" {
		t.Fatalf("wrong password cause: %v", refused)
	}
	differentLeaf, differentKey := discoveryAdoptionLeaf(t, w, "takeover.lab.example.test")
	differentPFX, err := pki.EncodePFX(differentKey, differentLeaf, password)
	backupOK(t, err)
	refused = c.must(400, "POST", path+"/import-key", map[string]any{"certificateId": certID,
		"pfx": base64.StdEncoding.EncodeToString(differentPFX), "password": string(password.Reveal())})
	if refused["cause"].(map[string]any)["code"] != "discovery_import_leaf" {
		t.Fatal("the PFX for a different leaf did not return the leaf mismatch cause")
	}
	otherKey, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(t, err)
	other, err := pki.MarshalPKCS8(otherKey)
	backupOK(t, err)
	defer other.Zero()
	refused = c.must(400, "POST", path+"/import-key", map[string]any{
		"certificateId": certID, "keyPem": string(other.Reveal()), "chainPem": string(b.PEM())})
	if refused["cause"].(map[string]any)["code"] != "discovery_key_mismatch" {
		t.Fatalf("key mismatch cause: %v", refused)
	}
	refused = c.must(413, "POST", path+"/import-key", map[string]any{"certificateId": certID, "pfx": strings.Repeat("A", 750000)})
	if refused["cause"].(map[string]any)["code"] != "discovery_upload_too_large" {
		t.Fatalf("upload size cause: %v", refused)
	}
	imported := c.must(201, "POST", path+"/import-key", input)
	if imported["versionNumber"] != float64(1) || imported["fingerprint"] != pki.Fingerprint(b.Leaf) {
		t.Fatalf("imported version: %v", imported)
	}
	c.must(409, "POST", path+"/import-key", input)
	c.must(409, "POST", "/api/v1/certificates/"+certID+"/issue", nil)
	found := c.must(200, "GET", discoveryAPI+"/sightings?match=matched", nil)
	if items := objects(found["items"]); len(items) != 1 || items[0]["match"].(map[string]any)["rule"] != "fingerprint" {
		t.Fatalf("imported fingerprint match: %v", found)
	}
	used := false
	for _, a := range objects(c.must(200, "GET", "/api/v1/approvals", nil)["approvals"]) {
		used = used || (a["id"] == grant["id"] && a["state"] == "used")
	}
	if !used {
		t.Fatal("import did not consume the approval")
	}
	version, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), certID)
	backupOK(t, err)
	actual, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), version.KeySecretID, version.OrderID, keystore.PurposeCertificateKey)
	backupOK(t, err)
	defer actual.Zero()
	if !bytes.Equal(actual.Reveal(), priv.Reveal()) || len(w.dev.Writes()) != writes {
		t.Fatal("import failed to keep the key in the deployment vault or wrote to the target")
	}
	verifyDiscoveryImportSecrets(w, version.Fingerprint, pfx, priv, other, password)
}

func TestDiscoveryAdapterDraftAndDeliveredDrift(t *testing.T) {
	w := newWorld(t)
	w.configure(options{endpoints: []endpoint{{port: w.dev.Port}}})
	w.issue()
	w.drive()
	sighting, _ := discoveryAdoptionLeaf(t, w, "other.lab.example.test")
	w.clk.Advance(time.Second)
	got, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
		Place: "tls://test-device", Host: w.dev.Host, Port: w.dev.Port, Protocol: "tls", Served: true,
		Certificates: []*x509.Certificate{sighting.Leaf}})
	backupOK(t, err)
	c := w.admin()
	path := discoveryAPI + "/sightings/" + got.ID
	before := c.must(200, "GET", path, nil)
	var mismatch map[string]any
	for _, f := range objects(before["findings"]) {
		if f["code"] == "discovery_delivered_mismatch" {
			mismatch = f
		}
	}
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	if mismatch == nil || mismatch["evidence"].(map[string]any)["expectedFingerprint"] != v.Fingerprint {
		t.Fatalf("delivery drift: %v", before["findings"])
	}
	writes := len(w.dev.Writes())
	out := c.must(201, "POST", path+"/claim", map[string]any{"name": "Other certificate", "environment": "lab",
		"caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}, "draft": map[string]any{"consumerId": w.consumerID, "kind": fortios.KindAdminServerCert}})
	if out["draft"].(map[string]any)["mode"] != "adapter" || len(w.dev.Writes()) != writes {
		t.Fatalf("claim did not leave an adapter draft without a device write: %v", out)
	}
	bindings, err := store.ListConsumerBindings(w.ctx, w.app.DB.SQL(), w.consumerID)
	backupOK(t, err)
	if len(bindings) != 1 || bindings[0].ID != w.bindingID || bindings[0].CertificateID != w.certID {
		t.Fatalf("claim changed the active binding: %v", bindings)
	}
}

func verifyDiscoveryImportSecrets(w *world, publicFingerprint string, pfx []byte, key, other, password vault.Secret) {
	w.t.Helper()
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	backupOK(w.t, err)
	audit, err := json.Marshal(rows)
	backupOK(w.t, err)
	walData, err := os.ReadFile(w.cfg.Database + "-wal")
	backupOK(w.t, err)
	_, archive := w.copyBackup()
	packed, err := os.ReadFile(archive)
	backupOK(w.t, err)
	w.close()
	db, err := os.ReadFile(w.cfg.Database)
	backupOK(w.t, err)
	for name, data := range map[string][]byte{"database": db, "WAL": walData, "archive": packed} {
		if !bytes.Contains(data, []byte(publicFingerprint)) {
			w.t.Fatalf("the %s scan could not see public version data", name)
		}
	}
	places := map[string][]byte{"database": db, "WAL": walData, "archive": packed, "audit": audit, "logs": []byte(w.logs.String()), "API": []byte(w.answers.String())}
	pemCanary := func(k vault.Secret) []byte { return bytes.Split(k.Reveal(), []byte("\n"))[1] }
	markers := [][]byte{password.Reveal(), []byte(wrongPFXCanary), pemCanary(key), pemCanary(other),
		pfx, []byte(base64.StdEncoding.EncodeToString(pfx)), []byte("PRIVATE KEY")}
	for _, k := range []vault.Secret{key, other} {
		block, _ := pem.Decode(k.Reveal())
		if block == nil {
			w.t.Fatal("could not decode the generated private key canary")
		}
		lower := hex.EncodeToString(block.Bytes)
		markers = append(markers, block.Bytes, []byte(lower), []byte(strings.ToUpper(lower)))
	}
	for where, data := range places {
		for _, marker := range markers {
			if bytes.Contains(data, marker) {
				w.t.Errorf("import secret appeared in %s", where)
			}
		}
	}
}

func TestDiscoveryClaimUnknownProfiles(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	b, _ := discoveryAdoptionLeaf(t, w, "claim.lab.example.test")
	x, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
		Place: "tls://127.0.0.1:443", Host: "127.0.0.1", Port: 443, Served: true, Certificates: []*x509.Certificate{b.Leaf}})
	backupOK(t, err)
	path := discoveryAPI + "/sightings/" + x.ID + "/claim"
	c := w.admin()
	input := map[string]any{"name": "Claim test", "caProfileId": "ca_missing", "dnsProfileIds": []string{w.dnsID}}
	bad := c.must(400, "POST", path, input)
	if !strings.Contains(bad["error"].(string), "unknown CA profile") {
		t.Fatal("the unknown CA profile error was not precise")
	}
	input["caProfileId"], input["dnsProfileIds"] = w.caID, []string{"dns_missing"}
	bad = c.must(400, "POST", path, input)
	if !strings.Contains(bad["error"].(string), "unknown DNS profile") {
		t.Fatal("the unknown DNS profile error was not precise")
	}
}

func TestDiscoveryImportRestrictedVersions(t *testing.T) {
	for _, tc := range []struct {
		name, status string
	}{
		{"weak RSA", "below_policy"}, {"Ed25519", "below_policy"}, {"expired", "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			c := w.admin()
			var key crypto.Signer
			var err error
			switch tc.name {
			case "weak RSA":
				key, err = rsa.GenerateKey(rand.Reader, 1024)
			case "Ed25519":
				_, key, err = ed25519.GenerateKey(rand.Reader)
			default:
				key, err = pki.GenerateKey(pki.ECDSAP256)
			}
			backupOK(t, err)
			notAfter := w.clk.Now().Add(time.Hour)
			if tc.status == "expired" {
				notAfter = w.clk.Now().Add(-time.Hour)
			}
			tpl := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: w.clk.Now().Add(-48 * time.Hour), NotAfter: notAfter,
				DNSNames: []string{"*.lab.example.test", "lab.example.test"}}
			leaf := signDiscoveryCertificate(t, tpl, tpl, key, key)
			x, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
				Place: "tls://test-device", Host: w.dev.Host, Port: w.dev.Port, Protocol: "tls", Served: true,
				Certificates: []*x509.Certificate{leaf}})
			backupOK(t, err)
			binding := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{port: w.dev.Port}})
			secret, err := pki.MarshalPKCS8(key)
			backupOK(t, err)
			defer secret.Zero()
			imported := c.must(201, "POST", discoveryAPI+"/sightings/"+x.ID+"/import-key",
				map[string]any{"certificateId": w.certID, "keyPem": string(secret.Reveal()), "chainPem": string(pki.EncodeCertificatesPEM(leaf))})
			def := c.must(200, "GET", "/api/v1/certificates/"+w.certID, nil)
			versions := objects(def["versions"])
			if imported["restriction"] != tc.status || len(versions) != 1 || versions[0]["importRestriction"] != tc.status {
				t.Fatalf("missing restriction %s on version 1", tc.status)
			}
			consumer := "/api/v1/consumers/" + w.consumerID
			plan := map[string]any{"bindingId": binding, "versionNumber": 1}
			allowed := c.must(202, "POST", consumer+"/redeploy", plan)
			original, err := w.app.Engine.Job(w.ctx, allowed["jobId"].(string))
			backupOK(t, err)
			if err := w.app.Service.Deployer.Gate(w.ctx, original, "plan"); err != nil {
				t.Fatalf("the original binding could not use the imported version: %v", err)
			}
			other := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{port: w.dev.ServicePort}})
			deny := func(path string, body any) {
				t.Helper()
				out := c.must(409, "POST", consumer+path, body)
				if out["cause"].(map[string]any)["code"] != "discovery_import_restricted" {
					t.Fatal("restricted delivery did not return a restriction cause")
				}
			}
			deny("/redeploy", map[string]any{"bindingId": other, "versionNumber": 1})
			deny("/import", map[string]any{"certificateId": w.certID, "versionNumber": 1})
			writes := len(w.dev.Writes())
			w.drive()
			queued, err := w.app.Engine.Job(w.ctx, allowed["jobId"].(string))
			backupOK(t, err)
			if queued.State != engine.JobNeedsAttention || queued.CauseCode != "discovery_import_restricted" || writes != len(w.dev.Writes()) {
				t.Fatal("the delivery gate did not stop the original job after another binding was added")
			}
			renew := c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
			w.drive()
			job, err := w.app.Engine.Job(w.ctx, renew["jobId"].(string))
			backupOK(t, err)
			if job.State != engine.JobSucceeded {
				t.Fatalf("renewal job: %s (%s): %s", job.State, job.CauseCode, job.LastError)
			}
			if replaces := w.ca.OrderReplacements(); len(replaces) != 1 || replaces[0] != "" {
				t.Fatal("renewing an imported version sent an ARI replaces identifier")
			}
			newer, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
			backupOK(t, err)
			issued, err := pki.ParseBundle([]byte(newer.LeafPEM))
			backupOK(t, err)
			if newer.ID == imported["id"] || issued.Leaf.PublicKeyAlgorithm != x509.ECDSA {
				t.Fatal("renewal did not issue a new version under the definition's ECDSA policy")
			}
		})
	}
}

func importExpiredDiscoveryFixture(t *testing.T, w *world) map[string]any {
	t.Helper()
	key, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(t, err)
	now := w.clk.Now()
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour),
		DNSNames: []string{"*.lab.example.test", "lab.example.test"}}
	leaf := signDiscoveryCertificate(t, tpl, tpl, key, key)
	x, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
		Place: "tls://test-device", Host: w.dev.Host, Port: w.dev.Port, Protocol: "tls", Served: true, Certificates: []*x509.Certificate{leaf}})
	backupOK(t, err)
	secret, err := pki.MarshalPKCS8(key)
	backupOK(t, err)
	defer secret.Zero()
	return w.admin().must(201, "POST", discoveryAPI+"/sightings/"+x.ID+"/import-key",
		map[string]any{"certificateId": w.certID, "keyPem": string(secret.Reveal()), "chainPem": string(pki.EncodeCertificatesPEM(leaf))})
}

func TestDiscoveryRestrictedImportWithoutUniqueBinding(t *testing.T) {
	for _, mode := range []string{"no binding", "ambiguous"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			var binding, other string
			endpoints := []endpoint{{port: w.dev.Port}}
			if mode == "ambiguous" {
				binding = w.bindKind(fortios.KindAdminServerCert, nil, endpoints)
				other = w.bindKind(fortios.KindAuthCert, nil, endpoints)
			}
			check := importExpiredDiscoveryFixture(t, w)
			v, err := store.GetVersion(w.ctx, w.app.DB.SQL(), check["id"].(string))
			backupOK(t, err)
			if v.ImportRestriction != store.DiscoveryImportExpired || v.ImportBindingID != "" {
				t.Fatal("an expired import without a unique binding remembered a delivery target")
			}
			if mode == "ambiguous" {
				_, err := w.app.DB.SQL().ExecContext(w.ctx, "DELETE FROM bindings WHERE id=?", other)
				backupOK(t, err)
			} else {
				binding = w.bindKind(fortios.KindAdminServerCert, nil, endpoints)
			}
			bad := w.admin().must(409, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy",
				map[string]any{"bindingId": binding, "versionNumber": 1})
			if bad["cause"].(map[string]any)["code"] != "discovery_import_restricted" {
				t.Fatal("a later unique binding did not preserve the import's delivery restriction")
			}
		})
	}
}

func TestDiscoveryRestrictedImportRefusesStalePlan(t *testing.T) {
	for _, mode := range []string{"removed binding", "different endpoint"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			binding := w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{port: w.dev.Port}})
			importExpiredDiscoveryFixture(t, w)
			out := w.admin().must(202, "POST", "/api/v1/consumers/"+w.consumerID+"/redeploy",
				map[string]any{"bindingId": binding, "versionNumber": 1})
			jobID := out["jobId"].(string)
			job, err := w.app.Engine.Job(w.ctx, jobID)
			backupOK(t, err)
			plannedBinding, port := binding, w.dev.Port
			if mode == "removed binding" {
				plannedBinding = w.bindKind(fortios.KindAuthCert, nil, []endpoint{{port: port}})
			} else {
				port = w.dev.ServicePort
			}
			// A persisted plan may outlive the binding row it named. Keep the
			// live original pairing intact so only the saved-plan check can stop it.
			_, err = w.app.DB.SQL().ExecContext(w.ctx, `INSERT INTO deployment_bindings
				(deployment_id,binding_key,binding_id,kind,endpoints,state) VALUES(?,?,?,?,?,'planned')`,
				job.SubjectID, "stale-plan", plannedBinding, fortios.KindAdminServerCert,
				store.JSONString([]store.Endpoint{{Host: w.dev.Host, Port: port}}))
			backupOK(t, err)
			if mode == "removed binding" {
				_, err := w.app.DB.SQL().ExecContext(w.ctx, "DELETE FROM bindings WHERE id=?", plannedBinding)
				backupOK(t, err)
			}
			writes := len(w.dev.Writes())
			w.drive()
			got, err := w.app.Engine.Job(w.ctx, jobID)
			backupOK(t, err)
			if got.State != engine.JobNeedsAttention || got.CauseCode != "discovery_import_restricted" || writes != len(w.dev.Writes()) {
				t.Fatalf("stale planned binding was not blocked by the import guard: %s (%s)", got.State, got.CauseCode)
			}
		})
	}
}

func TestDiscoveryRestrictedImportBlocksMCPDelivery(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.bindKind(fortios.KindAdminServerCert, nil, []endpoint{{port: w.dev.Port}})
	importExpiredDiscoveryFixture(t, w)
	other := w.bindKind(fortios.KindAuthCert, nil, []endpoint{{port: w.dev.ServicePort}})
	admin := w.admin()
	setMCP(admin, true)
	setMCPModes(admin, map[string]any{"labApprovalRequired": false})
	token, _ := createMCPToken(t, admin, map[string]any{})
	before := w.count("SELECT count(*) FROM deployments")
	writes := len(w.dev.Writes())
	out, denied := mcpTool(t, w.newClient(), token, "deliver", map[string]any{
		"consumerId": w.consumerID, "certificateId": w.certID, "bindingId": other, "versionNumber": 1,
		"idempotencyKey": "restricted-discovery-import",
	})
	if !denied || out["code"] != "conflict" || !strings.Contains(store.JSONString(out), "original observed binding") ||
		w.count("SELECT count(*) FROM deployments") != before || len(w.dev.Writes()) != writes {
		t.Fatalf("MCP deliver bypassed the imported version restriction: %v", out)
	}
}

func TestDiscoveryOrderReplacesProvenance(t *testing.T) {
	for _, mode := range []string{"same profile", "different profile", "different directory", "different account"} {
		t.Run(mode, func(t *testing.T) {
			w := newWorld(t)
			w.configure(options{noBinding: true})
			w.issue()
			w.drive()
			v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
			backupOK(t, err)
			c := w.admin()
			switch mode {
			case "different profile":
				other := c.must(201, "POST", "/api/v1/ca-profiles", w.caBody("Other local ACME profile", nil))["id"].(string)
				_, err = w.app.DB.SQL().ExecContext(w.ctx, "UPDATE certificates SET ca_profile_id=? WHERE id=?", other, w.certID)
			case "different directory":
				_, err = w.app.DB.SQL().ExecContext(w.ctx, "UPDATE acme_orders SET directory_url=? WHERE id=?",
					"fixture previous directory", v.OrderID)
			case "different account":
				_, err = w.app.DB.SQL().ExecContext(w.ctx, "UPDATE acme_orders SET account_url=? WHERE id=?",
					"fixture previous account", v.OrderID)
			}
			backupOK(t, err)
			renew := c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
			w.drive()
			seen := w.ca.OrderReplacements()
			if len(seen) != 2 || (seen[1] != "") != (mode == "same profile") {
				t.Fatalf("order did not use the expected replacements for %s: %v", mode, seen)
			}
			job, err := w.app.Engine.Job(w.ctx, renew["jobId"].(string))
			backupOK(t, err)
			if job.State != engine.JobSucceeded {
				t.Fatalf("renewal: %s (%s)", job.State, job.CauseCode)
			}
		})
	}
}
