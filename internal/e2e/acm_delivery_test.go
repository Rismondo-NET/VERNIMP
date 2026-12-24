package e2e_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/awsacm"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func configureACM(w *world, c *client, options acmdouble.Options, role bool) (*acmdouble.Double, string, store.ACMSlots) {
	w.t.Helper()
	d := acmdouble.Start(w.t, w.clk, options)
	slots := store.ACMSlots{DB: w.app.DB}
	cfg := map[string]string{"region": acmdouble.Region, "account_id": acmdouble.Account, "consumer_service": "cloudfront"}
	if role {
		cfg["role_arn"] = acmdouble.RoleARN
	}
	conn := cloudConnection(w, c, awsacm.New(slots), &deploy.FixedTestNetwork{Origins: d.Origins, Roots: d.Roots}, cfg, acmdouble.Token(role))
	return d, conn, slots
}

func acmAcknowledgement(w *world, c *client, base string, input map[string]any) {
	w.t.Helper()
	preview := c.must(200, "POST", base+"/preview", input)
	acks, ok := preview["lossyRollbackAcknowledgements"].(map[string]any)
	if !ok || acks[w.bindingID] == nil {
		w.t.Fatal("ACM preview omitted the acknowledgement for the first or foreign certificate")
	}
	input["lossyRollbackAcknowledgements"] = acks
}

func TestACMDeliveryCreatesOneSlotAndReimportsInPlace(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, slots := configureACM(w, c, acmdouble.Options{LoseAnswer: true, VisibilityDelay: 7 * time.Second}, true)
	consumer := cloudPair(w, c, awsacm.Type, conn, awsacm.Kind, map[string]string{awsacm.ParamSlot: "wildcard"}, nil)
	base := "/api/v1/consumers/" + consumer
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	w.refusedFor(c, "POST", base+"/redeploy", input, "deliver")
	if n, _, invalid, assumes := d.Counts(); n != 0 || invalid != 0 || assumes != 0 {
		t.Fatal("AWS was contacted before the production delivery approval")
	}
	w.standing(c, 180, "deliver", "retry")
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	if dep := w.deploymentFor(consumer); dep.State != deploy.StateNeedsAttention || dep.FailureCode != "lossy_rollback_acknowledgement_required" {
		t.Fatalf("first import without acknowledgement was not parked: %s %s", dep.State, dep.FailureCode)
	}
	if n, _, _, _ := d.Counts(); n != 0 {
		t.Fatal("the first import reached ACM without acknowledgement")
	}
	c = w.admin()
	acmAcknowledgement(w, c, base, input)
	c.must(202, "POST", base+"/redeploy", input)
	if err := w.app.Engine.RunDue(w.ctx); err != nil {
		t.Fatal(err)
	}
	first := w.deploymentFor(consumer)
	tag, arn, pending, err := slots.ACMSlot(w.ctx, conn, "wildcard")
	instance, instanceErr := slots.ACMInstanceID(w.ctx, conn, "wildcard")
	if err != nil || instanceErr != nil || arn != "" || pending != first.ObjectName || tag != instance+"/"+conn+"/wildcard" {
		t.Fatalf("the lost answer did not leave the scoped import intent: %v / %v", err, instanceErr)
	}
	driveEntraJobs(w)
	first = w.deploymentFor(consumer)
	assertCloudReadBack(w, first)
	_, arn, pending, err = slots.ACMSlot(w.ctx, conn, "wildcard")
	if err != nil || arn == "" || pending != "" || d.Latest(arn) == nil || pki.Fingerprint(d.Latest(arn)) != first.ObjectName {
		t.Fatalf("the slot was not resolved to its imported leaf: %v", err)
	}
	if n, imports, invalid, assumes := d.Counts(); n != 1 || imports != 1 || invalid != 0 || assumes == 0 {
		t.Fatalf("ACM attempts/imports/invalid signatures/AssumeRole = %d/%d/%d/%d", n, imports, invalid, assumes)
	}
	c = w.admin()
	places := objects(c.must(200, "POST", "/api/v1/connection-profiles/"+conn+"/inventory", nil)["inventory"].(map[string]any)["places"])
	if len(places) != 1 || places[0]["name"] != "wildcard" || places[0]["binding"] != awsacm.Kind+"?slot=wildcard" || places[0]["dns_names"] == nil {
		t.Fatalf("the connection inventory does not show the import by its name and DNS names: %v", places)
	}
	delete(input, "lossyRollbackAcknowledgements")
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	assertCloudReadBack(w, w.deploymentFor(consumer))
	if n, _, _, _ := d.Counts(); n != 1 {
		t.Fatal("redeploy of the selected certificate repeated the import")
	}
	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	driveEntraJobs(w)
	d.Configure(acmdouble.Options{LoseAnswer: true, VisibilityDelay: 7 * time.Second})
	input["versionNumber"] = 2
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	second := w.deploymentFor(consumer)
	assertCloudReadBack(w, second)
	if second.ObjectName == first.ObjectName || pki.Fingerprint(d.Latest(arn)) != second.ObjectName {
		t.Fatal("the new certificate did not replace the leaf at the same ARN")
	}
	cloudRollback(w, w.admin(), consumer)
	driveEntraJobs(w)
	if dep := w.deploymentFor(consumer); dep.State != deploy.StateRolledBack {
		t.Fatalf("re-import of the previous managed leaf did not settle: %s\n%s", dep.State, w.jobs())
	}
	if n, imports, invalid, _ := d.Counts(); n != 3 || imports != 3 || invalid != 0 || pki.Fingerprint(d.Latest(arn)) != first.ObjectName {
		t.Fatalf("rollback did not restore the leaf at the same ARN: %d attempts, %d imports, %d bad signatures", n, imports, invalid)
	}
	d.Remove(arn)
	input["versionNumber"] = 1
	w.app.Engine.Policy = engine.Policy{MaxAttempts: 3, BaseDelay: time.Second, MaxDelay: 4 * time.Second, Jitter: 0.2}
	w.admin().must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	if dep := w.deploymentFor(consumer); dep.State != deploy.StateNeedsAttention || dep.FailureCode != "acm_arn_missing" {
		t.Fatalf("missing recorded ARN did not park with its specific cause: %s %s", dep.State, dep.FailureCode)
	}
	if n, _, _, _ := d.Counts(); n != 3 {
		t.Fatal("the missing ARN caused a fresh ACM import")
	}
	checkCloudSecrets(w, acmdouble.InitialKey, acmdouble.External, "synthetic-acm-assumed-session", "synthetic-acm-source-session")
}

// The guided flow imports a new certificate under a name. Later it finds the
// place by that name and imports to the same ARN again.
func TestSystemSetupImportsANewCertificateToACM(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, slots := configureACM(w, c, acmdouble.Options{}, false)
	w.connID = conn
	place := map[string]any{"kind": awsacm.Kind, "params": map[string]string{awsacm.ParamSlot: "shop"}}
	setup, draft := w.draftSetup(c, map[string]any{"places": []map[string]any{place}, "certificateId": w.certID, "unattended": true})
	if lost := replacesOf(draft); lost != nil && lost["notice"] != "" {
		t.Fatalf("the review warns although nothing is there yet: %v", lost)
	}
	w.runSetup(c, setup)
	w.drive()
	out := w.readSetup(c, setup)
	_, arn, _, err := slots.ACMSlot(w.ctx, conn, "shop")
	if err != nil || out["state"] != "finished" || d.Latest(arn) == nil || pki.Fingerprint(d.Latest(arn)) != w.fingerprint() {
		t.Fatalf("the first import stopped (%v): %v\n%s", err, setupStep(out, "place", 0), w.jobs())
	}
	if n, imports, invalid, _ := d.Counts(); n != 1 || imports != 1 || invalid != 0 {
		t.Fatalf("attempts/imports/invalid signatures = %d/%d/%d", n, imports, invalid)
	}
	both := map[string]any{"kind": awsacm.Kind, "params": map[string]string{awsacm.ParamSlot: "shop", awsacm.ParamARN: arn}}
	check := c.must(200, "POST", setups+"/check", w.setupBody(map[string]any{"places": []map[string]any{both}, "certificateId": w.certID, "unattended": true}))
	if problems := objects(check["problems"]); len(problems) != 1 || problems[0]["place"] != float64(0) {
		t.Fatalf("a place with a name and an ARN is not refused there: %v", problems)
	}
}

// A replacement at an ARN needs the type and size of key that is there. A new
// certificate gets it; another one is refused before anything is ordered.
func TestSystemSetupKeepsTheKeyTypeAtAnARN(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, _ := configureACM(w, c, acmdouble.Options{}, false)
	w.connID = conn
	seed := func(bits int) string { return seedRSA(w, d, bits) }
	plan := func(arn string) map[string]any {
		return w.newPlan(map[string]any{"kind": awsacm.Kind, "params": map[string]string{awsacm.ParamARN: arn}})
	}
	arn, orders := seed(2048), w.orders()
	existing := plan(arn)
	delete(existing, "caProfileId")
	delete(existing, "dnsProfileIds")
	existing["certificateId"] = w.certID
	for want, body := range map[string]map[string]any{"RSA 2048": existing, "RSA 1024": plan(seed(1024))} {
		problems := objects(c.must(200, "POST", setups+"/check", w.setupBody(body))["problems"])
		if len(problems) != 1 || problems[0]["place"] != float64(0) || problems[0]["code"] != "setup_key_differs" || !strings.Contains(fmt.Sprint(problems[0]["message"]), want) {
			t.Fatalf("the key of the certificate that is there (%s) is not named: %v", want, problems)
		}
	}
	setup, draft := w.draftSetup(c, plan(arn))
	if problems := objects(reviewOf(draft)["problems"]); len(problems) != 0 || w.orders() != orders {
		t.Fatalf("a new certificate is refused: %v", problems)
	}
	w.runSetup(c, setup)
	w.drive()
	out := w.readSetup(c, setup)
	key, _ := d.Latest(arn).PublicKey.(*rsa.PublicKey)
	if out["state"] != "finished" || key == nil || key.N.BitLen() != 2048 || w.orders() != orders+1 {
		t.Fatalf("the replacement stopped: %v\n%s", setupStep(out, "place", 0), w.jobs())
	}
}

// seedRSA puts a certificate that VERNIMP does not know into ACM.
func seedRSA(w *world, d *acmdouble.Double, bits int) string {
	w.t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	backupOK(w.t, err)
	leaf := *foreignACMLeaf(w)
	leaf.SignatureAlgorithm, leaf.PublicKey = x509.UnknownSignatureAlgorithm, &key.PublicKey
	return d.Seed(signDiscoveryCertificate(w.t, &leaf, &leaf, key, key))
}

// What counts for a certificate that exists is the key of the version to
// deliver, then the one its renewals get. An older version of the certificate
// itself is no exception.
func TestSystemSetupComparesTheKeyToDeliverAtAnARN(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, _ := configureACM(w, c, acmdouble.Options{}, false)
	w.connID = conn
	policy := func(key string) {
		_, err := w.app.DB.SQL().ExecContext(w.ctx, `UPDATE certificates SET key_policy=? WHERE id=?`, key, w.certID)
		backupOK(t, err)
	}
	renewed := func(key string) string {
		policy(key)
		c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.drive()
		v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
		backupOK(t, err)
		leaf, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
		backupOK(t, err)
		if got := pki.KeyPolicyOf(leaf[0].PublicKey); string(got) != key {
			t.Fatalf("the renewal has %s, want %s\n%s", got, key, w.jobs())
		}
		return d.Seed(leaf[0])
	}
	older, newest := renewed("rsa-3072"), renewed("rsa-4096")
	small, large := seedRSA(w, d, 3072), seedRSA(w, d, 4096)
	for _, tc := range []struct{ name, policy, arn, want string }{
		{"another key than the version has", "rsa-3072", small, "The one there has RSA 3072, “lab wildcard” has RSA 4096."},
		{"renewals with another key", "rsa-3072", large, "“lab wildcard” have RSA 4096, but its renewals use RSA 3072."},
		{"an older version of it", "rsa-4096", older, "The one there has RSA 3072, “lab wildcard” has RSA 4096."},
		{"the same key", "rsa-4096", large, ""},
		{"the version to deliver", "rsa-4096", newest, ""},
	} {
		policy(tc.policy)
		plan := map[string]any{"places": []map[string]any{{"kind": awsacm.Kind, "params": map[string]string{awsacm.ParamARN: tc.arn}}}, "certificateId": w.certID, "unattended": true}
		problems := objects(c.must(200, "POST", setups+"/check", w.setupBody(plan))["problems"])
		if tc.want == "" && len(problems) == 0 {
			continue
		}
		if tc.want == "" || len(problems) != 1 || problems[0]["code"] != cause.SetupKeyDiffers || !strings.Contains(fmt.Sprint(problems[0]["message"]), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, problems, tc.want)
		}
	}
}

func TestACMDeliveryParkedOnUnconfirmedSlotAndThrottling(t *testing.T) {
	for _, tt := range []struct {
		name              string
		options           acmdouble.Options
		code              string
		attempts, imports int
	}{
		{"foreign tag", acmdouble.Options{LoseAnswer: true, NeverVisible: true, ForeignTag: true}, "acm_import_unconfirmed", 1, 1},
		{"duplicate tag", acmdouble.Options{LoseAnswer: true, DuplicateTag: true}, "acm_slot_ambiguous", 1, 1},
		{"throttled", acmdouble.Options{Throttled: true}, "device_rate_limited", 3, 0},
		{"authentication", acmdouble.Options{DenyAuth: true}, "acm_authentication_failed", 0, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := cloudWorld(t)
			c := w.admin()
			d, conn, slots := configureACM(w, c, tt.options, false)
			consumer := cloudPair(w, c, awsacm.Type, conn, awsacm.Kind, map[string]string{awsacm.ParamSlot: "wildcard"}, nil)
			base := "/api/v1/consumers/" + consumer
			input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
			w.standing(c, 180, "deliver")
			if !tt.options.DenyAuth {
				acmAcknowledgement(w, c, base, input)
			}
			w.app.Engine.Policy = engine.Policy{MaxAttempts: 3, BaseDelay: 5 * time.Second, MaxDelay: 20 * time.Second, Jitter: 0.2}
			w.app.Engine.Random = func() float64 { return 0.75 }
			start := w.clk.Now()
			c.must(202, "POST", base+"/redeploy", input)
			driveEntraJobs(w)
			dep := w.deploymentFor(consumer)
			if dep.State != deploy.StateNeedsAttention || dep.FailureCode != tt.code {
				t.Fatalf("unexpected parked delivery state: %s %s\n%s", dep.State, dep.FailureCode, w.jobs())
			}
			if attempts, imports, invalid, _ := d.Counts(); attempts != tt.attempts || imports != tt.imports || invalid != 0 {
				t.Fatalf("attempts/imports/bad signatures = %d/%d/%d, expected %d/%d/0", attempts, imports, invalid, tt.attempts, tt.imports)
			}
			if _, arn, _, err := slots.ACMSlot(w.ctx, conn, "wildcard"); err != nil || arn != "" {
				t.Fatalf("an unsafe ARN was recorded for the slot: %v", err)
			}
			if tt.name == "throttled" && w.clk.Now().Sub(start) != 16500*time.Millisecond {
				t.Fatalf("throttling did not use the bounded jittered waits: %v", w.clk.Now().Sub(start))
			}
			view := w.admin().must(200, "GET", "/api/v1/deployments/"+dep.ID, nil)
			if tt.options.DenyAuth && !strings.Contains(view["failure"].(map[string]any)["summary"].(string), "AWS rejected sign-in") {
				t.Fatal("the authentication failure was not described in words")
			}
			checkCloudSecrets(w, acmdouble.InitialKey)
		})
	}
}

// The existing ARN is foreign to VERNIMP but needs a compatible key and
// usages for ACM to allow reimport. Its private key never enters the vault.
func foreignACMLeaf(w *world) *x509.Certificate {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	leaves, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	backupOK(w.t, err)
	leaf := leaves[0]
	key, err := pki.GenerateKey(pki.ECDSAP256)
	backupOK(w.t, err)
	foreign := &x509.Certificate{
		SerialNumber: big.NewInt(731), Subject: leaf.Subject, DNSNames: leaf.DNSNames,
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter,
		KeyUsage: leaf.KeyUsage, ExtKeyUsage: leaf.ExtKeyUsage,
	}
	return signDiscoveryCertificate(w.t, foreign, foreign, key, key)
}

func TestACMRefusesIncompatibleReimportBeforeWriting(t *testing.T) {
	w := cloudWorld(t)
	d, conn, slots := configureACM(w, w.admin(), acmdouble.Options{}, false)
	adapter, target := awsacm.New(slots), acmDoubleTarget(w, d, conn)
	req := latestCloudVersionRequest(w)
	foreign := w.srv.Certificate()
	if foreign.PublicKeyAlgorithm == req.Bundle.Leaf.PublicKeyAlgorithm {
		t.Fatal("fixture requires different key types")
	}
	b := adapters.Binding{Kind: awsacm.Kind, Params: map[string]string{awsacm.ParamARN: d.Seed(foreign)}}
	change := adapters.Change{From: pki.Fingerprint(foreign), To: req.Fingerprint}
	err := adapter.Upload(w.ctx, target, b, change, req)
	if n, _, _, _ := d.Counts(); n != 0 || cause.Of(err).Code != cause.ACMRequestRefused {
		t.Fatalf("incompatible replacement: %d attempts, error %v", n, err)
	}
}

func TestACMExistingARNRequiresAcknowledgementAndCannotRestoreForeignKey(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, _ := configureACM(w, c, acmdouble.Options{}, false)
	arn := d.Seed(foreignACMLeaf(w))
	consumer := cloudPair(w, c, awsacm.Type, conn, awsacm.Kind, map[string]string{awsacm.ParamARN: arn}, nil)
	w.standing(c, 180, "deliver")
	base := "/api/v1/consumers/" + consumer
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	if dep := w.deploymentFor(consumer); dep.FailureCode != "lossy_rollback_acknowledgement_required" {
		t.Fatalf("the foreign replacement did not require acknowledgement: %s", dep.FailureCode)
	}
	acmAcknowledgement(w, c, base, input)
	c.must(202, "POST", base+"/redeploy", input)
	driveEntraJobs(w)
	delivered := w.deploymentFor(consumer)
	assertCloudReadBack(w, delivered)
	cloudRollback(w, w.admin(), consumer)
	driveEntraJobs(w)
	dep := w.deploymentFor(consumer)
	if n, _, _, _ := d.Counts(); n != 1 || dep.State != deploy.StateNeedsAttention || pki.Fingerprint(d.Latest(arn)) != delivered.ObjectName {
		t.Fatalf("rollback could not preserve the current leaf when the foreign key was unavailable: %s\n%s", dep.State, w.jobs())
	}
}

func acmDoubleTarget(w *world, d *acmdouble.Double, conn string) adapters.Target {
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: d.Roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true}
	w.t.Cleanup(tr.CloseIdleConnections)
	return adapters.Target{
		HTTP: &http.Client{Transport: tr}, Now: w.clk.Now, ConnectionID: conn, FixedBaseURLs: d.Origins,
		Config: map[string]string{"region": acmdouble.Region, "account_id": acmdouble.Account},
		Token:  vault.SecretString(acmdouble.Token(false)),
	}
}

func latestCloudVersionRequest(w *world) adapters.Request {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	bundle, err := pki.ParseBundle([]byte(v.LeafPEM + v.ChainPEM))
	backupOK(w.t, err)
	key, err := w.app.Keys.Get(w.ctx, w.app.DB.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
	backupOK(w.t, err)
	w.t.Cleanup(key.Zero)
	return adapters.Request{Fingerprint: v.Fingerprint, Bundle: bundle, Key: key}
}

func restoreCloudSlotStore(w *world, archive string) store.ACMSlots {
	w.t.Helper()
	dbPath := filepath.Join(w.t.TempDir(), "restored.sqlite")
	_, err := backup.Restore(w.ctx, backup.RestoreOptions{Database: dbPath, KEKFile: w.cfg.KEKFile, From: archive, Clock: w.clk})
	backupOK(w.t, err)
	db, err := store.OpenExisting(w.ctx, dbPath)
	backupOK(w.t, err)
	w.t.Cleanup(func() { _ = db.Close() })
	return store.ACMSlots{DB: db}
}

func TestACMBackupRestoreRecoversOriginalARN(t *testing.T) {
	w := cloudWorld(t)
	c := w.admin()
	d, conn, slots := configureACM(w, c, acmdouble.Options{}, false)
	const slot = "wildcard"
	b := adapters.Binding{Kind: awsacm.Kind, Params: map[string]string{awsacm.ParamSlot: slot}}
	consumer := cloudPair(w, c, awsacm.Type, conn, b.Kind, b.Params, nil)
	_, before := w.copyBackup()

	path := "/api/v1/consumers/" + consumer + "/redeploy"
	input := map[string]any{"bindingId": w.bindingID, "versionNumber": 1}
	w.standing(c, 180, "deliver")
	acmAcknowledgement(w, c, "/api/v1/consumers/"+consumer, input)
	c.must(202, "POST", path, input)
	driveEntraJobs(w)
	assertCloudReadBack(w, w.deploymentFor(consumer))
	tag, original, _, err := slots.ACMSlot(w.ctx, conn, slot)
	backupOK(t, err)
	if original == "" {
		t.Fatal("first import did not set a recorded ARN")
	}
	_, after := w.copyBackup()
	backedUp := restoreCloudSlotStore(w, after)
	if savedTag, arn, pending, err := backedUp.ACMSlot(w.ctx, conn, slot); savedTag != tag || arn != original || pending != "" || err != nil {
		t.Fatalf("the archive did not include the resolved ACM slot: %v", err)
	}

	c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	driveEntraJobs(w)
	next := latestCloudVersionRequest(w)
	target := acmDoubleTarget(w, d, conn)
	for _, scenario := range []string{"unknown fingerprint", "duplicate tag", "known fingerprint"} {
		t.Run(scenario, func(t *testing.T) {
			restored := restoreCloudSlotStore(w, before)
			if _, arn, _, err := restored.ACMSlot(w.ctx, conn, slot); arn != "" || err != nil {
				t.Fatalf("the pre-import archive already has the slot: %v", err)
			}
			adapter := awsacm.New(restored)
			foreignLeaf := d.Latest(original)
			if scenario == "unknown fingerprint" {
				foreignLeaf = w.srv.Certificate()
			}
			foreign := d.Seed(foreignLeaf)
			t.Cleanup(func() {
				d.Remove(foreign)
				d.SetSlotTag(original, tag)
			})
			switch scenario {
			case "unknown fingerprint":
				d.SetSlotTag(original, "")
				d.SetSlotTag(foreign, tag)
			case "duplicate tag":
				d.SetSlotTag(foreign, tag)
			case "known fingerprint":
				d.SetSlotTag(foreign, "other-instance/"+conn+"/"+slot)
			}
			plan, err := adapter.Plan(w.ctx, target, next, []adapters.Binding{b})
			if scenario != "known fingerprint" {
				if remote.KindOf(err) != remote.Unknown || cause.Of(err).Code != "acm_slot_ambiguous" {
					t.Fatalf("unsafe restored slot did not park with an ambiguous-slot cause: %v", err)
				}
				if n, _, _, _ := d.Counts(); n != 1 {
					t.Fatal("planning an unsafe restored slot wrote to ACM")
				}
				return
			}
			backupOK(t, err)
			previous := pki.Fingerprint(d.Latest(original))
			if plan.Places[0].ReplacesFingerprint != previous {
				t.Fatal("the restored slot planned a first import instead of finding the original ARN")
			}
			backupOK(t, adapter.Upload(w.ctx, target, b, adapters.Change{From: previous, To: next.Fingerprint}, next))
			_, arn, pending, err := restored.ACMSlot(w.ctx, conn, slot)
			if n, imports, _, _ := d.Counts(); err != nil || arn != original || pending != "" || n != 2 || imports != 2 ||
				pki.Fingerprint(d.Latest(arn)) != next.Fingerprint {
				t.Fatalf("renewal from the restored state did not replace the original ARN in place: %v (attempts %d, imports %d)", err, n, imports)
			}
			out, err := adapter.Inventory(w.ctx, target)
			backupOK(t, err)
			if len(out.Places) != 2 {
				t.Fatal("the double should hold only the original ARN and the unrelated certificate")
			}
		})
	}
}

func TestACMExplicitARNCannotBypassSlotTagOrMapping(t *testing.T) {
	for _, reason := range []string{"tag", "mapping"} {
		t.Run(reason, func(t *testing.T) {
			w := cloudWorld(t)
			d, conn, slots := configureACM(w, w.admin(), acmdouble.Options{}, false)
			arn := d.Seed(w.srv.Certificate())
			if reason == "tag" {
				d.SetSlotTag(arn, "other-instance/connection/wildcard")
			} else {
				ok, err := slots.BeginACMSlot(w.ctx, conn, "wildcard", "instance/connection/wildcard", pki.Fingerprint(w.srv.Certificate()))
				backupOK(t, err)
				if !ok {
					t.Fatal("could not record the slot intent")
				}
				backupOK(t, slots.ResolveACMSlot(w.ctx, conn, "wildcard", "instance/connection/wildcard", arn))
			}
			b := adapters.Binding{Kind: awsacm.Kind, Params: map[string]string{awsacm.ParamARN: arn}}
			_, err := awsacm.New(slots).ReadBack(w.ctx, acmDoubleTarget(w, d, conn), pki.Fingerprint(w.srv.Certificate()), []adapters.Binding{b})
			if remote.KindOf(err) != remote.Conflict || cause.Of(err).Code != "acm_arn_owned_by_slot" {
				t.Fatalf("explicit ARN bypassed slot ownership (%s): %v", reason, err)
			}
		})
	}
}

func TestACMUploadChecksReturnedARN(t *testing.T) {
	w := cloudWorld(t)
	d, conn, slots := configureACM(w, w.admin(), acmdouble.Options{}, false)
	adapter, target := awsacm.New(slots), acmDoubleTarget(w, d, conn)
	req := latestCloudVersionRequest(w)
	const id = "certificate/00000000-0000-4000-8000-00000000ffff"
	for _, tt := range []struct {
		name, returned string
	}{
		{"account", "arn:aws:acm:" + acmdouble.Region + ":999999999999:" + id},
		{"region", "arn:aws:acm:us-west-2:" + acmdouble.Account + ":" + id},
		{"malformed", "arn:aws:acm:" + acmdouble.Region + ":" + acmdouble.Account + ":certificate/no-id"},
		{"different-arn", "arn:aws:acm:" + acmdouble.Region + ":" + acmdouble.Account + ":" + id},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d.Configure(acmdouble.Options{ReturnedARN: tt.returned})
			change := adapters.Change{To: req.Fingerprint}
			b := adapters.Binding{Kind: awsacm.Kind, Params: map[string]string{awsacm.ParamSlot: tt.name}}
			if tt.name == "different-arn" {
				foreign := foreignACMLeaf(w)
				b.Params = map[string]string{awsacm.ParamARN: d.Seed(foreign)}
				change.From = pki.Fingerprint(foreign)
			}
			err := adapter.Upload(w.ctx, target, b, change, req)
			if remote.KindOf(err) != remote.Unknown || cause.Of(err).Code != "acm_import_unconfirmed" {
				t.Fatalf("ACM returned an untrusted ARN and it was accepted: %v", err)
			}
			if slot := b.Params[awsacm.ParamSlot]; slot != "" {
				_, arn, pending, err := slots.ACMSlot(w.ctx, conn, slot)
				if err != nil || arn != "" || pending != req.Fingerprint {
					t.Fatalf("untrusted response resolved or discarded the pending slot: %v", err)
				}
			}
		})
	}
	if n, imports, _, _ := d.Counts(); n != 4 || imports != 4 {
		t.Fatalf("wanted four successful writes with untrustworthy responses, got %d attempts and %d writes", n, imports)
	}
}
