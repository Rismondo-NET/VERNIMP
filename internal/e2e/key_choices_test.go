package e2e_test

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/discovery"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

var leafChoices = []string{"rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384"}

func checkIssuedKey(w *world, cert, policy string) {
	w.t.Helper()
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), cert)
	backupOK(w.t, err)
	bundle, err := pki.ParseBundle([]byte(v.LeafPEM))
	backupOK(w.t, err)
	if got := pki.KeyPolicyOf(bundle.Leaf.PublicKey); string(got) != policy {
		w.t.Fatalf("leaf has %s, want %s", got, policy)
	}
}

func TestLocalKeyLeafChoices(t *testing.T) {
	w := localKeyWorld(t)
	c, ca := w.admin(), w.issuingCA()
	for _, policy := range []string{"rsa-4096", "ecdsa-p384"} {
		w.certID = id(w.world, c.must(201, "POST", "/api/v1/certificates", map[string]any{
			"name": policy, "names": []string{localKeyName}, "caProfileId": ca, "environment": "lab",
			"keyPolicy": policy, "keyConnectionId": w.connection,
		}))
		job := c.must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)["jobId"].(string)
		w.run(func() bool { return len(w.versions()) == 1 })
		checkIssuedKey(w.world, w.certID, policy)
		if len(w.worker.MadeKeys[job].Request) == 0 || w.versions()[0].KeySecretID != "" {
			t.Fatal("expected a request from the computer and no private key on the server")
		}
	}
}

// The last successful report suggests RSA 4096. The CA double can still
// accept a P-256 request, for example after a template change.
func (a *adcsAgents) readKeyReport(fail bool) {
	a.t.Helper()
	a.first.permission = workerchan.ADCSPermissionOn
	a.first.poll(a.world, "")
	path := "/api/v1/hosts/" + a.first.id + "/adcs-directory"
	job := a.c.must(202, "POST", path, nil)["jobId"].(string)
	adcsTick(a.world)
	lease := a.first.poll(a.world, workerchan.ADCSDirectory)
	report := workerchan.Report{ID: lease.ID, Lease: lease.Lease, Status: "ok"}
	want := engine.JobSucceeded
	if fail {
		want = engine.JobFailed
		report.Status, report.Result = "failed", json.RawMessage(`{"reason":"adcs_directory_unavailable"}`)
	} else {
		name := a.settings["template"].(string)
		raw, err := json.Marshal(workerchan.DirectoryResult{
			Authorities:  []workerchan.DirectoryCA{{Config: a.settings["caConfig"].(string), Name: "Lab CA", Templates: []string{name}}},
			Certificates: [][]byte{},
			Templates:    []workerchan.DirectoryTemplate{{Name: name, DisplayName: "Web", NameFlags: 1, KeyUsage: 0xa0, KeyAlgorithm: "RSA", MinKeySize: 4096, Usages: []string{"1.3.6.1.5.5.7.3.1"}, Enroll: "yes"}},
		})
		backupOK(a.t, err)
		report.Result = raw
	}
	backupOK(a.t, a.app.Service.Workers.Report(a.ctx, a.first.peer, report))
	a.clk.Advance(30 * time.Second)
	adcsTick(a.world)
	if jobState(a.world, job).State != want {
		a.t.Fatal(a.jobs())
	}
}

func TestADCSDirectoryKeyHint(t *testing.T) {
	a := newADCSAgents(t, "lab")
	readAt := a.clk.Now()
	a.readKeyReport(false)
	a.clk.Advance(10 * time.Minute)
	var hint map[string]any
	for _, profile := range objects(a.c.must(200, "GET", "/api/v1/ca-profiles", nil)["caProfiles"]) {
		if profile["id"] == a.profile {
			hint, _ = profile["keyHint"].(map[string]any)
			if profile["keyRefusals"] != nil {
				t.Fatal("a directory report cannot refuse a key")
			}
		}
	}
	if hint == nil || hint["readAt"] != readAt.UTC().Truncate(time.Millisecond).Format(time.RFC3339Nano) || !slices.Equal(anyStrings(hint["keyPolicies"]), []string{"rsa-4096"}) {
		t.Fatal(hint)
	}
	a.c.must(201, "POST", "/api/v1/ca-profiles/"+a.profile+"/templates", map[string]any{
		"name": "Web", "adcsTemplate": a.settings["template"], "keyPolicies": []string{"ecdsa-p256"}, "sanTypes": []string{"dns"},
	})
	a.first.poll(a.world, "")
	path, job := a.issue("web.svc.lab.test")
	for id := int32(1); id <= 2; id++ {
		if id == 2 {
			job = a.c.must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
		}
		adcsTick(a.world)
		a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), id)
		if a.submissions(job) != 1 || jobState(a.world, job).State != engine.JobSucceeded {
			t.Fatal(a.jobs())
		}
		checkIssuedKey(a.world, strings.TrimPrefix(path, "/api/v1/certificates/"), "ecdsa-p256")
	}
}

func TestADCSRenewalWithoutDirectory(t *testing.T) {
	for _, scenario := range []string{"read fails once", "older agent takes over"} {
		t.Run(scenario, func(t *testing.T) {
			a := newADCSAgents(t, "lab")
			path, _ := a.issue("renew.svc.lab.test")
			adcsTick(a.world)
			a.finish(a.first, a.first.poll(a.world, workerchan.SubmitCSR), 73)
			a.readKeyReport(false)
			due, err := time.Parse(time.RFC3339, a.c.must(200, "GET", path, nil)["renewalStartsAt"].(string))
			backupOK(t, err)
			a.clk.Set(due.Add(-time.Minute))
			a.c = a.admin()
			agent := a.next // no directory support, first agent offline
			if scenario == "read fails once" {
				a.readKeyReport(true)
				agent = a.first
			}
			a.next.poll(a.world, "")
			job := a.renew(path)
			adcsTick(a.world)
			a.finish(agent, agent.poll(a.world, workerchan.SubmitCSR), 74)
			if a.submissions(job) != 1 || jobState(a.world, job).State != engine.JobSucceeded || a.c.must(200, "GET", path, nil)["currentVersion"] != float64(2) {
				t.Fatal(a.jobs())
			}
			checkIssuedKey(a.world, strings.TrimPrefix(path, "/api/v1/certificates/"), "ecdsa-p256")
		})
	}
}

func TestADCSLeafChoices(t *testing.T) {
	w, _, intermediate, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	ca := id(w, c.must(201, "POST", adcsPath, settings))
	for i, policy := range leafChoices {
		cert := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{
			"name": policy, "names": []string{policy + ".svc.lab.test"}, "caProfileId": ca, "environment": "lab", "keyPolicy": policy,
		}))
		c.must(202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
		lease := adcsLease(w, peer, workerchan.SubmitCSR)
		adcsIssueTestLeaf(w, peer, lease, intermediate, int32(i+1), nil)
		checkIssuedKey(w, cert, policy)
	}
}

func TestRequestLeafChoices(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	admin, requester := w.admin(), w.user("requester")
	w.user("scoped")
	w.caID = id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Local CA", "environment": "lab"}))
	team := portalTeam(w, admin)
	for _, policy := range leafChoices {
		names := []string{policy + ".lab.example.test"}
		manual := admin.must(201, "POST", "/api/v1/certificates/manual", map[string]any{
			"name": "Manual " + policy, "names": names, "environment": "lab", "keyPolicy": policy,
		})
		path := "/api/v1/certificates/" + id(w, manual) + "/manual"
		pending := admin.must(200, "GET", path, nil)["pending"].(map[string]any)
		data, _ := monitorBinary(t, admin, "GET", path+"/requests/"+id(w, pending), nil)
		der, err := pki.DecodeCSRPEM(data)
		backupOK(t, err)
		public, err := pki.RequestedKey(der)
		backupOK(t, err)
		if string(pki.KeyPolicyOf(public)) != policy {
			t.Fatalf("wrong key in manual CSR for %s", policy)
		}
		key, err := pki.GenerateKey(pki.KeyPolicy(policy))
		backupOK(t, err)
		csr, err := pki.NewCSR(key, names)
		backupOK(t, err)
		req := requester.must(201, "POST", "/api/v1/requests", map[string]any{
			"type": "new_certificate", "name": "Portal " + policy, "teamId": team, "caProfileId": w.caID, "environment": "lab", "names": names,
			"csrPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
		})
		admin.must(200, "POST", "/api/v1/requests/"+id(w, req)+"/approve", nil)
		w.drive()
		checkIssuedKey(w, req["certificateId"].(string), policy)
	}
}

func TestDiscoveryLeafChoices(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Local CA", "environment": "lab"}))
	for _, policy := range leafChoices {
		b, _ := discoveryAdoptionLeaf(t, w, policy+".example.test")
		x, err := w.app.Service.Discovery.Record(w.ctx, discovery.Observation{SourceID: discovery.NetworkSource,
			Place: "tls://127.0.0.1:443", Host: "127.0.0.1", Port: 443, Protocol: "tls", Served: true, Certificates: []*x509.Certificate{b.Leaf}})
		backupOK(t, err)
		path := discoveryAPI + "/sightings/" + x.ID + "/claim"
		in := map[string]any{"name": policy, "environment": "lab", "caProfileId": ca, "keyPolicy": "rsa-2048"}
		refused := admin.must(400, "POST", path, in)
		if !strings.Contains(refused["error"].(string), "P-384") {
			t.Fatal("missing alternatives", refused)
		}
		in["keyPolicy"] = policy
		cert := admin.must(201, "POST", path, in)["certificateId"].(string)
		w.expect(admin.must(200, "GET", "/api/v1/certificates/"+cert, nil), "keyPolicy", policy)
	}
}

func TestQueuedLeafChoices(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	ca := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Local CA", "environment": "lab"}))
	path := "/api/v1/ca-profiles/" + ca + "/templates"
	original := []string{"ecdsa-p256", "rsa-3072"}
	body := map[string]any{"name": "Saved order", "keyPolicies": original, "sanTypes": []string{"dns"}, "keyUsages": []string{"digital_signature"}, "extendedKeyUsages": []string{"server_auth"}}
	tpl := id(w, c.must(201, "POST", path, body))
	saved := c.must(200, "GET", path+"/"+tpl, nil)
	if !slices.Equal(anyStrings(saved["keyPolicies"]), original) {
		t.Fatal("template keys reordered")
	}
	certs := map[string]string{}
	for _, policy := range original {
		in := map[string]any{"name": policy, "names": []string{policy + ".example.test"}, "environment": "lab", "caProfileId": ca, "keyPolicy": policy}
		if policy == "ecdsa-p256" {
			in["templateId"] = tpl
		}
		cert := id(w, c.must(201, "POST", "/api/v1/certificates", in))
		certs[cert] = policy
		c.must(202, "POST", "/api/v1/certificates/"+cert+"/issue", nil)
		w.drive()
		c.must(204, "PUT", "/api/v1/certificates/"+cert+"/paused", map[string]any{"paused": false})
	}
	for cert := range certs {
		v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), cert)
		backupOK(t, err)
		w.clk.Set(v.NotAfter.Add(-24 * time.Hour))
	}
	backupOK(t, w.app.Service.Schedule(w.ctx))
	jobs := map[string]engine.Job{}
	for cert := range certs {
		job, err := w.app.Service.CurrentIssueJob(w.ctx, cert)
		backupOK(t, err)
		if job.State != engine.JobQueued || job.Params["action"] != "renew" {
			t.Fatalf("renewal not queued: %+v", job)
		}
		jobs[cert] = job
	}
	body["expectedVersionId"], body["keyPolicies"] = saved["versionId"], []string{"rsa-4096"}
	c = w.admin() // the clock advanced past the previous session
	c.must(200, "PUT", path+"/"+tpl, body)
	w.restart()
	w.drive()
	for cert, policy := range certs {
		job := jobs[cert]
		step := w.app.Service.IssuingCA.Steps(job)[0]
		ok, err := step.Reconcile(w.ctx, job)
		if err != nil || !ok {
			t.Fatalf("cannot reconcile %s: %v\n%s", policy, err, w.jobs())
		}
		backupOK(t, step.Do(w.ctx, job))
		checkIssuedKey(w, cert, policy)
		versions, err := store.ListVersions(w.ctx, w.app.DB.SQL(), cert)
		backupOK(t, err)
		if len(versions) != 2 {
			t.Fatalf("%d versions after replay", len(versions))
		}
	}
}

func TestMoveP384FromACME(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true, keyPolicy: "ecdsa-p384"})
	w.issue()
	w.drive()
	c := w.admin()
	next := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Local CA", "environment": "lab"}))
	path := reissuePath(w.caID)
	review := c.must(200, "POST", path+"/review", map[string]any{"targetCaProfileId": next})
	w.expect(objects(review["items"])[0], "blocker", "")
	c.must(200, "POST", path, reissueBody(review, next, ""))
	w.drive()
	w.expect(w.get("/api/v1/certificates/"+w.certID), "caProfileId", next)
	checkIssuedKey(w, w.certID, "ecdsa-p384")
}
