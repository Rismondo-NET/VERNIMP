package e2e_test

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const localKeyName = "agent.lab.example.test"

// localKeyWorld is a Linux computer that uses no certificate yet and whose
// agent can make the keys itself.
func localKeyWorld(t *testing.T) *workerDelivery {
	t.Helper()
	w := workerSetupBinding(t, false, adapters.Binding{Kind: linuxbinding.Nginx, Params: map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}})
	w.admin().must(204, "DELETE", "/api/v1/consumers/"+w.consumer+"/bindings/"+w.binding, nil)
	w.connID, w.certID = w.connection, ""
	w.canMakeKeys(true)
	return w
}

func (w *workerDelivery) canMakeKeys(can bool) {
	w.t.Helper()
	w.worker.LocalKeys = can
	_, status, err := w.worker.Poll(w.ctx)
	wantWorkerStatus(w.t, 204, status, err)
}

func (w *workerDelivery) localPlan(ca string) map[string]any {
	plan := map[string]any{"places": []map[string]any{{"kind": linuxbinding.Nginx, "params": map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"},
		"endpoints": []map[string]any{{"host": w.worker.Source, "port": w.probePort, "sni": localKeyName}}}},
		"names": []string{localKeyName}, "caProfileId": ca, "keyOn": "computer", "unattended": true}
	if ca == w.caID {
		plan["dnsProfileIds"] = []string{w.dnsID}
	}
	return plan
}

// secureLocally runs "Add a certificate" with a key that the computer makes. It
// ends when the order is placed.
func (w *workerDelivery) secureLocally(ca string) {
	w.t.Helper()
	c := w.admin()
	setup, _ := w.draftSetup(c, w.localPlan(ca))
	out, _ := w.runSetup(c, setup)
	w.certID = out["certificateId"].(string)
	if w.orders() != 1 {
		w.t.Fatalf("no order was placed: %v", out)
	}
}

func (w *workerDelivery) issuingCA() string {
	w.t.Helper()
	return id(w.world, w.admin().must(201, "POST", issuingCAsPath, map[string]any{"name": "Local issuing CA", "environment": "lab",
		"allowedNamePatterns": []string{"*.lab.example.test"}, "permittedDNSDomains": []string{".lab.example.test"}}))
}

func (w *workerDelivery) versions() []store.Version {
	w.t.Helper()
	out, err := store.ListVersions(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(w.t, err)
	return out
}

func (w *workerDelivery) delivered() bool {
	d := w.dep()
	v := w.versions()
	return d.State == "succeeded" && len(v) != 0 && d.VersionID == v[0].ID
}

// reopen restarts the server and lets the agent find it again.
func (w *workerDelivery) reopen() {
	w.t.Helper()
	w.restart()
	w.worker.URL = workerServer(w.t, w.world).URL
}

func (w *workerDelivery) keyJob() engine.Job {
	w.t.Helper()
	job, err := w.app.Service.CurrentIssueJob(w.ctx, w.certID)
	backupOK(w.t, err)
	return job
}

func TestLocalKeyIsMadeOnTheComputerAndNeverSent(t *testing.T) {
	w := localKeyWorld(t)
	w.secureLocally(w.caID)
	w.expect(w.get("/api/v1/certificates/" + w.certID)["keyComputer"].(map[string]any), "id", w.connection)

	// The answer gets lost. The same job gets the same request, so one key.
	w.worker.Faults = workerdouble.Faults{DropReport: workerchan.CreateRequest}
	w.run(func() bool { return len(w.worker.MadeKeys) == 1 })
	if n := w.count(`SELECT count(*) FROM acme_orders`); n != 0 {
		t.Fatalf("%d orders without a request", n)
	}
	w.worker.Faults = workerdouble.Faults{}
	imports := 0
	w.run(func() bool {
		if o := w.worker.Last.Operation; o.Kind == workerchan.ImportPFX {
			imports++
			if !o.LocalKey || o.Password != "" {
				t.Fatalf("the lease of the import: local %v, password %v", o.LocalKey, o.Password != "")
			}
		}
		return w.delivered()
	})
	if len(w.worker.MadeKeys) != 1 || imports == 0 {
		t.Fatalf("%d keys, %d imports", len(w.worker.MadeKeys), imports)
	}
	if n := w.count(`SELECT count(*) FROM worker_operations WHERE json_extract(operation,'$.kind')='create_request'`); n < 2 {
		t.Fatalf("the lost answer was not asked for again: %d operations", n)
	}
	if v := w.versions(); len(v) != 1 || v[0].KeySecretID != "" {
		t.Fatalf("versions: %+v", v)
	}
	if d := w.dep(); d.Stage != "verified" {
		t.Fatalf("not seen on the wire: %s", d.Stage)
	}

	// A renewal makes another key.
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return len(w.versions()) == 2 && w.delivered() })
	if len(w.worker.MadeKeys) != 2 {
		t.Fatalf("%d keys after one renewal", len(w.worker.MadeKeys))
	}
	if n := len(w.certificateSecrets()); n != 0 {
		t.Fatalf("%d private keys are stored", n)
	}
	if detail := w.auditDetail("certificate.key_request_received"); detail["public_key_sha256"] == nil || detail["connection"] != w.connection {
		t.Fatalf("audit: %v", detail)
	}

	var private, requests []string
	for _, made := range w.worker.MadeKeys {
		private = append(private, keyForms(t, made.Key)...)
		requests = append(requests, base64.StdEncoding.EncodeToString(made.Request), string(made.Request))
	}
	w.leaks(append(private, requests...)...)
	w.close()
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(w.cfg.Database + suffix)
		if err != nil && suffix == "" {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "certificate_local_keys") && suffix == "" {
			t.Fatal("the scan cannot see what is there")
		}
		for _, form := range private {
			if strings.Contains(string(data), form) {
				t.Errorf("a private key is in the database file%s", suffix)
			}
		}
	}
}

// keyForms are the ways in which a private key could be written down.
func keyForms(t *testing.T, key crypto.Signer) []string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	backupOK(t, err)
	text := base64.StdEncoding.EncodeToString(der)
	// PEM breaks its lines after 64 characters.
	return []string{string(der), text, text[len(text)/2/64*64:][:64]}
}

// The server restarts after every step, before and after its outcome is known.
func TestLocalKeySurvivesARestartInEveryStep(t *testing.T) {
	for _, source := range []string{"acme", "vernimp"} {
		t.Run(source, func(t *testing.T) {
			w := localKeyWorld(t)
			ca := w.caID
			if source == "vernimp" {
				ca = w.issuingCA()
			}
			w.secureLocally(ca)
			crashed := map[string]bool{}
			hook := func(kind, step string, at engine.CrashPoint) bool {
				key := fmt.Sprint(kind, " ", step, " ", at)
				if crashed[key] || kind != "issue" && kind != "deploy" {
					return false
				}
				crashed[key] = true
				return true
			}
			w.app.Engine.Crash = hook
			for range 600 {
				if w.delivered() {
					break
				}
				if _, err := w.step(); errors.Is(err, engine.ErrCrashed) {
					w.reopen()
					w.app.Engine.Crash = hook
				} else if err != nil {
					t.Fatalf("step: %v\n%s", err, w.jobs())
				}
				backupOK(t, w.worker.Once(w.ctx))
				w.clk.Advance(2 * time.Second)
			}
			if !w.delivered() || !crashed["issue key after-intent"] || !crashed["issue key before-outcome"] {
				t.Fatalf("not delivered after %d crashes\n%s", len(crashed), w.jobs())
			}
			if keys, versions := len(w.worker.MadeKeys), len(w.versions()); keys != 1 || versions != 1 {
				t.Fatalf("%d keys and %d versions of one order", keys, versions)
			}
		})
	}
}

func TestLocalKeyRequestIsCheckedBeforeTheOrder(t *testing.T) {
	names := func(name string) func(workerchan.KeyRequest, crypto.Signer) ([]byte, error) {
		return func(_ workerchan.KeyRequest, key crypto.Signer) ([]byte, error) {
			want, err := pki.NewLocalRequest(nil, []string{name}, pki.RSA3072)
			if err != nil {
				return nil, err
			}
			return want.Sign(key)
		}
	}
	for name, alter := range map[string]func(workerchan.KeyRequest, crypto.Signer) ([]byte, error){
		"other name": names("other.lab.example.test"),
		"other key": func(r workerchan.KeyRequest, _ crypto.Signer) ([]byte, error) {
			key, err := pki.GenerateKey(pki.ECDSAP256)
			if err != nil {
				return nil, err
			}
			r.Key = pki.ECDSAP256
			return r.Sign(key)
		},
		"bad signature": func(r workerchan.KeyRequest, key crypto.Signer) ([]byte, error) {
			der, err := r.Sign(key)
			if err == nil {
				der[len(der)-1] ^= 1
			}
			return der, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := localKeyWorld(t)
			w.secureLocally(w.caID)
			w.worker.AlterRequest = alter
			w.run(func() bool { s := w.keyJob().State; return s == engine.JobFailed || s == engine.JobNeedsAttention })
			if n := w.count(`SELECT count(*) FROM acme_orders`); n != 0 || len(w.versions()) != 0 {
				t.Fatalf("%d orders for a wrong request", n)
			}
			if job := w.keyJob(); !strings.Contains(job.LastError, "Nothing was ordered") {
				t.Fatalf("the job does not say why: %s", job.LastError)
			}
			// The next order is not held up by it.
			w.worker.AlterRequest = nil
			w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
			w.run(w.delivered)
		})
	}
}

// The same key again is no new key.
func TestLocalKeyIsNotUsedTwice(t *testing.T) {
	w := localKeyWorld(t)
	w.secureLocally(w.caID)
	w.run(w.delivered)
	var first crypto.Signer
	for _, made := range w.worker.MadeKeys {
		first = made.Key
	}
	w.worker.AlterRequest = func(r workerchan.KeyRequest, _ crypto.Signer) ([]byte, error) { return r.Sign(first) }
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { s := w.keyJob().State; return s == engine.JobFailed || s == engine.JobNeedsAttention })
	if n := w.count(`SELECT count(*) FROM acme_orders`); n != 1 {
		t.Fatalf("%d orders", n)
	}
}

func TestLocalKeyStaysOnItsComputer(t *testing.T) {
	w := localKeyWorld(t)
	w.secureLocally(w.caID)
	w.run(w.delivered)
	c := w.admin()
	cert := "/api/v1/certificates/" + w.certID
	version := w.versions()[0].ID

	other := pendingWorker(t, w.world, w.listener, "second.lab.example.test", "lab")
	conn := activateWorker(t, w.world, other)
	other.Linux, other.LocalKeys = w.worker.Linux, true
	_, status, err := other.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	consumer := id(w.world, c.must(201, "POST", "/api/v1/consumers", map[string]string{"name": "second", "adapter": hostagent.Type, "connectionProfileId": conn, "environment": "lab"}))
	place := map[string]any{"certificateId": w.certID, "kind": linuxbinding.Nginx, "params": map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"},
		"endpoints": []map[string]any{{"host": "127.0.0.1", "port": 443}}}
	const stays = "cannot leave it. Add a certificate for this system"
	refused := func(path string, body any, says string) {
		t.Helper()
		if status, answer := c.do("POST", path, body, nil); status != 400 && status != 409 || !strings.Contains(fmt.Sprint(answer), says) {
			t.Fatalf("%s: %d %v, want a refusal that says %q", path, status, answer, says)
		}
	}
	refused("/api/v1/consumers/"+consumer+"/bindings", place, stays)
	refused("/api/v1/approvals/preview", map[string]any{"action": "pair", "certificateId": w.certID, "consumerId": consumer, "bindingKind": linuxbinding.Nginx, "bindingParams": place["params"]}, stays)
	refused("/api/v1/approvals/preview", map[string]any{"action": "export_key", "certificateId": w.certID, "versionId": version}, "cannot be downloaded")
	for _, format := range []string{"key", "pfx"} {
		refused(cert+"/versions/"+version+"/bundle", map[string]any{"format": format, "password": adminPassword, "typedName": localKeyName}, "cannot be downloaded")
	}
	c.must(200, "POST", cert+"/versions/"+version+"/bundle", map[string]any{"format": "fullchain"})
	if n := w.count(`SELECT count(*) FROM approvals WHERE action='export_key'`); n != 0 {
		t.Fatalf("%d approvals for a key that is not here", n)
	}
	// The computer cannot be deleted while it has the key.
	c.must(204, "DELETE", "/api/v1/consumers/"+consumer, nil)

	// The setup offers it on its computer and not on the other one.
	existing := func(connection string) int {
		out := c.must(200, "POST", setups+"/check", map[string]any{"connectionProfileId": connection, "plan": map[string]any{"places": []any{}, "names": []string{localKeyName}}})
		return len(objects(out["existing"]))
	}
	if here, there := existing(w.connection), existing(conn); here != 1 || there != 0 {
		t.Fatalf("offered here %d, there %d", here, there)
	}
}

// An approval says who makes the key. One for a key from VERNIMP is not enough.
func TestLocalKeyNeedsItsOwnApproval(t *testing.T) {
	w := localKeyWorld(t)
	c := w.admin()
	w.certID = id(w.world, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Local", "names": []string{localKeyName}, "caProfileId": w.caID,
		"dnsProfileIds": []string{w.dnsID}, "keyConnectionId": w.connection}))
	params := map[string]string{"unit": "nginx.service", "combined_path": "/etc/web-tls/server.pem"}
	place := map[string]any{"certificateId": w.certID, "kind": linuxbinding.Nginx, "params": params, "endpoints": []map[string]any{{"host": w.worker.Source, "port": w.probePort, "sni": localKeyName}}}
	ref := approval.PairRef(linuxbinding.Nginx, params)
	objects := [][2]string{{"certificate", w.certID}, {"consumer", w.consumer}, {ref.Type, ref.ID}, {"worker_host", w.worker.ID}}
	w.singleUse(c, approval.ActionPair, objects...)
	c.must(403, "POST", "/api/v1/consumers/"+w.consumer+"/bindings", place)
	w.singleUse(c, approval.ActionPair, append(objects, [2]string{approval.KeyComputerType, w.connection})...)
	c.must(201, "POST", "/api/v1/consumers/"+w.consumer+"/bindings", place)
}

func TestOnlyAnAgentThatCanMakeKeysIsAsked(t *testing.T) {
	w := localKeyWorld(t)
	w.canMakeKeys(false)
	c := w.admin()
	check := func(connection string) map[string]any {
		out := c.must(200, "POST", setups+"/check", map[string]any{"connectionProfileId": connection, "plan": map[string]any{"places": []any{}, "names": []string{}}})
		return out["keyChoice"].(map[string]any)
	}
	if got := check(w.connection); got["possible"] != false || !strings.Contains(fmt.Sprint(got["reason"]), "too old") {
		t.Fatalf("an old agent: %v", got)
	}
	body := map[string]any{"name": "Local", "names": []string{localKeyName}, "caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}, "keyConnectionId": w.connection}
	if status, answer := c.do("POST", "/api/v1/certificates", body, nil); status != 409 || !strings.Contains(fmt.Sprint(answer), "too old") {
		t.Fatalf("a certificate for an old agent: %d %v", status, answer)
	}
	windows := pendingWorker(t, w.world, w.listener, "windows.lab.example.test", "lab")
	conn := activateWorker(t, w.world, windows)
	_, status, err := windows.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	if got := check(conn); got["possible"] != false || !strings.Contains(fmt.Sprint(got["reason"]), "1.1.53") {
		t.Fatalf("a Windows computer: %v", got)
	}

	// The agent is replaced by an older one after the certificate was added.
	w.canMakeKeys(true)
	if got := check(w.connection); got["possible"] != true {
		t.Fatalf("a new agent: %v", got)
	}
	w.secureLocally(w.caID)
	w.worker.LocalKeys = false
	for range 40 {
		_, err := w.step()
		backupOK(t, err)
		backupOK(t, w.worker.Once(w.ctx))
		if kind := w.worker.Last.Operation.Kind; kind == workerchan.CreateRequest || kind == workerchan.ImportPFX {
			t.Fatalf("an agent that cannot do it was offered %s", kind)
		}
		w.clk.Advance(2 * time.Second)
	}
	if job := w.keyJob(); job.Attempt > 1 || !strings.Contains(job.LastError, "too old") || w.count(`SELECT count(*) FROM acme_orders`) != 0 {
		t.Fatalf("the waiting order: attempt %d, %q", job.Attempt, job.LastError)
	}
	w.worker.LocalKeys = true
	w.run(w.delivered)
}

func TestWindowsLocalKeyChoiceAndDelivery(t *testing.T) {
	w := workerSetup(t, false)
	c := w.admin()
	c.must(204, "DELETE", "/api/v1/consumers/"+w.consumer+"/bindings/"+w.binding, nil)
	w.connID, w.certID = w.connection, ""
	check := func(kinds ...string) map[string]any {
		return c.must(200, "POST", setups+"/check", map[string]any{"connectionProfileId": w.connection,
			"placeKinds": kinds, "plan": map[string]any{"places": []any{}, "names": []string{localKeyName}}})["keyChoice"].(map[string]any)
	}
	w.worker.PayloadVersion = "1.1.52"
	w.canMakeKeys(true) // a flag alone does not make an older payload understand the lease
	if got := check("rdgw"); got["possible"] != false || !strings.Contains(fmt.Sprint(got["reason"]), "1.1.53") {
		t.Fatalf("old payload: %v", got)
	}
	w.worker.PayloadVersion = "1.1.53"
	w.canMakeKeys(false)
	if got := check("rdgw"); got["possible"] != false || !strings.Contains(fmt.Sprint(got["reason"]), "next check-in") {
		t.Fatalf("current agent waiting for its second poll: %v", got)
	}
	w.canMakeKeys(true)
	if got := check("rdgw", "iis", "rdp_listener", workerchan.HTTPSysAppBinding, workerchan.WinRMHTTPSBinding, workerchan.NPSBinding); got["possible"] != true {
		t.Fatalf("CNG services: %v", got)
	}
	denied := map[string]string{"sql_server": "SQL Server", "adfs": "AD FS", "exchange": "Exchange", "wap": "AD FS", workerchan.LDAPSBinding: "not yet confirmed for LDAPS"}
	for kind, name := range denied {
		if got := check("iis", kind); got["possible"] != false || !strings.Contains(fmt.Sprint(got["reason"]), name) {
			t.Errorf("%s: %v", kind, got)
		}
	}
	plan := w.localPlan(w.caID)
	place := plan["places"].([]map[string]any)[0]
	place["kind"], place["params"] = "rdgw", map[string]string{}
	setup, _ := w.draftSetup(c, plan)
	out, _ := w.runSetup(c, setup)
	w.certID = out["certificateId"].(string)
	for kind, name := range denied {
		status, answer := c.do("POST", "/api/v1/approvals/preview", map[string]any{"action": "pair", "certificateId": w.certID,
			"consumerId": w.consumer, "bindingKind": kind, "bindingParams": map[string]string{}}, nil)
		if status != 409 && status != 400 || !strings.Contains(fmt.Sprint(answer), name) {
			t.Errorf("pair with %s: %d %v", kind, status, answer)
		}
		status, answer = c.do("POST", "/api/v1/consumers/"+w.consumer+"/bindings", map[string]any{
			"certificateId": w.certID, "kind": kind, "params": map[string]string{}}, nil)
		if status != 409 && status != 400 || !strings.Contains(fmt.Sprint(answer), name) {
			t.Errorf("direct pairing with %s: %d %v", kind, status, answer)
		}
	}
	w.worker.PayloadVersion = "1.1.52"
	for range 40 {
		_, err := w.step()
		backupOK(t, err)
		backupOK(t, w.worker.Once(w.ctx))
		w.clk.Advance(2 * time.Second)
	}
	if job := w.keyJob(); job.Attempt > 1 || !strings.Contains(job.LastError, "1.1.53") || w.count(`SELECT count(*) FROM acme_orders`) != 0 || len(w.worker.MadeKeys) != 0 {
		t.Fatalf("downgraded before lease: attempt %d, error %q", job.Attempt, job.LastError)
	}
	w.worker.PayloadVersion = "1.1.53"
	w.worker.Faults = workerdouble.Faults{DropReport: workerchan.CreateRequest}
	w.run(func() bool { return len(w.worker.MadeKeys) == 1 })
	w.reopen()
	w.worker.Faults = workerdouble.Faults{}
	w.run(func() bool { return len(w.versions()) == 1 })
	computer := func() map[string]any {
		return w.admin().must(200, "GET", "/api/v1/hosts/"+w.worker.ID, nil)
	}
	waiting := objects(computer()["waitingKeys"])
	if len(waiting) != 1 || waiting[0]["id"] != w.certID || waiting[0]["name"] == "" || waiting[0]["since"] == nil {
		t.Fatal("expected the computer to name the pending certificate and the request time")
	}
	w.reopen()
	w.run(w.delivered)
	if computer()["waitingKeys"] != nil {
		t.Fatal("the installed certificate still shows a waiting key")
	}
	c = w.admin()
	if check("iis")["hidden"] != nil || check("iis", "sql_server")["hidden"] != true {
		t.Fatal("a matching certificate hidden by the service rules needs an explanation")
	}
	if v := w.versions(); len(v) != 1 || v[0].KeySecretID != "" || len(w.worker.MadeKeys) != 1 || w.count(`SELECT count(*) FROM acme_orders`) != 1 {
		t.Fatal("expected one order, one computer key and one public version")
	}
}

// What happens to the certificate or its agent before the agent has answered.
func TestLocalKeyOfferEndsWithItsCertificateOrAgent(t *testing.T) {
	prepare := func(t *testing.T) *workerDelivery {
		w := localKeyWorld(t)
		w.secureLocally(w.caID)
		w.run(w.delivered)
		w.worker.Faults = workerdouble.Faults{DropLease: workerchan.CreateRequest}
		return w
	}
	orders := func(w *workerDelivery) int { return w.count(`SELECT count(*) FROM acme_orders`) }
	t.Run("paused", func(t *testing.T) {
		w := prepare(t)
		starts, err := time.Parse(time.RFC3339, w.get("/api/v1/certificates/" + w.certID)["renewalStartsAt"].(string))
		backupOK(t, err)
		for w.clk.Now().Before(starts) {
			w.clk.Advance(min(15*24*time.Hour, starts.Add(time.Minute).Sub(w.clk.Now())))
			w.worker.URL = workerServer(t, w.world).URL
			_, err := w.worker.Renew(w.ctx)
			backupOK(t, err)
		}
		w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.CreateRequest })
		w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]bool{"paused": true})
		w.worker.Faults = workerdouble.Faults{}
		for range 120 {
			_, err := w.step()
			backupOK(t, err)
			backupOK(t, w.worker.Once(w.ctx))
			w.clk.Advance(2 * time.Second)
		}
		if n := orders(w); n != 1 || len(w.worker.MadeKeys) != 1 {
			t.Fatalf("a paused renewal went on: %d orders, %d keys", n, len(w.worker.MadeKeys))
		}
		w.admin().must(204, "PUT", "/api/v1/certificates/"+w.certID+"/paused", map[string]bool{"paused": false})
		w.run(func() bool { return len(w.versions()) == 2 && w.delivered() })
	})
	t.Run("revoked", func(t *testing.T) {
		w := prepare(t)
		w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
		w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.CreateRequest })
		w.admin().must(204, "POST", "/api/v1/hosts/"+w.worker.ID+"/revoke", typedName(w.worker.Name))
		_, status, err := w.worker.Poll(w.ctx)
		wantWorkerStatus(t, 401, status, err)
		for range 120 {
			_, err := w.step()
			backupOK(t, err)
			w.clk.Advance(5 * time.Second)
		}
		if n := orders(w); n != 1 || len(w.versions()) != 1 {
			t.Fatalf("%d orders without the agent", n)
		}
	})
}

// The computer was set up again and its key is gone.
func TestLocalKeyThatIsGoneIsNamedAndTheNextOrderWorks(t *testing.T) {
	w := localKeyWorld(t)
	w.secureLocally(w.caID)
	w.run(func() bool { return len(w.versions()) == 1 })
	w.worker.MadeKeys = nil
	w.run(func() bool { return w.dep().State == engine.JobNeedsAttention })
	job, err := w.app.Engine.Job(w.ctx, w.dep().JobID)
	backupOK(t, err)
	if job.CauseCode != cause.LocalKeyMissing {
		t.Fatalf("cause %q: %s", job.CauseCode, job.LastError)
	}
	alerts, err := json.Marshal(w.get("/api/v1/alerts"))
	backupOK(t, err)
	if !strings.Contains(string(alerts), "The key for version 1 is no longer on") {
		t.Fatalf("the alert does not say it: %s", alerts)
	}
	if n := w.orders(); n != 1 {
		t.Fatalf("a delivery ordered: %d orders", n)
	}
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/force-renew", nil)
	w.run(func() bool { return len(w.versions()) == 2 && w.delivered() })
}

// A restored backup asks with the same job and gets the same request.
func TestLocalKeySurvivesABackup(t *testing.T) {
	w := localKeyWorld(t)
	w.secureLocally(w.caID)
	w.run(func() bool { return len(w.worker.MadeKeys) == 1 })
	_, archive := w.copyBackup()
	w.restoreFrom(archive)
	custody, err := store.CertificateKeyCustody(w.ctx, w.app.DB.SQL(), w.certID)
	backupOK(t, err)
	if custody.ConnectionID != w.connection {
		t.Fatalf("the restored record: %+v", custody)
	}
}

// AD CS gets the request of the computer, and the certificate is for its key.
func TestLocalKeyWithADCS(t *testing.T) {
	w, _, intermediate, peer, settings, _ := newADCSWorld(t)
	c := w.admin()
	profile := id(w, c.must(201, "POST", adcsPath, settings))
	d := pendingWorker(t, w, workerServer(t, w), "web01.svc.lab.test", "lab")
	conn := activateWorker(t, w, d)
	d.Linux, d.LocalKeys = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{"nginx.service"}}, true
	_, status, err := d.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	c.must(200, "POST", "/api/v1/hosts/"+d.ID+"/mode", map[string]string{"mode": "deliver"})
	path := "/api/v1/certificates/" + id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "web01", "names": []string{"web01.svc.lab.test"},
		"caProfileId": profile, "environment": "lab", "keyPolicy": "ecdsa-p256", "keyConnectionId": conn}))
	job := c.must(202, "POST", path+"/issue", nil)["jobId"].(string)
	adcsTick(w)
	if n := w.count(`SELECT count(*) FROM adcs_requests`); n != 0 {
		t.Fatalf("%d requests before the computer has a key", n)
	}
	backupOK(t, d.Once(w.ctx))
	w.clk.Advance(2 * time.Second)
	submit := adcsLease(w, peer, workerchan.SubmitCSR)
	sent := submit.Operation.Enrollment.CSR
	if made := d.MadeKeys[job]; len(made.Request) == 0 || !bytes.Equal(sent, made.Request) {
		t.Fatal("AD CS gets another request than the one of the computer")
	}
	csr, err := x509.ParseCertificateRequest(sent)
	backupOK(t, err)
	leaf := signTestCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(9), Subject: csr.Subject, DNSNames: csr.DNSNames, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: w.clk.Now().Add(-time.Hour), NotAfter: w.clk.Now().Add(20 * 24 * time.Hour)}, intermediate.cert, intermediate.key, csr.PublicKey)
	adcsReport(w, peer, submit, workerchan.EnrollmentResult{State: "issued", RequestID: 9, Leaf: leaf.Raw, Chain: [][]byte{intermediate.cert.Raw}})
	w.clk.Advance(5 * time.Second)
	w.drive()
	w.expect(c.must(200, "GET", path, nil), "currentVersion", 1.0)
	if n := w.count(`SELECT count(*) FROM versions WHERE key_secret_id<>''`) + w.count(`SELECT count(*) FROM adcs_requests WHERE key_secret_id<>''`); n != 0 {
		t.Fatalf("%d private keys were made here", n)
	}
}

// A certificate cannot be removed under an order that waits for its key, and a
// computer not under a certificate whose keys it makes.
func TestLocalKeyHoldsItsCertificateAndComputer(t *testing.T) {
	w := localKeyWorld(t)
	c := w.admin()
	w.certID = id(w.world, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Local", "names": []string{localKeyName}, "caProfileId": w.caID,
		"dnsProfileIds": []string{w.dnsID}, "keyConnectionId": w.connection}))
	path := "/api/v1/certificates/" + w.certID
	archive := map[string]any{"archived": true, "confirmName": "Local"}
	w.worker.Faults = workerdouble.Faults{DropLease: workerchan.CreateRequest}
	c.must(202, "POST", path+"/issue", nil)
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.CreateRequest })
	c.must(409, "PUT", path+"/archived", archive)
	w.worker.Faults = workerdouble.Faults{}
	w.run(func() bool { return len(w.versions()) == 1 })
	c.must(204, "PUT", path+"/archived", archive)

	other := pendingWorker(t, w.world, w.listener, "second.lab.example.test", "lab")
	conn := activateWorker(t, w.world, other)
	other.Linux, other.LocalKeys = w.worker.Linux, true
	_, status, err := other.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Second", "names": []string{"second.lab.example.test"}, "caProfileId": w.caID,
		"dnsProfileIds": []string{w.dnsID}, "keyConnectionId": conn})
	c.must(204, "POST", "/api/v1/hosts/"+other.ID+"/revoke", typedName(other.Name))
	status, answer := c.do("POST", "/api/v1/hosts/"+other.ID+"/delete", nil, nil)
	if status != 409 || !strings.Contains(fmt.Sprint(answer), "are made on this computer: Second") {
		t.Fatalf("the computer: %d %v", status, answer)
	}
}

// A team uses only its own computers, and does not learn the name of another.
func TestLocalKeyAndTeams(t *testing.T) {
	w := localKeyWorld(t)
	admin, member := w.admin(), w.user("scoped")
	policy := map[string]any{"name": "Engineering", "caProfileIds": []string{w.caID}, "dnsProfileIds": []string{w.dnsID}, "connectionProfileIds": []string{},
		"allowedNamePatterns": []string{"*.lab.example.test"}, "memberSources": []map[string]any{{"source": "local", "principal": w.userID("scoped-user"), "access": "manage"}}}
	team := id(w.world, admin.must(201, "POST", "/api/v1/teams", policy))
	body := map[string]any{"name": "Local", "names": []string{localKeyName}, "caProfileId": w.caID, "dnsProfileIds": []string{w.dnsID}, "ownerTeamId": team, "keyConnectionId": w.connection}
	if status, answer := member.do("POST", "/api/v1/certificates", body, nil); status < 400 || status >= 500 {
		t.Fatalf("a computer of nobody: %d %v", status, answer)
	}
	policy["connectionProfileIds"] = []string{w.connection}
	admin.must(200, "PUT", "/api/v1/teams/"+team, policy)
	path := "/api/v1/certificates/" + id(w.world, member.must(201, "POST", "/api/v1/certificates", body))
	computer := func(c *client) string {
		return fmt.Sprint(c.must(200, "GET", path, nil)["keyComputer"].(map[string]any)["name"])
	}
	name := computer(admin)
	if name == "" || computer(member) != name {
		t.Fatalf("the member sees %q, the administrator %q", computer(member), name)
	}
	policy["connectionProfileIds"] = []string{}
	admin.must(200, "PUT", "/api/v1/teams/"+team, policy)
	if got := computer(member); got != "" || computer(admin) != name {
		t.Fatalf("the member still sees %q", got)
	}
}
