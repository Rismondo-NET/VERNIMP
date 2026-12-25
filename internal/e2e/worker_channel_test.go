package e2e_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/workerdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const workerPrefix = "/worker/v1/"

func workerServer(t *testing.T, w *world) *httptest.Server {
	t.Helper()
	issued, err := w.app.CA.IssueServer([]string{"127.0.0.1"}, w.clk.Now(), 60*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := tls.X509KeyPair(issued.CertPEM, issued.Key.Reveal())
	issued.Key.Zero()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(w.app.API.WorkerHandler())
	s.TLS = &tls.Config{Certificates: []tls.Certificate{crt}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if leaf := w.app.API.AgentRoots.Certificate(hello.ServerName); leaf != nil {
			return leaf, nil
		}
		return &crt, nil
	}, ClientAuth: tls.RequestClientCert, Time: w.clk.Now, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func wantWorkerStatus(t *testing.T, want, got int, err error) {
	t.Helper()
	if err != nil || got != want {
		t.Fatalf("worker status %d, want %d: %v", got, want, err)
	}
}

func pendingWorker(t *testing.T, w *world, s *httptest.Server, name, environment string) *workerdouble.Double {
	t.Helper()
	c := w.admin()
	address := "127.0.0.1"
	switch environment {
	case "production":
		address = "127.0.0.2"
	case "staging":
		address = "127.0.0.3"
	}
	code := c.must(201, "POST", "/api/v1/hosts/enrolments", map[string]string{"hostname": name, "address": address, "environment": environment})["code"].(string)
	d, err := workerdouble.New(s.URL, name, w.app.CA.Certificate(), w.clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	d.Source = address
	status, err := d.Enrol(w.ctx, code)
	wantWorkerStatus(t, 202, status, err)
	return d
}

func activateWorker(t *testing.T, w *world, d *workerdouble.Double) string {
	t.Helper()
	out := w.admin().must(200, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint()})
	status, err := d.Claim(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	return out["connection_profile_id"].(string)
}

func enableWorkers(w *world) {
	w.cfg.WorkerListen = "127.0.0.1:0"
	w.restart()
}

func exerciseWorkerAdminRoutes(t *testing.T, w *world) {
	enableWorkers(w)
	c := w.admin()
	item, _ := createEnrollmentCode(t, c, map[string]any{"name": "Review", "environment": "lab"})
	c.must(200, "GET", enrollmentCodes, nil)
	c.must(204, "DELETE", enrollmentCodes+"/"+str(item["id"]), nil)
	c.must(204, "DELETE", enrollmentCodes+"/"+str(item["id"])+"/record", nil)
	installAgentReleaseFixture(t, w)
	w.admin().must(200, "GET", "/api/v1/agent-packages/windows-amd64", nil)
	s := workerServer(t, w)
	d := pendingWorker(t, w, s, "rejected.lab.test", "lab")
	w.admin().must(200, "GET", "/api/v1/hosts", nil)
	w.admin().must(204, "POST", "/api/v1/hosts/"+d.ID+"/reject", nil)
	d = pendingWorker(t, w, s, "revoked.lab.test", "lab")
	activateWorker(t, w, d)
	path := "/api/v1/hosts/" + d.ID
	w.admin().must(200, "GET", path, nil)
	rename := map[string]string{"name": "Lab gateway", "currentName": ""}
	const elsewhere = "/api/v1/certificates-elsewhere"
	whole := map[string]any{"hostId": d.ID, "covers": "computer", "value": "", "elsewhere": true}
	w.user("operator").must(403, "PUT", elsewhere, whole)
	w.admin().must(204, "PUT", elsewhere, whole)
	if list := w.user("viewer").must(200, "GET", elsewhere, nil); len(list["choices"].([]any)) != 1 {
		t.Fatalf("the list of what VERNIMP does not warn about: %v", list)
	}
	whole["elsewhere"] = false
	w.admin().must(204, "PUT", elsewhere, whole)
	w.admin().must(400, "PUT", elsewhere, map[string]any{"covers": "computer", "value": "", "elsewhere": true})
	watch := map[string]any{"covers": "service", "value": "entra_connector", "elsewhere": false}
	w.user("operator").must(403, "PUT", elsewhere, watch)
	w.admin().must(204, "PUT", elsewhere, watch)
	if list := w.user("viewer").must(200, "GET", elsewhere, nil); len(list["choices"].([]any)) != 1 || list["choices"].([]any)[0].(map[string]any)["watched"] != true || len(list["selfRenewing"].([]any)) != 1 {
		t.Fatalf("the list after a service was watched: %v", list)
	}
	watch["elsewhere"] = true
	w.admin().must(204, "PUT", elsewhere, watch)
	if list := w.admin().must(200, "GET", elsewhere, nil); len(list["choices"].([]any)) != 0 {
		t.Fatalf("the list after nobody watches it: %v", list)
	}
	if ways := w.user("viewer").must(200, "GET", path+"/certificates-elsewhere?fingerprint="+strings.Repeat("a", 64), nil); len(ways["options"].([]any)) != 0 {
		t.Fatalf("there are ways to silence a certificate that nothing uses: %v", ways)
	}
	w.user("operator").must(403, "PUT", path+"/display-name", rename)
	w.admin().must(204, "PUT", path+"/display-name", rename)
	w.admin().must(409, "PUT", path+"/display-name", rename)
	renamed := w.admin().must(200, "GET", path, nil)
	if renamed["display_name"] != "Lab gateway" || renamed["hostname"] != "revoked.lab.test" {
		t.Fatal("host label or identity changed unexpectedly")
	}
	w.admin().must(400, "PUT", path+"/display-name", map[string]string{"currentName": "Lab gateway", "name": "@bad"})
	w.admin().must(204, "PUT", path+"/display-name", map[string]string{"currentName": "Lab gateway", "name": ""})
	w.admin().must(200, "GET", path+"/inventory", nil)
	d.PayloadVersion, d.RoleReport = "1.1.35", "local:iis+rdgw+rdp_listener"
	_, roleStatus, roleErr := d.Poll(w.ctx)
	wantWorkerStatus(t, 204, roleStatus, roleErr)
	change := map[string]string{"roles": "ldaps", "previous": "", "report": d.RoleReport}
	w.admin().must(409, "POST", path+"/windows-roles", change)
	w.admin().must(200, "POST", path+"/mode", map[string]string{"mode": "deliver"})
	for _, host := range []string{path, "/api/v1/hosts/wrk_absent"} {
		w.admin().must(400, "POST", host+"/windows-roles", map[string]string{"roles": "text", "previous": "", "report": d.RoleReport})
	}
	w.admin().must(200, "POST", path+"/windows-roles", change)
	w.admin().must(409, "POST", path+"/windows-roles", change)
	_, roleStatus, roleErr = d.Poll(w.ctx)
	wantWorkerStatus(t, 204, roleStatus, roleErr)
	if d.RolePolicy != "ldaps" {
		t.Fatal("missing single-role policy")
	}
	d.RoleReport = "managed:ldaps"
	_, roleStatus, roleErr = d.Poll(w.ctx)
	wantWorkerStatus(t, 204, roleStatus, roleErr)
	if host := w.admin().must(200, "GET", path, nil); host["windows_role_report"] != d.RoleReport {
		t.Fatal("no agent confirmation")
	}
	w.admin().must(202, "POST", path+"/inspect", nil)
	w.admin().must(200, "POST", path+"/mode", map[string]string{"mode": "inspect"})
	_, err := w.app.DB.SQL().Exec(`UPDATE worker_hosts SET suspension_reason='host_suspended_after_restore' WHERE id=?`, d.ID)
	backupOK(t, err)
	w.admin().must(200, "POST", "/api/v1/hosts/"+d.ID+"/reinstate", map[string]string{"fingerprint": d.Fingerprint()})
	_, digest := installAgentReleaseFixture(t, w)
	_, err = w.app.DB.SQL().Exec(`UPDATE worker_hosts SET agent_update_supported=1,agent_version='1.2.2' WHERE id=?`, d.ID)
	backupOK(t, err)
	w.admin().must(204, "POST", "/api/v1/hosts/automatic-agent-updates", map[string]bool{"enabled": false})
	w.admin().must(204, "POST", path+"/agent-update-policy", map[string]string{"policy": "manual"})
	w.admin().must(403, "POST", path+"/agent-update", map[string]string{"version": "1.2.3"})
	w.singleUse(w.admin(), approval.ActionAgentUpdate, [2]string{"worker_host", d.ID}, [2]string{"agent_release", "1.2.3 sha256:" + digest})
	w.admin().must(202, "POST", path+"/agent-update", map[string]string{"version": "1.2.3"})
	const rollout = "/api/v1/settings/production-agent-updates"
	w.admin().must(200, "GET", rollout, nil)
	w.admin().must(204, "POST", rollout, map[string]any{"default": "manual", "parallel_limit": 1})
	w.admin().must(404, "POST", rollout+"/clear-halt", map[string]string{"version": "1.2.3", "sha256": digest})
	prod := pendingWorker(t, w, s, "rollout.lab.test", "lab")
	activateWorker(t, w, prod)
	_, err = w.app.DB.SQL().Exec(`UPDATE worker_hosts SET environment='production' WHERE id=?`, prod.ID)
	backupOK(t, err)
	const lostUpdate = "wau_fixture_slot"
	_, err = w.app.DB.SQL().Exec(`INSERT INTO worker_agent_updates
		(id,host_id,release,version,sha256,previous_version,automatic,state,created_ms,updated_ms)
		VALUES(?,?,'1.2.3','1.2.3',?,'1.2.2',1,'unknown',0,0)`, lostUpdate, prod.ID, digest)
	backupOK(t, err)
	w.admin().must(400, "POST", rollout+"/release-slot", map[string]string{"update_id": lostUpdate})
	w.admin().must(204, "POST", rollout+"/release-slot", map[string]string{"update_id": lostUpdate, "reason": "Lab fixture checked"})
	_, err = w.app.DB.SQL().Exec(`INSERT INTO production_agent_release_halts(version,sha256,host_id,update_id,halted_ms)
		VALUES('1.2.3',?,?,?,0)`, digest, prod.ID, lostUpdate)
	backupOK(t, err)
	w.admin().must(204, "POST", rollout+"/clear-halt", map[string]string{"version": "1.2.3", "sha256": digest})
	w.admin().must(204, "POST", "/api/v1/hosts/"+d.ID+"/revoke", typedName(d.Name))
	w.admin().must(204, "POST", "/api/v1/hosts/"+d.ID+"/delete", nil)
	// The preceding enrolments and claims share the loopback bootstrap limit.
	w.clk.Advance(10 * time.Second)
	linux := pendingWorker(t, w, s, "linux.lab.test", "lab")
	activateWorker(t, w, linux)
	linux.Linux = &linuxbinding.HostScope{Arch: "arm64", Paths: []string{"/etc/tls"}, Units: []string{}}
	_, status, err := linux.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	w.admin().must(201, "POST", "/api/v1/hosts/"+linux.ID+"/pkcs12-passwords", map[string]string{"password": "test-only password"})
}

func TestWorkerIdentity(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	d := pendingWorker(t, w, s, "name.outside.example", "lab")
	status, err := d.Claim(w.ctx)
	wantWorkerStatus(t, 202, status, err)
	status, raw, err := d.Request(w.ctx, workerPrefix+"claim", map[string]string{"receipt": d.Receipt}, nil)
	wantWorkerStatus(t, 202, status, err)
	if strings.Contains(string(raw), "certificate") {
		t.Fatal("pending bootstrap had a certificate")
	}
	for _, path := range []string{"poll", "artifact", "report", "renew"} {
		status, _, err = d.Request(w.ctx, workerPrefix+path, struct{}{}, nil)
		wantWorkerStatus(t, 401, status, err)
	}
	w.admin().must(409, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": strings.Repeat("0", 64)})
	activateWorker(t, w, d)
	if leaf := d.Peer.Leaf; len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.URIs) != 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("client leaf inherited identity or permissions from the CSR")
	}
	status, _, err = d.Request(w.ctx, "/api/v1/health", struct{}{}, &d.Peer)
	wantWorkerStatus(t, 404, status, err)
	status, _, err = d.Request(w.ctx, workerPrefix+"poll", []byte(`{"padding":"`+strings.Repeat("x", 4096)+`"}`), &d.Peer)
	wantWorkerStatus(t, 413, status, err)
	status, _, err = d.Request(w.ctx, workerPrefix+"poll", []byte(`{"agent_version":"1","agent_version":"2"}`), &d.Peer)
	wantWorkerStatus(t, 400, status, err)
	status, _, err = d.Request(w.ctx, workerPrefix+"poll", []byte(`null`), &d.Peer)
	wantWorkerStatus(t, 400, status, err)
	status, _, err = d.Request(w.ctx, workerPrefix+"poll", map[string]string{"agent_version": "1.0"}, &d.Peer)
	wantWorkerStatus(t, 204, status, err)
	status, err = d.Claim(w.ctx)
	wantWorkerStatus(t, 401, status, err)
	old := d.Peer
	w.clk.Advance(old.Leaf.NotAfter.Sub(w.clk.Now()) - workerchan.RenewWindow)
	status, err = d.Renew(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	if d.Peer.Leaf.SerialNumber.Cmp(old.Leaf.SerialNumber) != 0 {
		t.Fatal("renewed at exactly 20 days remaining")
	}
	w.clk.Advance(time.Second)
	status, err = d.Renew(w.ctx)
	wantWorkerStatus(t, 200, status, err)
	if d.Peer.Leaf.SerialNumber.Cmp(old.Leaf.SerialNumber) == 0 {
		t.Fatal("renewal reused expiring leaf")
	}
	status, _, err = d.Request(w.ctx, workerPrefix+"renew", struct{}{}, &old)
	wantWorkerStatus(t, 200, status, err)
	listed := objects(w.admin().must(200, "GET", "/api/v1/hosts", nil)["hosts"])
	if len(listed) != 1 || listed[0]["last_renewed"] != w.clk.Now().UTC().Format(time.RFC3339Nano) {
		t.Fatal("host list did not report the actual renewal time")
	}
	w.clk.Advance(old.Leaf.NotAfter.Sub(w.clk.Now()) + time.Second)
	status, _, err = d.Request(w.ctx, workerPrefix+"poll", map[string]string{"agent_version": "1.0"}, &old)
	wantWorkerStatus(t, 401, status, err)
	w.admin().must(204, "POST", "/api/v1/hosts/"+d.ID+"/revoke", typedName(d.Name))
	status, err = d.Renew(w.ctx)
	wantWorkerStatus(t, 401, status, err)
	// A trusted but non-internal server is not an acceptable peer.
	d.URL = w.srv.URL
	if _, _, err = d.Request(w.ctx, workerPrefix+"poll", struct{}{}, &d.Peer); err == nil {
		t.Fatal("accepted server outside the pinned CA")
	}
}

type workerDelivery struct {
	*world
	worker                        *workerdouble.Double
	listener                      *httptest.Server
	connection, consumer, binding string
	probePort                     int // port of the double's TLS listener on the worker's loopback address
}

func workerSetup(t *testing.T, production bool) *workerDelivery {
	t.Helper()
	return workerSetupBinding(t, production, adapters.Binding{Kind: "rdgw", Params: map[string]string{}})
}

func workerSetupBinding(t *testing.T, production bool, binding adapters.Binding) *workerDelivery {
	t.Helper()
	w := workerInspectSetup(t, production, binding)
	if production {
		w.singleUse(w.admin(), approval.ActionEnableWorkerDelivery, [2]string{"worker_host", w.worker.ID})
	}
	w.admin().must(200, "POST", "/api/v1/hosts/"+w.worker.ID+"/mode", map[string]string{"mode": "deliver"})
	return w
}

func workerInspectSetup(t *testing.T, production bool, binding adapters.Binding) *workerDelivery {
	t.Helper()
	o := worldOptions{workers: true, noDev: true}
	if production {
		o.labNetworks = []string{"127.0.0.1/32"}
		o.productionDevices = []string{"127.0.0.2/32"}
		o.loopback = true
	}
	w := newWorldWith(t, o)
	s := workerServer(t, w)
	env := "lab"
	if production {
		env = "production"
	}
	// The host enrolls under the name its certificate and an LDAPS pairing use:
	// an LDAPS binding can only name the domain controller it runs on.
	d := pendingWorker(t, w, s, "agent.lab.example.test", env)
	c := w.admin()
	if production {
		c.must(403, "POST", "/api/v1/hosts/"+d.ID+"/confirm", map[string]string{"fingerprint": d.Fingerprint()})
		w.singleUse(c, approval.ActionConfirmWorker, [2]string{"worker_host", d.ID})
	}
	conn := activateWorker(t, w, d)
	if linuxbinding.Kind(binding.Kind) {
		d.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{"/etc/web-tls"}, Units: []string{}}
		if unit := binding.Params["unit"]; unit != "" {
			d.Linux.Units = []string{unit}
			if binding.Kind == linuxbinding.Unchecked {
				d.Linux.UncheckedUnits = d.Linux.Units
			}
		}
		_, status, err := d.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
	} else {
		d.PayloadVersion = "1.1.23"
		_, status, err := d.Poll(w.ctx)
		wantWorkerStatus(t, 204, status, err)
	}
	old, err := w.app.CA.IssueServer([]string{"127.0.0.1"}, w.clk.Now(), 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	oldTLS, err := tls.X509KeyPair(old.CertPEM, old.Key.Reveal())
	old.Key.Zero()
	if err != nil {
		t.Fatal(err)
	}
	d.Seed(binding, oldTLS)
	l, err := d.TLSListener()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.Close)
	_, portRaw, err := net.SplitHostPort(l.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil {
		t.Fatal(err)
	}
	w.caID = id(w, c.must(201, "POST", "/api/v1/ca-profiles", map[string]any{"name": "worker test CA", "directoryUrl": w.ca.DirectoryURL, "environment": "lab", "tlsRootsPem": w.ca.TLSRootsPEM, "issuerRootsPem": w.ca.IssuerRootPEM, "allowLoopback": true}))
	w.dnsID = w.labDNS("worker DNS", "example.test")
	w.certID = w.mustCert("worker certificate", []string{"agent.lab.example.test"}, w.dnsID)
	cn := id(w, c.must(201, "POST", "/api/v1/consumers", map[string]string{"name": "worker target", "adapter": hostagent.Type, "connectionProfileId": conn, "environment": env}))
	p := approval.PairRef(binding.Kind, binding.Params)
	endpoints := []map[string]any{{"host": d.Source, "port": port, "sni": "agent.lab.example.test"}}
	kind, _ := hostagent.New().Manifest().BindingKind(binding.Kind)
	if kind.EndpointFromTarget || kind.ReadBackOnly {
		endpoints = []map[string]any{}
	}
	body := map[string]any{"certificateId": w.certID, "kind": binding.Kind, "params": binding.Params, "endpoints": endpoints}
	c.must(403, "POST", "/api/v1/consumers/"+cn+"/bindings", body)
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", cn}, [2]string{p.Type, p.ID})
	c.must(403, "POST", "/api/v1/consumers/"+cn+"/bindings", body)
	w.singleUse(c, approval.ActionPair, [2]string{"certificate", w.certID}, [2]string{"consumer", cn}, [2]string{p.Type, p.ID}, [2]string{"worker_host", d.ID})
	b := id(w, c.must(201, "POST", "/api/v1/consumers/"+cn+"/bindings", body))
	if production {
		w.bindingID = b
	}
	return &workerDelivery{world: w, worker: d, listener: s, connection: conn, consumer: cn, binding: b, probePort: port}
}

func (w *workerDelivery) run(done func() bool) {
	w.t.Helper()
	for range 400 {
		if done() {
			return
		}
		if _, err := w.step(); err != nil {
			w.t.Fatalf("step: %v\n%s", err, w.jobs())
		}
		if err := w.worker.Once(w.ctx); err != nil {
			w.t.Fatalf("worker: %v\n%s", err, w.jobs())
		}
		w.clk.Advance(2 * time.Second)
	}
	w.t.Fatalf("worker delivery did not settle\n%s", w.jobs())
}

func (w *workerDelivery) dep() store.Deployment {
	w.t.Helper()
	d, err := store.ListDeployments(w.ctx, w.app.DB.SQL(), w.consumer)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, dep := range d {
		if dep.ConsumerID == w.consumer {
			return dep
		}
	}
	return store.Deployment{}
}

func TestWorkerDeliversAndChecksTLS(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults = workerdouble.Faults{ReplayArtifact: true, RepeatReport: true}
	w.issue()
	var pw, token string
	w.run(func() bool {
		if l := w.worker.Last; l.Operation.Kind == workerchan.ImportPFX {
			pw, token = l.Operation.Password, l.Operation.Token
		}
		return w.dep().State == "succeeded"
	})
	if d := w.dep(); d.Stage != "verified" || d.Staged.IsZero() || d.Imported.IsZero() || d.Bound.IsZero() {
		t.Fatalf("wrong deployment stage: %s (%s)", d.Stage, d.State)
	}
	if w.worker.Writes[workerchan.ImportPFX] != 1 || w.worker.Writes[workerchan.Bind] != 1 || w.worker.ReplayStatus != 409 {
		t.Fatal("expected one import, one bind, and replay refusal")
	}
	if pw == "" || token == "" {
		t.Fatal("test did not see worker import credentials")
	}
	w.admin().must(200, "GET", "/api/v1/hosts", nil)
	w.admin().must(200, "GET", "/api/v1/deployments/"+w.dep().ID, nil)
	w.admin().must(200, "GET", "/api/v1/jobs/"+w.dep().JobID, nil)
	w.leaks(pw, token)
	for _, secret := range []string{pw, token} {
		var count int
		err := w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM (
			SELECT response AS text FROM idempotent_answers UNION ALL SELECT cause_evidence FROM jobs
			UNION ALL SELECT failure_evidence FROM deployments UNION ALL SELECT operation FROM worker_operations
			UNION ALL SELECT result FROM worker_operations) WHERE instr(text,?)>0`, secret).Scan(&count)
		if err != nil || count != 0 {
			t.Fatalf("worker secret retained in public state: rows=%d err=%v", count, err)
		}
	}
	var n int
	if err := w.app.DB.SQL().QueryRow(`SELECT COUNT(*) FROM secrets WHERE purpose='worker-pfx-password'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("password kept after delivery: count=%d err=%v", n, err)
	}
}

func TestWorkerLostReportReconcilesBeforeAnyWrite(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.DropReport = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return w.worker.Writes[workerchan.ImportPFX] == 1 })
	l := w.worker.Last
	w.worker.Faults.DropReport = ""
	w.clk.Advance(workerchan.LeaseDuration)
	status, err := w.worker.Report(w.ctx, l, struct{}{}, "ok")
	wantWorkerStatus(t, 409, status, err)
	before := len(w.worker.Trace)
	w.run(func() bool { return w.dep().State == "succeeded" })
	if w.worker.Writes[workerchan.ImportPFX] != 1 || w.worker.Trace[before] != workerchan.Inventory {
		t.Fatalf("replayed import or next operation was not read-back: %v", w.worker.Trace)
	}
	lines, err := w.app.Engine.Journal(w.ctx, w.dep().JobID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(lines)
	if !strings.Contains(string(b), engine.OutcomeUnknown) {
		t.Fatal("no unknown outcome in engine journal")
	}
}

func TestWorkerHostCannotReportOrFetchForAnotherHost(t *testing.T) {
	w := workerSetup(t, true)
	w.standing(w.admin(), 90, approval.ActionDeliver)
	other := pendingWorker(t, w.world, w.listener, "second.example.test", "production")
	w.singleUse(w.admin(), approval.ActionConfirmWorker, [2]string{"worker_host", other.ID})
	activateWorker(t, w.world, other)
	w.worker.Faults.DropLease = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.ImportPFX })
	l := w.worker.Last
	_, status, err := other.Poll(w.ctx)
	wantWorkerStatus(t, 204, status, err)
	status, _, err = other.Fetch(w.ctx, l)
	wantWorkerStatus(t, 409, status, err)
	status, err = other.Report(w.ctx, l, struct{}{}, "failed")
	wantWorkerStatus(t, 409, status, err)
	wrong := other.Peer
	wrong.PrivateKey = w.worker.Key
	if status, _, err = other.Request(w.ctx, workerPrefix+"poll", map[string]string{"agent_version": "1"}, &wrong); err == nil && status < 400 {
		t.Fatal("used another host's certificate without its key")
	}
	result, err := w.worker.Apply(w.ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	status, err = w.worker.Report(w.ctx, l, result, "ok")
	wantWorkerStatus(t, 204, status, err)
	w.worker.Faults.DropLease = ""
	w.run(func() bool { return w.dep().State == "succeeded" })
}

func TestWorkerArtifactRechecksProductionApprovalAtFetch(t *testing.T) {
	w := workerSetup(t, true)
	c := w.admin()
	grant := w.standing(c, 90, approval.ActionDeliver)
	w.worker.Faults.DropLease = workerchan.ImportPFX
	w.issue()
	w.run(func() bool { return w.worker.Last.Operation.Kind == workerchan.ImportPFX })
	lease := w.worker.Last
	c.must(200, "POST", "/api/v1/approvals/"+grant["id"].(string)+"/revoke", w.approvalRevokeBody(grant["id"].(string)))
	status, _, err := w.worker.Fetch(w.ctx, lease)
	wantWorkerStatus(t, 409, status, err)
	if w.worker.Writes[workerchan.ImportPFX] != 0 {
		t.Fatal("import happened after revoking its approval")
	}
}

func TestWorkerSilentHostParksAndRecovers(t *testing.T) {
	w := workerSetup(t, false)
	w.worker.Faults.NeverPoll = true
	w.issue()
	w.run(func() bool { return w.dep().ID != "" })
	w.clk.Advance(workerchan.SilentAfter)
	for range 2 {
		if err := w.app.Service.Workers.Sweep(w.ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.step(); err != nil {
		t.Fatal(err)
	}
	j, err := w.app.Engine.Job(w.ctx, w.dep().JobID)
	if err != nil || j.State != "queued" || !strings.Contains(j.LastError, "not answering") {
		t.Fatalf("silent job did not wait with a reason: %s %s %v", j.State, j.LastError, err)
	}
	if !strings.Contains(strings.Join(w.openAlerts(), " "), workerchan.SilentCondition) {
		t.Fatal("silent host alert missing")
	}
	w.worker.Faults.NeverPoll = false
	w.run(func() bool { return w.dep().State == "succeeded" })
}

func TestWorkerStaleIISCannotVerifyAndRollsBack(t *testing.T) {
	w := workerSetupBinding(t, false, adapters.Binding{Kind: "iis", Params: map[string]string{"site": "Test Site", "ip": "*", "port": "443", "hostname": ""}})
	w.worker.Faults.StaleTLS = true
	w.issue()
	w.run(func() bool { return w.dep().State == "rolled_back" })
	if w.dep().Stage == "verified" || w.worker.Writes[workerchan.Bind] != 2 {
		t.Fatal("stale TLS was accepted or rollback failed to bind the previous certificate")
	}
}

func TestWorkerResumesAfterCrashAtDeliveryBoundaries(t *testing.T) {
	for _, point := range []engine.CrashPoint{engine.AfterIntent, engine.BeforeOutcome} {
		t.Run(string(point), func(t *testing.T) {
			w := workerSetup(t, false)
			seen := map[string]bool{}
			hook := func(kind, step string, at engine.CrashPoint) bool {
				if kind != "deploy" || at != point || seen[step] {
					return false
				}
				// Waits have no completed call outcome. For the before-outcome
				// case exercise the boundary after import and bind actually ran.
				if point == engine.BeforeOutcome && (step == "import" && w.worker.Writes[workerchan.ImportPFX] == 0 || step == "bind" && w.worker.Writes[workerchan.Bind] == 0) {
					return false
				}
				seen[step] = true
				return true
			}
			w.issue()
			for range 400 {
				if w.dep().State == "succeeded" {
					break
				}
				w.app.Engine.Crash = hook
				_, err := w.step()
				if errors.Is(err, engine.ErrCrashed) {
					w.listener.Close()
					w.restart()
					w.listener = workerServer(t, w.world)
					w.worker.URL = w.listener.URL
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := w.worker.Once(w.ctx); err != nil {
					t.Fatal(err)
				}
				w.clk.Advance(2 * time.Second)
			}
			if w.dep().Stage != "verified" || len(seen) != 8 || w.worker.Writes[workerchan.ImportPFX] != 1 || w.worker.Writes[workerchan.Bind] != 1 {
				t.Fatalf("crash recovery: steps %v writes %v\n%s", seen, w.worker.Writes, w.jobs())
			}
		})
	}
}

// Ensure the worker port rejects requests carrying a valid console session.
func TestWorkerListenerRefusesConsoleSession(t *testing.T) {
	w := newWorldWith(t, worldOptions{workers: true, noCA: true, noDev: true})
	s := workerServer(t, w)
	c := w.admin()
	var cookie []*http.Cookie
	cookie = c.http.Jar.Cookies(mustURL(t, w.srv.URL))
	if len(cookie) == 0 {
		t.Fatal("test sent no console session")
	}
	r, err := http.NewRequest(http.MethodPost, s.URL+workerPrefix+"poll", strings.NewReader(`{"agent_version":"test"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range cookie {
		r.AddCookie(k)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Vernimp-Worker-Version", "1")
	roots := x509.NewCertPool()
	roots.AddCert(w.app.CA.Certificate())
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Time: w.clk.Now}}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("session reached worker poll: %d", resp.StatusCode)
	}
}
