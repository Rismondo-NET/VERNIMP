package e2e_test

import (
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"
)

// refusedRetired wants an answer that names the retired profile and the way out.
func (w *world) refusedRetired(c *client, name, method, path string, body any) {
	w.t.Helper()
	status, out := c.do(method, path, body, nil)
	text, _ := out["error"].(string)
	if status != 409 || !strings.Contains(text, name+" was retired on ") || !strings.Contains(text, "Choose another") {
		w.t.Errorf("%s %s: %d %v", method, path, status, out)
	}
}

func (d *deviceCA) retireCA() (name string) {
	d.t.Helper()
	name = d.ids(`SELECT name FROM ca_profiles WHERE id=?`, d.ca)[0]
	d.admin().must(204, "POST", "/api/v1/ca-profiles/"+d.ca+"/retire", map[string]any{"confirmName": name})
	return name
}

// A form that was open before a CA or a DNS provider was retired still knows its
// ID. Nothing that leads to a certificate takes it.
func TestRetiredIssuersAreRefusedWhereverTheyAreChosen(t *testing.T) {
	t.Run("AD CS", func(t *testing.T) {
		d := newDeviceCA(t, "lab")
		enableEST(d.world)
		c := d.admin()
		used, _ := d.profile(d.body("In use", "one_time"))
		c.must(409, "POST", "/api/v1/ca-profiles/"+d.ca+"/retire", map[string]any{"confirmName": d.ids(`SELECT name FROM ca_profiles WHERE id=?`, d.ca)[0]})
		c.must(204, "DELETE", used, nil)
		name := d.retireCA()
		est := d.body("Switches", "one_time")
		est["protocol"], est["keyTypes"] = "est", []string{"ecdsa-p256"}
		d.refusedRetired(c, name, "POST", scepProfiles, d.body("Laptops", "one_time"))
		d.refusedRetired(c, name, "POST", scepProfiles, est)
		d.refusedRetired(c, name, "POST", "/api/v1/certificates", map[string]any{"name": "web", "names": []string{"web.lab.example.test"}, "caProfileId": d.ca, "keyPolicy": "ecdsa-p256"})
		if n := d.count(`SELECT (SELECT count(*) FROM scep_profiles)+(SELECT count(*) FROM certificates)`); n != 0 {
			t.Errorf("%d objects use the retired CA", n)
		}
		d.requireSound()
	})
	t.Run("ACME and DNS", func(t *testing.T) {
		w, c := publicSCEP(t)
		enableEST(w)
		w.archive(c, 204)
		body := func(name, protocol, dns string) map[string]any {
			out := publicBody(w, name, "one_time")
			out["protocol"], out["dnsProfileIds"] = protocol, []string{dns}
			return out
		}
		created := c.must(201, "POST", scepProfiles, body("In use", "scep", w.dnsID))
		for _, path := range []string{"/api/v1/dns-profiles/" + w.dnsID, "/api/v1/ca-profiles/" + w.caID} {
			w.retirement(c, path, "enrollment")
		}
		next := w.labDNS("Next DNS", "lab.example.test")
		path := scepProfiles + "/" + created["id"].(string)
		change := body("In use", "scep", next)
		c.must(200, "PUT", path, change)
		c.must(204, "POST", "/api/v1/dns-profiles/"+w.dnsID+"/retire", map[string]any{"confirmName": "lab dns"})
		change["dnsProfileIds"] = []string{w.dnsID}
		w.refusedRetired(c, "lab dns", "PUT", path, change)
		for _, protocol := range []string{"scep", "est"} {
			w.refusedRetired(c, "lab dns", "POST", scepProfiles, body("Printers", protocol, w.dnsID))
		}
		c.must(204, "DELETE", path, nil)
		c.must(204, "POST", "/api/v1/ca-profiles/"+w.caID+"/retire", map[string]any{"confirmName": "lab ca"})
		for _, protocol := range []string{"scep", "est"} {
			w.refusedRetired(c, "lab ca", "POST", scepProfiles, body("Printers", protocol, next))
		}
	})
}

// Whatever let a retired CA or provider through before, no certificate comes of
// it: every issuance asks again, up to the hand-over to the Windows agent.
func TestNothingIsIssuedFromARetiredIssuer(t *testing.T) {
	const retireCA, retireDNS = `UPDATE ca_profiles SET retired_ms=1 WHERE id=?`, `UPDATE dns_profiles SET retired_ms=1 WHERE id=?`
	t.Run("SCEP device", func(t *testing.T) {
		d := newDeviceCA(t, "lab")
		path, url := d.profile(d.body("Laptops", "one_time"))
		secret := d.challenge(path, "laptop.lab.example.test")
		d.exec(retireCA, d.ca)
		if reply := newSCEPDevice(d.world, url).enroll("laptop.lab.example.test", secret); reply.PKIStatus != wire.FAILURE {
			t.Errorf("the device got %v", reply.PKIStatus)
		}
		adcsTick(d.world)
		if d.poll().ID != "" || d.count(`SELECT count(*) FROM jobs WHERE kind='issue'`) != 0 {
			t.Fatalf("the request was placed\n%s", d.jobs())
		}
	})
	t.Run("EST device", func(t *testing.T) {
		d := newDeviceCA(t, "lab")
		srv := enableEST(d.world)
		body := d.body("Switches", "one_time")
		body["protocol"], body["keyTypes"] = "est", []string{"ecdsa-p256"}
		path, url := d.profile(body)
		secret := d.challenge(path, "switch.lab.example.test")
		d.exec(retireCA, d.ca)
		if status, _ := newESTDevice(d.world, srv, url, "switch.lab.example.test").send("simpleenroll", secret); status < 400 {
			t.Errorf("the device got %d", status)
		}
		adcsTick(d.world)
		if d.poll().ID != "" || d.count(`SELECT count(*) FROM jobs WHERE kind='issue'`) != 0 {
			t.Fatalf("the request was placed\n%s", d.jobs())
		}
	})
	t.Run("agent", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		_, job := a.issue("offered.svc.lab.test")
		adcsTick(a.world)
		if a.count(`SELECT count(*) FROM worker_operations WHERE job_id=? AND state='offered'`, job) != 1 {
			t.Fatalf("fixture: nothing is offered\n%s", a.jobs())
		}
		a.exec(retireCA, a.profile)
		a.first.poll(a.world, "")
		if a.submissions(job) != 0 {
			t.Fatal("the agent got the CSR")
		}
	})
	t.Run("AD CS order", func(t *testing.T) {
		a := newADCSAgents(t, "lab")
		path, job := a.issue("waits.svc.lab.test")
		a.exec(retireCA, a.profile)
		adcsTick(a.world)
		if a.jobState(job) != "failed" || a.count(`SELECT count(*) FROM worker_operations WHERE job_id=?`, job) != 0 {
			t.Errorf("the order went on\n%s", a.jobs())
		}
		a.refusedRetired(a.c, a.ids(`SELECT name FROM ca_profiles WHERE id=?`, a.profile)[0], "POST", path+"/issue", nil)
	})
	for _, tt := range []struct{ name, query, retired string }{{"ACME CA", retireCA, "lab ca"}, {"DNS provider", retireDNS, "dns"}} {
		t.Run(tt.name, func(t *testing.T) {
			w := dnsWorld(t)
			c := w.admin()
			dns := w.labDNS("dns", "example.test")
			w.mustCert("web", []string{"web.example.test"}, dns)
			w.issued()
			path := "/api/v1/certificates/" + w.certID
			job := c.must(202, "POST", path+"/force-renew", nil)["jobId"].(string)
			orders := w.ca.Requests("/order-plz")
			object := w.caID
			if tt.query == retireDNS {
				object = dns
			}
			w.exec(tt.query, object)
			w.drive()
			if w.jobState(job) != "failed" || w.ca.Requests("/order-plz") != orders || w.versionCount() != 1 {
				t.Errorf("the order went on\n%s", w.jobs())
			}
			w.refusedRetired(c, tt.retired, "POST", path+"/force-renew", nil)
			jobs := w.count(`SELECT count(*) FROM jobs WHERE kind='issue'`)
			due, err := time.Parse(time.RFC3339, c.must(200, "GET", path, nil)["renewalStartsAt"].(string))
			if err != nil {
				t.Fatal(err)
			}
			w.clk.Set(due.Add(time.Hour))
			if err := w.app.Service.Schedule(w.ctx); err == nil || !strings.Contains(err.Error(), tt.retired+" was retired") {
				t.Errorf("the scheduler says %v", err)
			}
			if n := w.count(`SELECT count(*) FROM jobs WHERE kind='issue'`); n != jobs || w.versionCount() != 1 {
				t.Errorf("renewed from it: %d jobs, was %d\n%s", n, jobs, w.jobs())
			}
		})
	}
}
