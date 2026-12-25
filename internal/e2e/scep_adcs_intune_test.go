package e2e_test

import (
	"crypto/x509"
	"encoding/json"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

// A device managed by Intune gets a certificate of the company's own Windows CA:
// Intune confirms the challenge, the CA answers later and Intune gets one report.
func TestSCEPADCSThroughIntune(t *testing.T) {
	d := newDeviceCA(t, "lab")
	service := intunedouble.Start(t, d.clk)
	d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
	enableSCEP(d.world)
	admin := d.admin()
	body := d.body("Laptops", "intune")
	created := admin.must(201, "POST", scepProfiles, body)
	body["registrationCertificateId"] = d.managed(d.ca, "scep.svc.lab.test", "rsa-3072", bothUses)
	path := scepProfiles + "/" + created["id"].(string)
	service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))
	admin.must(200, "PUT", path, body)
	admin.must(200, "PUT", path+"/intune-connection", map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client})
	d.release = "1.1.49" // refuses what Windows sends for Intune
	d.poll()
	if status := admin.must(200, "GET", path, nil)["status"]; status != "agent_update_needed" {
		t.Fatalf("status with an old agent = %v", status)
	}
	d.release = deviceAgentRelease
	d.poll()
	if status := admin.must(200, "GET", path, nil)["status"]; status != "active" {
		t.Fatalf("status with a current agent = %v", status)
	}
	service.Issue("intune-challenge", laptop)
	device := newSCEPDevice(d.world, created["url"].(string))
	if reply := device.enroll(laptop, "intune-challenge"); reply.PKIStatus != wire.PENDING {
		t.Fatalf("enrollment answers %v %v", reply.PKIStatus, reply.FailInfo)
	}
	l := d.lease(workerchan.SubmitCSR)
	d.report(l, d.sign(l.Operation.Enrollment.CSR, func(*x509.Certificate) any { return nil }))
	d.drive()
	if reply := device.enroll(laptop, "intune-challenge"); reply.PKIStatus != wire.SUCCESS || len(service.Reports()) != 1 {
		t.Fatalf("the device gets %v %v\n%s", reply.PKIStatus, reply.FailInfo, d.jobs())
	}
}

// A profile leaves Intune while the Windows CA still has the request of a
// device. The device gets the answer of the CA and waits for no report, and a
// tenant that is connected afterwards hears nothing about it, also when an
// earlier version kept the request.
func TestSCEPADCSLeavesIntuneWithAnOpenRequest(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		back string
		end  func(*deviceCA, []byte) workerchan.EnrollmentResult
		want wire.PKIStatus
	}{
		{"issued", "", func(d *deviceCA, csr []byte) workerchan.EnrollmentResult { return d.sign(csr, nil) }, wire.SUCCESS},
		{"denied", "", func(*deviceCA, []byte) workerchan.EnrollmentResult {
			return workerchan.EnrollmentResult{State: "denied", RequestID: 74, Disposition: "Denied by the test CA."}
		}, wire.FAILURE},
		{"issued after another tenant was connected", "connection", func(d *deviceCA, csr []byte) workerchan.EnrollmentResult { return d.sign(csr, nil) }, wire.SUCCESS},
		{"issued after an earlier version kept the request", "settings", func(d *deviceCA, csr []byte) workerchan.EnrollmentResult { return d.sign(csr, nil) }, wire.SUCCESS},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			d := newDeviceCA(t, "lab")
			service := intunedouble.Start(t, d.clk)
			d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
			enableSCEP(d.world)
			admin := d.admin()
			body := d.body("Laptops", "intune")
			created := admin.must(201, "POST", scepProfiles, body)
			body["registrationCertificateId"] = d.managed(d.ca, "scep.svc.lab.test", "rsa-3072", bothUses)
			path := scepProfiles + "/" + created["id"].(string)
			service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))
			admin.must(200, "PUT", path, body)
			admin.must(200, "PUT", path+"/intune-connection", map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client})
			service.Issue("intune-challenge", laptop)
			device := newSCEPDevice(d.world, created["url"].(string))
			if reply := device.enroll(laptop, "intune-challenge"); reply.PKIStatus != wire.PENDING {
				t.Fatalf("enrollment answers %q %q", string(reply.PKIStatus), string(reply.FailInfo))
			}
			l := d.lease(workerchan.SubmitCSR)

			const open = `SELECT count(*) FROM scep_requests WHERE job_id<>'' AND (report_state<>'' OR material IS NOT NULL)`
			var kept []byte
			if err := d.app.DB.SQL().QueryRow(`SELECT material FROM scep_requests WHERE job_id<>''`).Scan(&kept); err != nil || len(kept) == 0 {
				t.Fatalf("nothing is kept for the report: %v", err)
			}
			body["authorization"] = "one_time"
			admin.must(200, "PUT", path, body)
			if n := d.count(open); n != 0 {
				t.Fatalf("%d requests keep something for Intune after the profile left it", n)
			}
			other := map[string]any{"tenantId": "00000000-0000-4000-8000-0000000000cc", "clientId": intunedouble.Client}
			switch c.back {
			case "connection":
				body["authorization"] = "intune"
				admin.must(200, "PUT", path, body)
				d.exec(`UPDATE scep_requests SET material=? WHERE job_id<>''`, kept)
				admin.must(200, "PUT", path+"/intune-connection", other)
			case "settings":
				d.exec(`UPDATE scep_requests SET material=? WHERE job_id<>''`, kept)
				body["authorization"], body["intune"] = "intune", other
				admin.must(200, "PUT", path, body)
			}
			d.report(l, c.end(d, l.Operation.Enrollment.CSR))
			d.drive()
			if err := d.app.Service.SCEP.Sweep(d.ctx); err != nil {
				t.Fatal(err)
			}
			if reply := device.enroll(laptop, "intune-challenge"); reply.PKIStatus != c.want {
				t.Fatalf("the device gets %q %q\n%s", string(reply.PKIStatus), string(reply.FailInfo), d.jobs())
			}
			if n := d.count(open); n != 0 || len(service.Reports()) != 0 || service.Calls("other-tenant") != 0 {
				t.Fatalf("%d requests still keep something for Intune, %d reports, %d calls to the other tenant", n, len(service.Reports()), service.Calls("other-tenant"))
			}
		})
	}
}

// The script for Intune fits an AD CS profile that allows only DNS names, and
// takes the validity of the template from what the agent read.
func TestIntuneScriptForAnADCSProfile(t *testing.T) {
	t.Parallel()
	d := newDeviceAgents(t, "lab")
	body := d.body("Laptops", "intune")
	body["registrationCertificateId"] = d.managed(d.ca, "scep.svc.lab.test", "rsa-3072", bothUses)
	path, _ := d.profile(body)
	config := d.settings["caConfig"].(string)
	agent, host := d.deviceCA, d.ids[0]
	var readAt time.Time
	script := func() map[string]any {
		t.Helper()
		return d.admin().must(200, "GET", path+"/intune-script", nil)
	}
	// read lets the agent report the templates.
	read := func(templates ...workerchan.DirectoryTemplate) {
		t.Helper()
		d.admin().must(202, "POST", "/api/v1/hosts/"+host+"/adcs-directory", nil)
		l := agent.lease(workerchan.ADCSDirectory)
		readAt = d.clk.Now()
		names := []string{}
		for i := range templates {
			templates[i].DisplayName, templates[i].Usages, templates[i].Enroll = templates[i].Name, []string{"1.3.6.1.5.5.7.3.2"}, "yes"
			names = append(names, templates[i].Name)
		}
		raw, err := json.Marshal(workerchan.DirectoryResult{Certificates: [][]byte{}, Templates: templates,
			Authorities: []workerchan.DirectoryCA{{Config: config, Name: "Lab CA", Certificates: []int{}, Templates: names}, {Config: `other.lab.test\Other CA`, Name: "Other CA", Certificates: []int{}, Templates: []string{"VernimpDevice"}}}})
		if err == nil {
			err = d.app.Service.Workers.Report(d.ctx, agent.peer, workerchan.Report{ID: l.ID, Lease: l.Lease, Status: "ok", Result: raw})
		}
		if err != nil {
			t.Fatal(err)
		}
		d.clk.Advance(30 * time.Second)
		adcsTick(d.world)
	}
	const day = 86400
	unknown := func(when string) {
		t.Helper()
		got := script()
		if verify, _ := got["verify"].(string); got["missing"] != nil || got["subject"] != "CN={{AAD_Device_ID}}.lab.example.test" || got["validitySeconds"] != nil || got["validityReadAt"] != nil || got["renewalThreshold"] != 20.0 ||
			!strings.Contains(verify, "VernimpDevice") || !strings.Contains(verify, "assumes one year") ||
			!strings.Contains(got["script"].(string), "DnsName = '{{AAD_Device_ID}}.lab.example.test'") || !strings.Contains(got["script"].(string), "ValidityDays = 365") {
			t.Errorf("%s: %v", when, got)
		}
	}
	unknown("nothing was read")
	read(workerchan.DirectoryTemplate{Name: "Other", ValiditySeconds: 30 * day})
	unknown("another template was read")
	read(workerchan.DirectoryTemplate{Name: "Other", ValiditySeconds: 30 * day}, workerchan.DirectoryTemplate{Name: "vernimpdevice", ValiditySeconds: 730 * day})
	// 12 percent of two years is the most that lies inside the 90 days of the profile.
	known := func(when string, seconds, threshold float64) {
		t.Helper()
		got := script()
		at, _ := got["validityReadAt"].(string)
		read, err := time.Parse(time.RFC3339, at)
		if err != nil || readAt.Sub(read).Abs() > time.Second || got["verify"] != nil || got["validitySeconds"] != seconds || got["renewalThreshold"] != threshold {
			t.Errorf("%s: %v", when, got)
		}
	}
	known("two years", 730*day, 12)
	if got := script(); !strings.Contains(got["script"].(string), "ValidityDays = 730") || !strings.Contains(got["script"].(string), "RenewalThreshold = 12") {
		t.Errorf("two years: %v", got)
	}
	// 20 percent of 450.5 days would be 90.1 days, before the window opens.
	read(workerchan.DirectoryTemplate{Name: "VernimpDevice", ValiditySeconds: 450*day + day/2})
	known("half a day more than fits", 450*day+day/2, 19)
	// A long window is counted right too.
	d.exec(`UPDATE scep_profiles SET policy=json_set(policy,'$.renewalDays',1100)`)
	known("a long window", 450*day+day/2, 20)
	d.exec(`UPDATE scep_profiles SET policy=json_set(policy,'$.renewalDays',90)`)
	device := func(days int64) workerchan.DirectoryTemplate {
		return workerchan.DirectoryTemplate{Name: "VernimpDevice", ValiditySeconds: days * day}
	}
	read(device(90))
	agent, host = d.other, d.ids[1]
	read(device(365))
	unknown("the agents disagree")
	read(device(90))
	known("the agents agree", 90*day, 20)
	read(workerchan.DirectoryTemplate{Name: "Other", ValiditySeconds: 30 * day})
	unknown("the CA no longer offers the template to one agent")
	config = `Another\CA`
	read(device(90))
	unknown("only another CA offers the template")
	config = d.settings["caConfig"].(string)
	read(device(90))
	d.use(d.ids[0])
	agent, host = d.deviceCA, d.ids[0]
	read(workerchan.DirectoryTemplate{Name: "VernimpDevice", ValiditySeconds: 922337203685})
	unknown("the template never ends")
	read(workerchan.DirectoryTemplate{Name: "VernimpDevice", ValiditySeconds: day / 3})
	if missing, _ := script()["missing"].(string); !strings.Contains(missing, "less than a day") {
		t.Errorf("eight hours: %q", missing)
	}
}
