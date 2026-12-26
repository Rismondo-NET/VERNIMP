package e2e_test

import (
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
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

// A used profile must still turn off if the CA would refuse its settings
// today. Only an unchanged disable can pass that check.
func TestSCEPUsedManagedProfileTurnsOff(t *testing.T) {
	for _, issuer := range []string{"stricter policy", "retired AD CS"} {
		t.Run(issuer, func(t *testing.T) {
			d := newDeviceCA(t, "lab")
			service := intunedouble.Start(t, d.clk)
			d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
			enableSCEP(d.world)
			admin := d.admin()
			var body map[string]any
			var restrict, restore func()
			want := http.StatusBadRequest
			if issuer == "retired AD CS" {
				body = d.body("Tablets", "intune")
				body["registrationCertificateId"] = d.managed(d.ca, "scep.svc.lab.test", "rsa-3072", bothUses)
				restrict = func() { d.exec("UPDATE ca_profiles SET retired_ms=1 WHERE id=?", d.ca) }
				restore = func() { d.exec("UPDATE ca_profiles SET retired_ms=NULL WHERE id=?", d.ca) }
				want = http.StatusConflict
			} else {
				ca := id(d.world, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Tablet CA", "environment": "lab",
					"issuerUrl": "http://pki.example.test/tablet.crt", "crlUrl": "http://pki.example.test/tablet.crl"}))
				body = scepBody(ca, "Tablets", "intune")
				restrict = func() {
					d.changePolicy(admin, ca, map[string]any{"allowedNamePatterns": []string{"*.lab.example.test"}})
				}
				restore = func() { d.changePolicy(admin, ca, map[string]any{"allowedNamePatterns": []string{}}) }
			}
			body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "subject": map[string]any{"OU": []string{"*"}}, "intune": []string{"common_name"}}
			body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
			created := admin.must(201, "POST", scepProfiles, body)
			id := created["id"].(string)
			path := scepProfiles + "/" + id
			service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))
			service.Expect("tablet", intunedouble.Names{Subject: []string{"CN=" + laptop, "OU=" + id}, SANs: []string{"DNS:" + laptop}})
			device := newSCEPDevice(d.world, created["url"].(string))
			request := x509.CertificateRequest{Subject: pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: laptop},
				{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: id},
			}}, DNSNames: []string{laptop}}
			ask := func() *wire.PKIMessage { return device.ask(wire.PKCSReq, device.key, "tablet", request) }
			first := ask()
			if issuer == "retired AD CS" {
				if first.PKIStatus != wire.PENDING {
					t.Fatalf("AD CS request = %v", d.history(path))
				}
				submit := d.lease(workerchan.SubmitCSR)
				d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
				d.drive()
				first = ask()
			}
			if first.PKIStatus != wire.SUCCESS {
				t.Fatalf("enrollment = %v", d.history(path))
			}
			restrict()
			settings := map[string]any{"enabled": false}
			for _, key := range []string{"name", "protocol", "caId", "template", "registrationCertificateId", "authorization", "names", "keyTypes", "keyUsages", "extendedKeyUsages", "validityDays", "allowRenewal", "renewalDays", "maxPerHour", "allowHttp", "intune"} {
				if value, ok := created[key]; ok {
					settings[key] = value
				}
			}
			settings["name"] = "Also renamed"
			admin.must(want, "PUT", path, settings)
			settings["name"] = created["name"]
			for range 2 {
				admin.must(200, "PUT", path, settings)
			}
			settings["enabled"] = true
			admin.must(want, "PUT", path, settings)
			off := admin.must(200, "GET", path, nil)
			if off["enabled"] != false || off["name"] != created["name"] || !reflect.DeepEqual(off["names"], created["names"]) || !reflect.DeepEqual(off["intune"], created["intune"]) {
				t.Fatalf("disabled profile = %v %v %v", off["enabled"], off["name"], off["names"])
			}
			for method, operation := range map[string]string{"GET": "GetCACert", "POST": "PKIOperation"} {
				if status, _ := device.call(method, operation, nil); status != http.StatusNotFound {
					t.Fatalf("%s while off = %d", operation, status)
				}
			}
			restore()
			admin.must(200, "PUT", path, settings)
			if again := ask(); again.PKIStatus != wire.SUCCESS || !again.Certificate.Equal(first.Certificate) || len(service.Reports()) != 1 {
				t.Fatalf("after reactivation = %v, reports %d", again.PKIStatus, len(service.Reports()))
			}
		})
	}
}

func TestSCEPADCSManualApprovalAfterConnectingIntune(t *testing.T) {
	d := newDeviceCA(t, "lab")
	service := intunedouble.Start(t, d.clk)
	d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
	body := d.body("Tablets", "manual")
	path, address := d.profile(body)
	device := newSCEPDevice(d.world, address)
	if reply := device.enroll(laptop, ""); reply.PKIStatus != wire.PENDING {
		t.Fatalf("manual request = %v", reply.PKIStatus)
	}
	admin := d.admin()
	body["authorization"] = "intune"
	body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
	connected := admin.must(200, "PUT", path, body)
	service.Register(connected["intuneCertificate"].(map[string]any)["pem"].(string))
	admin.must(204, "POST", path+"/requests/"+d.history(path)["id"].(string)+"/approve", nil)
	submit := d.lease(workerchan.SubmitCSR)
	if d.count("SELECT count(*) FROM scep_requests WHERE state='issuing' AND material IS NOT NULL") != 0 {
		t.Error("manual request kept its CSR for a report")
	}
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	if reply := device.enroll(laptop, ""); reply.PKIStatus != wire.SUCCESS || len(service.Reports()) != 0 {
		t.Fatalf("manual request after connecting Intune = %v, history %v", reply.PKIStatus, d.history(path))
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
	// Computers that are only in Entra ID: Intune manages the common name and the
	// profile has no list at all.
	read(device(365))
	managedBody := d.body("Managed laptops", "intune")
	managedBody["registrationCertificateId"] = body["registrationCertificateId"]
	managedBody["names"] = map[string]any{"intune": []string{"common_name"}}
	managedPath, _ := d.profile(managedBody)
	want := "CN={{AAD_Device_ID}},OU=" + strings.TrimPrefix(managedPath, scepProfiles+"/")
	if got := d.admin().must(200, "GET", managedPath+"/intune-script", nil); got["missing"] != nil || got["subject"] != want || !strings.Contains(got["script"].(string), "Subject = '"+want+"'") || !strings.Contains(got["script"].(string), "DnsName = ''") {
		t.Errorf("no list at all: %v", got)
	}
}

// Intune manages the common name of a profile at an AD CS CA. The request goes
// to the CA unchanged, so nothing may be submitted without the answer of Intune.
func TestSCEPADCSNamesManagedByIntune(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	service := intunedouble.Start(t, d.clk)
	d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
	enableSCEP(d.world)
	admin := d.admin()
	const device, second = "0f0e0d0c-1b1a-4998-8776-554433221100", "1f0e0d0c-1b1a-4998-8776-554433221100"
	for _, auth := range []string{"one_time", "manual"} {
		bad := d.body("Bad "+auth, auth)
		bad["names"] = map[string]any{"intune": []string{"common_name"}}
		if status, got := admin.do("POST", scepProfiles, bad, nil); status != http.StatusBadRequest || !strings.Contains(fmt.Sprint(got), "authorizes devices with Intune") {
			t.Fatalf("%s: %d %v", auth, status, got)
		}
	}
	body := d.body("Managed laptops", "intune")
	body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
	body["names"] = map[string]any{"intune": []string{"common_name"}}
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	profile := created["id"].(string)
	address := created["url"].(string)
	service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))
	subject := func(cn string, units ...string) pkix.Name {
		name := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cn}}}
		for _, unit := range units {
			name.ExtraNames = append(name.ExtraNames, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: unit})
		}
		return name
	}
	content := func(cn string) x509.CertificateRequest {
		return x509.CertificateRequest{Subject: subject(cn, profile)}
	}

	expect := func(challenge, cn string) {
		service.Expect(challenge, intunedouble.Names{Subject: []string{"CN=" + cn, "OU=" + profile}})
	}
	expect("first", device)
	laptop := newSCEPDevice(d.world, address)
	ask := func(from *scepDevice, kind wire.MessageType, key *rsa.PrivateKey, challenge, cn string, want wire.PKIStatus) *wire.PKIMessage {
		t.Helper()
		reply := from.ask(kind, key, challenge, content(cn))
		if reply.PKIStatus != want {
			t.Fatalf("%s: %v %v, %v\n%s", challenge, reply.PKIStatus, reply.FailInfo, d.history(path), d.jobs())
		}
		return reply
	}
	ask(newSCEPDevice(d.world, address), wire.PKCSReq, laptop.key, "first", "admin", wire.FAILURE)
	if got := d.history(path); got["cause"] != "intune:SubjectNameMismatch" {
		t.Fatalf("another name = %v", got)
	}
	ask(laptop, wire.PKCSReq, laptop.key, "first", device, wire.PENDING)
	submit := d.lease(workerchan.SubmitCSR)
	if limits := submit.Operation.Enrollment.Devices; !slices.Equal(limits.CommonNames, []string{device}) || !slices.Equal(limits.Subject, []string{"OU=" + profile}) || len(limits.DNSNames)+len(limits.DNSSuffixes) != 0 {
		t.Fatalf("limits of the agent = %+v", limits)
	}
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	first := ask(laptop, wire.PKCSReq, laptop.key, "first", device, wire.SUCCESS)
	if got := d.history(path); first.Certificate.Subject.CommonName != device || got["namesConfirmedByIntune"] != true {
		t.Fatalf("issued %v, %v", first.Certificate.Subject, got)
	}
	certificate := admin.must(200, "GET", "/api/v1/certificates/"+d.history(path)["certificateId"].(string), nil)
	if certificate["namesConfirmedByIntune"] != true {
		t.Errorf("inventory = %v", certificate)
	}

	// The renewal needs its own answer.
	d.clk.Advance(20 * 24 * time.Hour)
	laptop.cert = first.Certificate
	next := newRSAKey(t)
	before := d.submissions()
	ask(laptop, wire.RenewalReq, next, "first", second, wire.FAILURE)
	expect("again", device)
	ask(laptop, wire.RenewalReq, next, "again", device, wire.PENDING)
	d.poll()
	submit = d.lease(workerchan.SubmitCSR)
	d.wantSubmissions(before + 1)
	// The CA changes the name.
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
		c.RawSubject, c.Subject = nil, pkix.Name{CommonName: "admin"}
		return nil
	}))
	d.drive()
	if got := d.history(path); got["state"] == "issued" {
		t.Fatalf("another name from the CA = %v", got)
	}

	// The CA leaves out the ID of the profile, or writes it twice.
	for i, change := range []func(*x509.Certificate) any{
		func(c *x509.Certificate) any { c.RawSubject, c.Subject = nil, subject("unmarked"); return nil },
		func(c *x509.Certificate) any {
			c.RawSubject, c.Subject = nil, subject("unmarked", profile, profile)
			return nil
		},
	} {
		d.admin().must(204, "POST", path+"/resume", map[string]any{})
		challenge := fmt.Sprintf("unmarked %d", i)
		expect(challenge, "unmarked")
		one := newSCEPDevice(d.world, address)
		ask(one, wire.PKCSReq, one.key, challenge, "unmarked", wire.PENDING)
		submit = d.lease(workerchan.SubmitCSR)
		d.report(submit, d.sign(submit.Operation.Enrollment.CSR, change))
		d.drive()
		if got := d.history(path); got["state"] == "issued" || strings.Count(d.jobs(), "without the ID of the enrollment profile") == 0 {
			t.Fatalf("%s: %v\n%s", challenge, got, d.jobs())
		}
	}

	// The record of the answer is what an order and its certificate depend on.
	d.admin().must(204, "POST", path+"/resume", map[string]any{})
	expect("third", second)
	other := newSCEPDevice(d.world, address)
	ask(other, wire.PKCSReq, other.key, "third", second, wire.PENDING)
	d.exec(`UPDATE scep_requests SET material=json_remove(material,'$.intune') WHERE state='issuing'`)
	d.clk.Advance(5 * time.Second)
	adcsTick(d.world)
	if l := d.poll(); l.Operation.Kind == workerchan.SubmitCSR {
		t.Fatal("an order without the answer of Intune reached the CA")
	}
	expect("fourth", "fourth")
	last := newSCEPDevice(d.world, address)
	ask(last, wire.PKCSReq, last.key, "fourth", "fourth", wire.PENDING)
	body["names"], body["maxPerHour"] = map[string]any{"intune": []string{"common_name"}}, 50
	d.admin().must(200, "PUT", path, body)
	submit = d.lease(workerchan.SubmitCSR)
	d.exec(`UPDATE scep_requests SET material=json_remove(material,'$.intune') WHERE state='issuing'`)
	d.report(submit, d.sign(submit.Operation.Enrollment.CSR, nil))
	d.drive()
	ask(last, wire.PKCSReq, last.key, "fourth", "fourth", wire.FAILURE)
	if got := d.history(path); got["state"] != "refused" || got["cause"] != "adcs_profile_changed" || !strings.Contains(fmt.Sprint(got["message"]), "The profile was changed while the CA worked on this request") {
		t.Fatalf("a certificate for a request without an answer = %v\n%s", got, d.jobs())
	}
	if view := d.admin().must(200, "GET", path, nil); view["status"] != "active" || view["stopped"] != nil {
		t.Fatalf("profile stopped for missing confirmation = %v", view)
	}
}

// An unresolved order does not block editing the profile. When an administrator
// later enters its CA request ID, the certificate is withheld if the stored
// request no longer fits, and the profile stays active.
func TestSCEPADCSUnresolvedOrderWithheldAfterEdit(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	body := d.body("Laptops", "one_time")
	path, address := d.profile(body)
	const name = "laptop.lab.example.test"
	device := newSCEPDevice(d.world, address)
	secret := d.challenge(path, name)
	device.enroll(name, secret)
	submit := d.lease(workerchan.SubmitCSR)
	d.clk.Advance(workerchan.LeaseDuration + time.Second)
	adcsTick(d.world)
	d.clk.Advance(24 * time.Hour)
	adcsTick(d.world)
	job := d.newestJob()
	if job.State != engine.JobNeedsAttention {
		t.Fatalf("job = %+v", job)
	}
	body["names"] = map[string]any{"dns": []string{"*.other.example.test"}}
	d.admin().must(200, "PUT", path, body)
	issued := d.sign(submit.Operation.Enrollment.CSR, nil)
	d.admin().must(202, "POST", "/api/v1/jobs/"+job.ID+"/adcs-recovery", map[string]any{"decision": "read_back", "requestId": issued.RequestID})
	read := d.lease(workerchan.RetrieveRequest)
	d.report(read, issued)
	d.drive()
	if reply := device.enroll(name, secret); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("unresolved order after edit answers %v\n%s", reply.PKIStatus, d.jobs())
	}
	wantMsg := fmt.Sprintf("The profile was changed while the CA worked on this request. Revoke the certificate at the CA (request %d). The device can ask again.", issued.RequestID)
	if h := d.history(path); h["state"] != "refused" || h["cause"] != "adcs_profile_changed" || h["adcsRequestId"] != float64(issued.RequestID) || h["message"] != wantMsg {
		t.Fatalf("history = %v", h)
	}
	if view := d.admin().must(200, "GET", path, nil); view["stopped"] != nil {
		t.Fatalf("profile stopped = %v", view)
	}
}

// Paired case: the same edit (adding a common-name restriction while an order
// waits at AD CS) under lists alone vs managed common names, and narrowing a
// list-only DNS list. In every case where the stored CSR no longer fits, only
// that device is refused with its CA request number and the second device goes on.
func TestSCEPADCSProfileEditPairedCase(t *testing.T) {
	t.Parallel()
	subject := func(cn, unit string) pkix.Name {
		return pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cn},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: unit},
		}}
	}
	for _, tc := range []struct {
		name      string
		managed   bool
		edit      func(names map[string]any)
		wantState string
		secondCN  string
		secondDNS string
	}{
		{
			name:      "lists alone, add commonNames",
			managed:   false,
			edit:      func(n map[string]any) { n["commonNames"] = []string{"Device-*"} },
			wantState: "issued",
			secondCN:  "Device-two",
			secondDNS: "device-two.lab.example.test",
		},
		{
			name:      "managed common_name, add commonNames",
			managed:   true,
			edit:      func(n map[string]any) { n["commonNames"] = []string{"Device-*"} },
			wantState: "refused",
			secondCN:  "Device-two",
			secondDNS: "device-two.lab.example.test",
		},
		{
			name:      "lists alone, narrow DNS",
			managed:   false,
			edit:      func(n map[string]any) { n["dns"] = []string{"*.other.example.test"} },
			wantState: "refused",
			secondCN:  "pc.other.example.test",
			secondDNS: "pc.other.example.test",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := newDeviceCA(t, "lab")
			service := intunedouble.Start(t, d.clk)
			d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
			enableSCEP(d.world)
			admin := d.admin()
			body := d.body("Paired", "intune")
			body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
			names := map[string]any{"dns": []string{"*.lab.example.test"}, "subject": map[string]any{"OU": []string{"*"}}}
			if tc.managed {
				names["intune"] = []string{"common_name"}
			}
			body["names"] = names
			created := admin.must(201, "POST", scepProfiles, body)
			path := scepProfiles + "/" + created["id"].(string)
			profile := created["id"].(string)
			address := created["url"].(string)
			service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))

			req1 := x509.CertificateRequest{Subject: subject("laptop.lab.example.test", profile), DNSNames: []string{"laptop.lab.example.test"}}
			service.Expect("first", intunedouble.Names{Subject: []string{"CN=laptop.lab.example.test", "OU=" + profile}, SANs: []string{"DNS:laptop.lab.example.test"}})
			first := newSCEPDevice(d.world, address)
			if r := first.ask(wire.PKCSReq, first.key, "first", req1); r.PKIStatus != wire.PENDING {
				t.Fatalf("first enroll = %v %v", r.PKIStatus, d.history(path))
			}
			// namesConfirmedByIntune is only set on profiles with managed names.
			if got := d.history(path); (got["namesConfirmedByIntune"] == true) != tc.managed {
				t.Fatalf("pending namesConfirmedByIntune = %v, want %v", got["namesConfirmedByIntune"], tc.managed)
			}
			submit := d.lease(workerchan.SubmitCSR)
			d.report(submit, workerchan.EnrollmentResult{State: "pending", RequestID: 901})

			tc.edit(names)
			body["names"] = names
			admin.must(200, "PUT", path, body)

			d.clk.Advance(2 * time.Minute)
			read := d.lease(workerchan.RetrieveRequest)
			signed := d.sign(submit.Operation.Enrollment.CSR, nil)
			signed.RequestID = 901
			d.report(read, signed)
			d.drive()

			got := d.history(path)
			if got["state"] != tc.wantState {
				t.Fatalf("state = %v, want %s\n%s", got, tc.wantState, d.jobs())
			}
			if tc.wantState == "refused" {
				wantMsg := "The profile was changed while the CA worked on this request. Revoke the certificate at the CA (request 901). The device can ask again."
				if got["cause"] != "adcs_profile_changed" || got["adcsRequestId"] != 901.0 || got["message"] != wantMsg {
					t.Fatalf("refused history = %v", got)
				}
				cert := admin.must(200, "GET", "/api/v1/certificates/"+got["certificateId"].(string), nil)
				if adcsReq, _ := cert["adcsRequest"].(map[string]any); adcsReq["disposition"] != "adcs_profile_changed" || adcsReq["requestId"] != 901.0 {
					t.Fatalf("certificate adcsRequest = %v", adcsReq)
				}
				if r := first.ask(wire.PKCSReq, first.key, "first", req1); r.PKIStatus != wire.FAILURE {
					t.Fatalf("first device gets %v", r.PKIStatus)
				}
			} else {
				if r := first.ask(wire.PKCSReq, first.key, "first", req1); r.PKIStatus != wire.SUCCESS {
					t.Fatalf("first device gets %v", r.PKIStatus)
				}
			}
			if view := admin.must(200, "GET", path, nil); view["status"] != "active" || view["stopped"] != nil {
				t.Fatalf("profile = %v", view)
			}

			// A second device meeting the updated profile goes on without interruption.
			req2 := x509.CertificateRequest{Subject: subject(tc.secondCN, profile), DNSNames: []string{tc.secondDNS}}
			service.Expect("second", intunedouble.Names{Subject: []string{"CN=" + tc.secondCN, "OU=" + profile}, SANs: []string{"DNS:" + tc.secondDNS}})
			second := newSCEPDevice(d.world, address)
			if r := second.ask(wire.PKCSReq, second.key, "second", req2); r.PKIStatus != wire.PENDING {
				t.Fatalf("second device enroll = %v %v", r.PKIStatus, d.history(path))
			}
			submit2 := d.lease(workerchan.SubmitCSR)
			d.report(submit2, d.sign(submit2.Operation.Enrollment.CSR, nil))
			d.drive()
			if r := second.ask(wire.PKCSReq, second.key, "second", req2); r.PKIStatus != wire.SUCCESS {
				t.Fatalf("second device gets %v %v\n%s", r.PKIStatus, d.history(path), d.jobs())
			}
			secondHist := d.history(path)
			if (secondHist["namesConfirmedByIntune"] == true) != tc.managed {
				t.Fatalf("issued namesConfirmedByIntune = %v, want %v", secondHist["namesConfirmedByIntune"], tc.managed)
			}
			secondCert := admin.must(200, "GET", "/api/v1/certificates/"+secondHist["certificateId"].(string), nil)
			if (secondCert["namesConfirmedByIntune"] == true) != tc.managed {
				t.Fatalf("inventory namesConfirmedByIntune = %v, want %v", secondCert["namesConfirmedByIntune"], tc.managed)
			}
		})
	}
}

// Even if the profile was edited while AD CS worked on a request, a real CA or
// template fault still withholds the certificate as adcs_certificate and stops
// the profile (fail closed).
func TestSCEPADCSRealTemplateFaultStillStopsAfterEdit(t *testing.T) {
	t.Parallel()
	subject := func(cn string, units ...string) pkix.Name {
		name := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cn}}}
		for _, unit := range units {
			name.ExtraNames = append(name.ExtraNames, pkix.AttributeTypeAndValue{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: unit})
		}
		return name
	}
	for _, tc := range []struct {
		name    string
		allowOU bool
		tamper  func(*deviceCA, string, workerchan.Lease) workerchan.EnrollmentResult
	}{
		{
			name: "wrong EKU",
			tamper: func(d *deviceCA, _ string, l workerchan.Lease) workerchan.EnrollmentResult {
				res := d.sign(l.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
					c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
					return nil
				})
				res.RequestID = 910
				return res
			},
		},
		{
			name: "dropped profile OU",
			tamper: func(d *deviceCA, _ string, l workerchan.Lease) workerchan.EnrollmentResult {
				res := d.sign(l.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
					c.RawSubject, c.Subject = nil, subject("laptop.lab.example.test")
					return nil
				})
				res.RequestID = 910
				return res
			},
		},
		{
			name:    "dropped profile OU with OU wildcard listed",
			allowOU: true,
			tamper: func(d *deviceCA, _ string, l workerchan.Lease) workerchan.EnrollmentResult {
				res := d.sign(l.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
					c.RawSubject, c.Subject = nil, subject("laptop.lab.example.test")
					return nil
				})
				res.RequestID = 910
				return res
			},
		},
		{
			name:    "doubled profile OU with OU wildcard listed",
			allowOU: true,
			tamper: func(d *deviceCA, profile string, l workerchan.Lease) workerchan.EnrollmentResult {
				res := d.sign(l.Operation.Enrollment.CSR, func(c *x509.Certificate) any {
					c.RawSubject, c.Subject = nil, subject("laptop.lab.example.test", profile, profile)
					return nil
				})
				res.RequestID = 910
				return res
			},
		},
		{
			name: "untrusted chain",
			tamper: func(d *deviceCA, _ string, l workerchan.Lease) workerchan.EnrollmentResult {
				res := d.sign(l.Operation.Enrollment.CSR, nil)
				res.RequestID = 910
				res.Chain = nil // intermediate missing so leaf does not verify to root
				return res
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := newDeviceCA(t, "lab")
			service := intunedouble.Start(t, d.clk)
			d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
			enableSCEP(d.world)
			admin := d.admin()
			body := d.body("Faulty", "intune")
			body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
			names := map[string]any{"dns": []string{"*.lab.example.test"}, "intune": []string{"common_name"}}
			if tc.allowOU {
				names["subject"] = map[string]any{"OU": []string{"*"}}
			}
			body["names"] = names
			created := admin.must(201, "POST", scepProfiles, body)
			path := scepProfiles + "/" + created["id"].(string)
			profile := created["id"].(string)
			service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))

			req := x509.CertificateRequest{Subject: subject("laptop.lab.example.test", profile), DNSNames: []string{"laptop.lab.example.test"}}
			service.Expect("first", intunedouble.Names{Subject: []string{"CN=laptop.lab.example.test", "OU=" + profile}, SANs: []string{"DNS:laptop.lab.example.test"}})
			dev := newSCEPDevice(d.world, created["url"].(string))
			if r := dev.ask(wire.PKCSReq, dev.key, "first", req); r.PKIStatus != wire.PENDING {
				t.Fatalf("enroll = %v", r.PKIStatus)
			}
			submit := d.lease(workerchan.SubmitCSR)
			d.report(submit, workerchan.EnrollmentResult{State: "pending", RequestID: 910})

			// Switching off managed names while the order is open is refused.
			disable := map[string]any{"dns": []string{"*.lab.example.test"}}
			if tc.allowOU {
				disable["subject"] = map[string]any{"OU": []string{"*"}}
			}
			body["names"] = disable
			admin.must(400, "PUT", path, body)

			// Narrow commonNames (allowed) so the stored CSR no longer fits the profile.
			names["commonNames"] = []string{"Device-*"}
			body["names"] = names
			admin.must(200, "PUT", path, body)

			d.clk.Advance(2 * time.Minute)
			read := d.lease(workerchan.RetrieveRequest)
			bad := tc.tamper(d, profile, submit)
			bad.RequestID = 910
			d.report(read, bad)
			d.drive()

			if got := d.history(path); got["state"] != "refused" || got["cause"] != "adcs_certificate" {
				t.Fatalf("history = %v, want adcs_certificate\n%s", got, d.jobs())
			}
			if view := admin.must(200, "GET", path, nil); view["status"] != "stopped" || view["stopped"] == nil {
				t.Fatalf("profile did not stop: %v", view)
			}
			if r := dev.ask(wire.PKCSReq, dev.key, "first", req); r.PKIStatus != wire.FAILURE {
				t.Fatalf("repeated request delivered a certificate: %v", r.PKIStatus)
			}
			if d.versionCount() != 0 {
				t.Fatalf("%d versions stored", d.versionCount())
			}
		})
	}
}

// PUT matrix for managed-names immutability: with and without issued
// certificates, and through the tenant API.
func TestSCEPADCSManagedNamesPutMatrix(t *testing.T) {
	t.Parallel()
	for _, issued := range []bool{false, true} {
		label := "unused"
		if issued {
			label = "issued"
		}
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			d := newDeviceCA(t, "lab")
			service := intunedouble.Start(t, d.clk)
			d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
			enableSCEP(d.world)
			admin := d.admin()

			listedBody := d.body("List only", "intune")
			listedBody["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
			listedCreated := admin.must(201, "POST", scepProfiles, listedBody)
			listedPath := scepProfiles + "/" + listedCreated["id"].(string)

			managedBody := d.body("Managed", "intune")
			managedBody["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
			managedBody["names"] = map[string]any{"intune": []string{"common_name"}}
			managedCreated := admin.must(201, "POST", scepProfiles, managedBody)
			managedPath := scepProfiles + "/" + managedCreated["id"].(string)
			managedID := managedCreated["id"].(string)
			service.Register(listedCreated["intuneCertificate"].(map[string]any)["pem"].(string), managedCreated["intuneCertificate"].(map[string]any)["pem"].(string))

			if issued {
				service.Expect("m1", intunedouble.Names{Subject: []string{"CN=dev1", "OU=" + managedID}})
				dev := newSCEPDevice(d.world, managedCreated["url"].(string))
				req := x509.CertificateRequest{Subject: pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
					{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "dev1"},
					{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: managedID},
				}}}
				if r := dev.ask(wire.PKCSReq, dev.key, "m1", req); r.PKIStatus != wire.PENDING {
					t.Fatalf("enroll = %v", r.PKIStatus)
				}
				sub := d.lease(workerchan.SubmitCSR)
				d.report(sub, d.sign(sub.Operation.Enrollment.CSR, nil))
				d.drive()
				if r := dev.ask(wire.PKCSReq, dev.key, "m1", req); r.PKIStatus != wire.SUCCESS {
					t.Fatalf("collect = %v", r.PKIStatus)
				}
			}

			// List-only -> turn managed names ON: 400.
			on := cloneMap(listedBody)
			on["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "intune": []string{"common_name"}}
			if status, got := admin.do("PUT", listedPath, on, nil); status != http.StatusBadRequest || !strings.Contains(fmt.Sprint(got), "Create a new profile") {
				t.Fatalf("turn on: %d %v", status, got)
			}

			// Managed -> forbidden transitions: 400.
			for name, mutate := range map[string]func(map[string]any){
				"turn off":          func(b map[string]any) { b["names"] = map[string]any{"commonNames": []string{"*"}} },
				"other managed set": func(b map[string]any) { b["names"] = map[string]any{"intune": []string{"common_name", "subject"}} },
				"leave Intune": func(b map[string]any) {
					b["authorization"] = "one_time"
					delete(b, "intune")
					b["names"] = map[string]any{"commonNames": []string{"*"}}
				},
				"other tenant": func(b map[string]any) {
					b["intune"] = map[string]any{"tenantId": "99999999-2222-4333-8444-555555555555", "clientId": intunedouble.Client}
				},
			} {
				b := cloneMap(managedBody)
				mutate(b)
				if status, got := admin.do("PUT", managedPath, b, nil); status != http.StatusBadRequest || !strings.Contains(fmt.Sprint(got), "Create a new profile") {
					t.Errorf("%s: %d %v", name, status, got)
				}
			}

			// Allowed edits: unchanged, list edit, rename, turn off, same-tenant client change.
			for _, mutate := range []func(map[string]any){
				func(map[string]any) {},
				func(b map[string]any) {
					b["names"] = map[string]any{"commonNames": []string{"Device-*"}, "intune": []string{"common_name"}}
				},
				func(b map[string]any) { b["name"] = "Managed renamed" },
				func(b map[string]any) { b["enabled"] = false },
				func(b map[string]any) {
					b["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": "00000000-0000-4000-8000-000000000099"}
				},
			} {
				b := cloneMap(managedBody)
				mutate(b)
				admin.must(200, "PUT", managedPath, b)
				managedBody = b
			}
		})
	}
}

func TestSCEPADCSManagedNamesTenantPutMatrix(t *testing.T) {
	w, opt := cellWorld(t)
	w.cfg.PublicURL, opt.IntuneNamesForTests = "https://127.0.0.1:8443", true
	a, err := app.New(w.ctx, w.cfg, opt)
	cellOK(t, err)
	t.Cleanup(func() { cellOK(t, a.Close()) })
	s := &tenantSite{w, t, a}
	alpha := s.person("scep-admin", map[string]authz.Role{"alpha": authz.Admin}, "alpha")
	ca := alpha.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Tenant SCEP CA", "environment": "lab",
		"issuerUrl": "http://pki.example.test/t.crt", "crlUrl": "http://pki.example.test/t.crl"})["id"].(string)
	body := scepBody(ca, "Tenant managed", "intune")
	body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
	body["names"] = map[string]any{"intune": []string{"common_name"}}
	created := alpha.must(t, 201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)

	// Forbidden transitions via tenant API: 400.
	for name, mutate := range map[string]func(map[string]any){
		"turn off":          func(b map[string]any) { b["names"] = map[string]any{"commonNames": []string{"*"}} },
		"other managed set": func(b map[string]any) { b["names"] = map[string]any{"intune": []string{"common_name", "subject"}} },
		"leave Intune": func(b map[string]any) {
			b["authorization"] = "one_time"
			delete(b, "intune")
			b["names"] = map[string]any{"commonNames": []string{"*"}}
		},
		"other tenant": func(b map[string]any) {
			b["intune"] = map[string]any{"tenantId": "99999999-2222-4333-8444-555555555555", "clientId": intunedouble.Client}
		},
	} {
		b := cloneMap(body)
		mutate(b)
		if code, out := alpha.status(t, "PUT", path, b); code != http.StatusBadRequest || !strings.Contains(out, "Create a new profile") {
			t.Errorf("tenant %s: %d %s", name, code, out)
		}
	}
	// List-only -> turn managed names ON via tenant API: 400.
	listed := scepBody(ca, "Tenant listed", "intune")
	listed["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
	listedID := alpha.must(t, 201, "POST", scepProfiles, listed)["id"].(string)
	turnOn := cloneMap(listed)
	turnOn["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "intune": []string{"common_name"}}
	if code, out := alpha.status(t, "PUT", scepProfiles+"/"+listedID, turnOn); code != http.StatusBadRequest || !strings.Contains(out, "Create a new profile") {
		t.Errorf("tenant turn on: %d %s", code, out)
	}
	// Allowed unchanged + list + rename edit via tenant API: 200.
	alpha.must(t, 200, "PUT", path, body)
	ok := cloneMap(body)
	ok["name"] = "Tenant managed 2"
	ok["names"] = map[string]any{"commonNames": []string{"Device-*"}, "intune": []string{"common_name"}}
	alpha.must(t, 200, "PUT", path, ok)
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Restarting the server or retrying a parked job between a profile edit and the
// CA answer still refuses only the outdated request without stopping the profile.
// An unsent request is refused before anything reaches the CA.
func TestSCEPADCSProfileEditRetryAndRestart(t *testing.T) {
	t.Parallel()
	subject := func(cn, unit string) pkix.Name {
		return pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cn},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: unit},
		}}
	}
	for _, mode := range []string{"restart", "crash_before_outcome", "retry", "unsent"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			d := newDeviceCA(t, "lab")
			service := intunedouble.Start(t, d.clk)
			d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
			enableSCEP(d.world)
			admin := d.admin()
			body := d.body("Recovery", "intune")
			body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
			body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "intune": []string{"common_name"}}
			created := admin.must(201, "POST", scepProfiles, body)
			path := scepProfiles + "/" + created["id"].(string)
			profile := created["id"].(string)
			address := created["url"].(string)
			service.Register(created["intuneCertificate"].(map[string]any)["pem"].(string))

			req1 := x509.CertificateRequest{Subject: subject("laptop.lab.example.test", profile), DNSNames: []string{"laptop.lab.example.test"}}
			service.Expect("first", intunedouble.Names{Subject: []string{"CN=laptop.lab.example.test", "OU=" + profile}, SANs: []string{"DNS:laptop.lab.example.test"}})
			first := newSCEPDevice(d.world, address)
			if r := first.ask(wire.PKCSReq, first.key, "first", req1); r.PKIStatus != wire.PENDING {
				t.Fatalf("enroll = %v", r.PKIStatus)
			}

			if mode == "unsent" {
				// Edit before any agent takes the request; nothing reaches the CA.
				body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "commonNames": []string{"Device-*"}, "intune": []string{"common_name"}}
				d.admin().must(200, "PUT", path, body)
				d.drive()
				if got := d.history(path); got["state"] != "refused" || got["cause"] != "adcs_not_sent" {
					t.Fatalf("history = %v", got)
				}
				if r := first.ask(wire.PKCSReq, first.key, "first", req1); r.PKIStatus != wire.FAILURE {
					t.Fatalf("unsent request answers %v\n%s", r.PKIStatus, d.jobs())
				}
				d.wantSubmissions(0)
				if view := d.admin().must(200, "GET", path, nil); view["status"] != "active" || view["stopped"] != nil {
					t.Fatalf("profile = %v", view)
				}
				return
			}

			submit := d.lease(workerchan.SubmitCSR)
			d.report(submit, workerchan.EnrollmentResult{State: "pending", RequestID: 920})
			if mode == "retry" {
				// Let the pending request time out and park before the edit.
				d.clk.Advance(25 * time.Hour)
				adcsTick(d.world)
				if job := d.newestJob(); job.State != engine.JobNeedsAttention {
					t.Fatalf("expected parked job, got %+v", job)
				}
			}

			body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "commonNames": []string{"Device-*"}, "intune": []string{"common_name"}}
			d.admin().must(200, "PUT", path, body)

			switch mode {
			case "restart":
				d.restart()
				d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
				enableSCEP(d.world)
				d.at(first)
				address = first.url
				d.clk.Advance(2 * time.Minute)
				read := d.lease(workerchan.RetrieveRequest)
				signed := d.sign(submit.Operation.Enrollment.CSR, nil)
				signed.RequestID = 920
				d.report(read, signed)
				d.drive()
			case "crash_before_outcome":
				d.clk.Advance(2 * time.Minute)
				read := d.lease(workerchan.RetrieveRequest)
				signed := d.sign(submit.Operation.Enrollment.CSR, nil)
				signed.RequestID = 920
				adcsReport(d.world, d.peer, read, signed)
				d.app.Engine.Crash = func(_, step string, at engine.CrashPoint) bool {
					return step == "enroll_csr" && at == engine.BeforeOutcome
				}
				d.clk.Advance(5 * time.Second)
				if _, err := d.app.Engine.Tick(d.ctx); err == nil {
					t.Fatal("expected crash before outcome")
				}
				d.restart()
				d.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: d.clk, Test: service.Network()}
				enableSCEP(d.world)
				d.at(first)
				address = first.url
				d.ticks()
				if err := d.app.Service.SCEP.Sweep(d.ctx); err != nil {
					t.Fatal(err)
				}
			case "retry":
				d.admin().must(202, "POST", "/api/v1/jobs/"+d.newestJob().ID+"/retry", nil)
				read := d.lease(workerchan.RetrieveRequest)
				signed := d.sign(submit.Operation.Enrollment.CSR, nil)
				signed.RequestID = 920
				d.report(read, signed)
				d.drive()
			}

			wantMsg := "The profile was changed while the CA worked on this request. Revoke the certificate at the CA (request 920). The device can ask again."
			if got := d.history(path); got["state"] != "refused" || got["cause"] != "adcs_profile_changed" || got["adcsRequestId"] != 920.0 || got["message"] != wantMsg {
				t.Fatalf("history = %v\n%s", got, d.jobs())
			}
			if view := d.admin().must(200, "GET", path, nil); view["status"] != "active" || view["stopped"] != nil {
				t.Fatalf("profile = %v", view)
			}
			// A second device still enrolls after recovery.
			req2 := x509.CertificateRequest{Subject: subject("Device-two", profile), DNSNames: []string{"device-two.lab.example.test"}}
			service.Expect("second", intunedouble.Names{Subject: []string{"CN=Device-two", "OU=" + profile}, SANs: []string{"DNS:device-two.lab.example.test"}})
			second := newSCEPDevice(d.world, address)
			if r := second.ask(wire.PKCSReq, second.key, "second", req2); r.PKIStatus != wire.PENDING {
				t.Fatalf("second enroll = %v %v", r.PKIStatus, d.history(path))
			}
			submit2 := d.lease(workerchan.SubmitCSR)
			d.report(submit2, d.sign(submit2.Operation.Enrollment.CSR, nil))
			d.drive()
			if r := second.ask(wire.PKCSReq, second.key, "second", req2); r.PKIStatus != wire.SUCCESS {
				t.Fatalf("second device gets %v\n%s", r.PKIStatus, d.jobs())
			}
		})
	}
}

// The outcome rule works with 1.1.50 agents without any agent change: an edited
// profile refuses only the outdated retrieved certificate, lets a second device
// enroll, and refuses a Windows request waiting on 1.1.50 before submission.
func TestSCEPADCSProfileEditWith1150Agent(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	d.release = "1.1.50"
	d.poll()
	body := d.body("Agents 1.1.50", "one_time")
	path, address := d.profile(body)
	admin := d.admin()

	const firstName = "laptop.lab.example.test"
	first := newSCEPDevice(d.world, address)
	secret1 := d.challenge(path, firstName)
	if r := first.enroll(firstName, secret1); r.PKIStatus != wire.PENDING {
		t.Fatalf("first enroll = %v", r.PKIStatus)
	}
	submit := d.lease(workerchan.SubmitCSR)
	d.report(submit, workerchan.EnrollmentResult{State: "pending", RequestID: 930})

	// A Windows request with ValidityPeriod waits unsent while the agent is 1.1.50.
	win := newSCEPDevice(d.world, address)
	win.change = func(der []byte) []byte { return withValidityPeriod(t, der, win.key) }
	const winName = "win.lab.example.test"
	winSecret := d.challenge(path, winName)
	if r := win.enroll(winName, winSecret); r.PKIStatus != wire.PENDING {
		t.Fatalf("windows enroll = %v", r.PKIStatus)
	}
	d.clk.Advance(5 * time.Second)
	adcsTick(d.world)

	// Narrow DNS so both requests no longer fit the profile.
	body["names"] = map[string]any{"dns": []string{"*.other.example.test"}}
	admin.must(200, "PUT", path, body)

	// The 1.1.50 agent retrieves request 930; only that certificate is withheld.
	d.clk.Advance(2 * time.Minute)
	read := d.lease(workerchan.RetrieveRequest)
	signed := d.sign(submit.Operation.Enrollment.CSR, nil)
	signed.RequestID = 930
	d.report(read, signed)
	d.drive()

	if r := first.enroll(firstName, secret1); r.PKIStatus != wire.FAILURE {
		t.Fatalf("first device gets %v", r.PKIStatus)
	}
	if r := win.enroll(winName, winSecret); r.PKIStatus != wire.FAILURE {
		t.Fatalf("unsent windows device gets %v", r.PKIStatus)
	}
	d.wantSubmissions(1) // the unsent Windows request never reached the CA
	history := scepHistory(admin, path)
	var sawChanged, sawNotSent bool
	for _, h := range history {
		if h["cause"] == "adcs_profile_changed" && h["adcsRequestId"] == 930.0 {
			sawChanged = true
		}
		if h["cause"] == "adcs_not_sent" {
			sawNotSent = true
		}
	}
	if !sawChanged || !sawNotSent {
		t.Fatalf("history = %v", history)
	}
	if view := admin.must(200, "GET", path, nil); view["status"] != "active" || view["stopped"] != nil {
		t.Fatalf("profile = %v", view)
	}

	// Second device matching the updated list enrolls cleanly through the 1.1.50 agent.
	const secondName = "pc.other.example.test"
	second := newSCEPDevice(d.world, address)
	secret2 := d.challenge(path, secondName)
	if r := second.enroll(secondName, secret2); r.PKIStatus != wire.PENDING {
		t.Fatalf("second enroll = %v", r.PKIStatus)
	}
	submit2 := d.lease(workerchan.SubmitCSR)
	d.report(submit2, d.sign(submit2.Operation.Enrollment.CSR, nil))
	d.drive()
	if r := second.enroll(secondName, secret2); r.PKIStatus != wire.SUCCESS {
		t.Fatalf("second device gets %v\n%s", r.PKIStatus, d.jobs())
	}
}
