package e2e_test

import (
	"crypto/x509"
	"testing"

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
