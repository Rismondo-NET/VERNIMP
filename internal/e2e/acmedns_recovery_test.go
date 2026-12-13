package e2e_test

import (
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmednsdouble"
)

// The saved plan retains an acme-dns delegation after credential rejection.
func TestRejectedAcmeDNSRetryKeepsPlanAndCredentialCause(t *testing.T) {
	a := adWorldWith(t, true, func(acmednsdouble.Account) string { return "not-the-password-" + randomSecret(t) })
	a.mustCert("acme-dns cert", []string{adZone}, a.profile)
	a.admin().must(202, "POST", "/api/v1/certificates/"+a.certID+"/issue", nil)
	a.drive()
	a.expect(a.dnsProfile(a.profile), "status", "credential_rejected")
	a.expectCause(a.job(a.lastJob())["cause"], "credential_rejected", "error")
	posted, caCalls := len(a.d.Posted()), a.ca.Requests("")
	plan := a.admin().must(200, "GET", "/api/v1/certificates/"+a.certID+"/dns-plan", nil)
	domains := objects(plan["domains"])
	if len(domains) != 1 || domains[0]["profileId"] != a.profile || domains[0]["record"] != a.acc.FullDomain ||
		domains[0]["viaCname"] != true || domains[0]["profileStatus"] != "credential_rejected" {
		t.Errorf("plan lost the rejected profile or its delegation: %v", plan)
	}
	a.admin().must(202, "POST", "/api/v1/jobs/"+a.lastJob()+"/retry", nil)
	a.drive()
	j := a.job(a.lastJob())
	a.expectCause(j["cause"], "credential_rejected", "error")
	if len(a.d.Posted()) != posted || a.ca.Requests("") != caCalls {
		t.Fatal("the plan or retry contacted the ACME or acme-dns API")
	}
}
