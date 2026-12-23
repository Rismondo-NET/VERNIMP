package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/cloudflaredouble"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

// orderCause is the cause that the certificate page and the job page show.
func (w *world) orderCause(code string) (summary string, evidence map[string]any) {
	w.t.Helper()
	page := w.get("/api/v1/certificates/" + w.certID + "?include=destinations")["latestIssueJob"].(map[string]any)["cause"]
	job := w.job(w.lastJob())["cause"].(map[string]any)
	evidence = w.expectCause(page, code, "error")
	if page.(map[string]any)["summary"] != job["summary"] {
		w.t.Errorf("the certificate says %v and the job %v", page, job)
	}
	return job["summary"].(string), evidence
}

func TestStoppedOrderNamesTheDNSProviderAndItsReplacedCredential(t *testing.T) {
	w, p := cloudflareWorld(t)
	name := w.dnsProfile(p)["name"].(string)
	w.cf.SetFaults(cloudflaredouble.Faults{Status: 401})
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	stopped, ev := w.orderCause("credential_rejected")
	if stopped != "DNS provider "+name+" rejected the stored credential." || ev["dnsProfileId"] != p || ev["credentialReplaced"] != nil {
		t.Fatalf("%s %v", stopped, ev)
	}
	// Another wrong credential was replaced too, but the retry fails again and says so.
	w.clk.Advance(time.Minute)
	replace := func() {
		t.Helper()
		w.admin().must(204, "PUT", "/api/v1/dns-profiles/"+p+"/credential", map[string]any{"credential": map[string]any{"api_token": cloudflaredouble.Token}})
	}
	replace()
	repaired, ev := w.orderCause("credential_rejected")
	if ev["credentialReplaced"] != true || !strings.Contains(repaired, name) || !strings.Contains(repaired, "replaced after this order stopped") {
		t.Fatalf("%s %v", repaired, ev)
	}
	w.clk.Advance(time.Minute)
	w.admin().must(202, "POST", "/api/v1/jobs/"+w.lastJob()+"/retry", nil)
	w.drive()
	if again, ev := w.orderCause("credential_rejected"); again != stopped || ev["credentialReplaced"] != nil {
		t.Fatalf("a credential that was refused again is not called replaced: %s %v", again, ev)
	}
	w.cf.SetFaults(cloudflaredouble.Faults{})
	w.clk.Advance(time.Minute)
	replace()
	w.admin().must(202, "POST", "/api/v1/jobs/"+w.lastJob()+"/retry", nil)
	w.drive()
	if w.versionCount() != 1 {
		t.Fatalf("no certificate after the repair\n%s", w.jobs())
	}
}

func TestStoppedOrderNamesWhoDidNotAnswer(t *testing.T) {
	w, p := cloudflareWorld(t)
	dns := w.dnsProfile(p)["name"].(string)
	w.cf.SetFaults(cloudflaredouble.Faults{Status: 503})
	w.admin().must(202, "POST", "/api/v1/certificates/"+w.certID+"/issue", nil)
	w.drive()
	summary, ev := w.orderCause(w.job(w.lastJob())["cause"].(map[string]any)["code"].(string))
	if !strings.Contains(summary, dns) || ev["dnsProfileId"] != p || ev["caProfileId"] != nil {
		t.Errorf("the DNS provider is not named: %s %v", summary, ev)
	}

	ca := newWorld(t)
	ca.configure(options{})
	ca.ca.Inject(pebbletest.Fault{Path: pebbletest.PathNewOrder, Status: 503, Times: 1000})
	ca.issue()
	ca.drive()
	summary, ev = ca.orderCause("device_unreachable")
	if !strings.HasPrefix(summary, "Certificate authority "+ca.caProfile(ca.caID)["name"].(string)+" (") || ev["caProfileId"] != ca.caID || ev["dnsProfileId"] != nil {
		t.Errorf("the certificate authority is not named: %s %v", summary, ev)
	}
}
