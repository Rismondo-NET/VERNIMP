package e2e_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/intunedouble"
)

func TestSCEPThroughIntune(t *testing.T) { exerciseSCEPIntune(t) }

func exerciseSCEPIntune(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	service := intunedouble.Start(t, w.clk)
	w.app.Service.Intune = &intune.Client{Guard: &netguard.Guard{}, Clock: w.clk, Test: service.Network()}
	enableSCEP(w)
	admin, viewer := w.admin(), w.user("viewer")
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "SCEP Lab CA", "environment": "lab",
		"issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
	body := scepBody(ca, "Managed laptops", "intune")
	for _, ids := range []map[string]any{{"tenantId": "common", "clientId": intunedouble.Client}, {"tenantId": intunedouble.Tenant, "clientId": ""}} {
		body["intune"] = ids
		admin.must(400, "POST", scepProfiles, body)
	}
	delete(body, "intune")
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	certificate := created["intuneCertificate"].(map[string]any)
	if created["status"] != "connect_needed" {
		t.Fatalf("status without IDs = %v", created["status"])
	}
	admin.must(409, "POST", path+"/intune-check", nil)
	viewer.must(403, "GET", path+"/intune-script", nil)
	w.user("operator").must(403, "GET", path+"/intune-script", nil)
	if out := admin.must(200, "GET", path+"/intune-script", nil); out["appName"] != "VERNIMP Managed laptops" || !strings.Contains(out["script"].(string), created["id"].(string)) {
		t.Fatalf("script = %v", out)
	}
	body["intune"] = map[string]any{"tenantId": strings.ToUpper(intunedouble.Tenant), "clientId": intunedouble.Client}
	viewer.must(403, "PUT", path+"/intune-connection", body["intune"])
	if connected := admin.must(200, "PUT", path+"/intune-connection", body["intune"]); connected["status"] != "active" {
		t.Fatalf("status after the first connection = %v", connected["status"])
	}
	admin.must(200, "PUT", path+"/intune-connection", body["intune"]) // the script may be run again
	admin.must(409, "PUT", path+"/intune-connection", map[string]any{"tenantId": intunedouble.Tenant, "clientId": "00000000-0000-4000-8000-000000000009"})
	viewer.must(403, "PUT", path, body)
	if connected := admin.must(200, "PUT", path, body); connected["status"] != "active" {
		t.Fatalf("status with IDs = %v", connected["status"])
	}

	viewer.must(403, "POST", path+"/intune-check", nil)
	viewer.must(403, "POST", path+"/intune-certificate", nil)
	if out := admin.must(200, "POST", path+"/intune-check", nil); out["ok"] != false || !strings.Contains(out["message"].(string), "Upload the current certificate") {
		t.Fatalf("check before the upload = %v", out)
	}
	service.Register(certificate["pem"].(string))
	if out := admin.must(200, "POST", path+"/intune-check", nil); out["ok"] != true {
		t.Fatalf("check = %v", out)
	}

	// What Intune's own profiles can request is for administrators only.
	service.Configurations("", []any{map[string]any{"@odata.type": "#microsoft.graph.windows81SCEPCertificateProfile", "displayName": "Secret project laptops", "subjectNameFormat": "custom",
		"subjectNameFormatString": "CN={{DeviceName}}", "certificateStore": "machine", "scepServerUrls": []string{created["url"].(string)}}})
	for _, other := range []*client{viewer, w.user("operator")} {
		if out := other.must(403, "POST", path+"/intune-profiles", nil); strings.Contains(fmt.Sprint(out), "Secret project") {
			t.Fatalf("answer = %v", out)
		}
		other.must(403, "GET", path+"/intune-script?for=reading", nil)
	}
	if service.Calls("deviceConfigurations") != 0 {
		t.Fatal("a refused person made the server ask Microsoft")
	}
	out := admin.must(200, "POST", path+"/intune-profiles", nil)
	if found := out["profiles"].([]any); out["state"] != "read" || len(found) != 1 || found[0].(map[string]any)["class"] != "open" || found[0].(map[string]any)["here"] != true ||
		out["connection"].(map[string]any)["clientId"] != intunedouble.Client {
		t.Fatalf("profiles = %v", out)
	}
	// The console compares both to see whether a proposal is out of date.
	if names := admin.must(200, "GET", path, nil)["names"]; names == nil || fmt.Sprint(out["comparedNames"]) != fmt.Sprint(names) {
		t.Fatalf("compared with %v, the profile has %v", out["comparedNames"], names)
	}
	admin.must(400, "GET", path+"/intune-script?for=other", nil)
	if out := admin.must(200, "GET", path+"/intune-script?for=reading", nil); !strings.Contains(out["script"].(string), "ReadProfiles = $true") || out["scepProfile"] != nil || out["connection"].(map[string]any)["certificateSha256"] != certificate["sha256"] {
		t.Fatalf("script = %v", out)
	}

	service.Issue("intune-challenge", "laptop.lab.example.test")
	device := newSCEPDevice(w, created["url"].(string))
	if reply := device.enroll("laptop.lab.example.test", "invented"); reply.PKIStatus != wire.FAILURE {
		t.Fatalf("an invented challenge answers %v", reply.PKIStatus)
	}
	service.Fail("successNotification", http.StatusServiceUnavailable)
	if reply := device.enroll("laptop.lab.example.test", "intune-challenge"); reply.PKIStatus != wire.PENDING {
		t.Fatalf("without the report the device gets %v", reply.PKIStatus)
	}
	service.Fail("successNotification", 0)
	if err := w.app.Service.SCEP.Sweep(w.ctx); err != nil {
		t.Fatal(err)
	}
	if reply := device.enroll("laptop.lab.example.test", "intune-challenge"); reply.PKIStatus != wire.SUCCESS || len(service.Reports()) != 1 {
		t.Fatalf("after the report the device gets %v", reply.PKIStatus)
	}
	history := scepHistory(viewer, path)
	if len(history) != 2 || history[0]["report"] != "sent" || history[1]["cause"] != "intune:ChallengeDecryptionError" {
		t.Fatalf("history = %v", history)
	}
	// Neither the history nor the audit log repeats a challenge or a private detail.
	rows, err := w.app.DB.SQL().QueryContext(w.ctx, "SELECT COALESCE(detail,'') FROM audit_log")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	text := fmt.Sprint(history)
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			t.Fatal(err)
		}
		text += detail
	}
	for _, secret := range []string{"intune-challenge", "invented", "private detail", "token-for-", "Secret project"} {
		if strings.Contains(text, secret) {
			t.Errorf("%q is recorded", secret)
		}
	}
	replaced := admin.must(200, "POST", path+"/intune-certificate", nil)["intuneCertificate"].(map[string]any)
	if replaced["replacing"] != true || replaced["sha256"] == certificate["sha256"] {
		t.Fatalf("replaced certificate = %v", replaced)
	}
	exerciseSCEPWithoutList(w, admin, viewer, service)
	return w
}

// A device identity profile without a list says step by step what is missing.
func exerciseSCEPWithoutList(w *world, admin, viewer *client, service *intunedouble.Double) {
	w.t.Helper()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "Device CA", "environment": "lab", "ekuTemplate": "tls_client"}))
	made := admin.must(201, "POST", scepProfiles, map[string]any{"name": "Device sign-in", "kind": "device_identity", "caId": ca, "authorization": "intune", "names": map[string]any{},
		"intune": map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}})
	path := scepProfiles + "/" + made["id"].(string)
	state := func(out map[string]any, want string) {
		w.t.Helper()
		if got := out["deviceEnrollment"].(map[string]any); got["state"] != want {
			w.t.Fatalf("enrollment = %v, want %s", got, want)
		}
	}
	state(made, "unread")
	service.Register(made["intuneCertificate"].(map[string]any)["pem"].(string))
	service.Configurations("")
	subject := func() string { return admin.must(200, "GET", path+"/intune-script", nil)["subject"].(string) }
	old := subject()
	state(admin.must(200, "POST", path+"/intune-mark", nil), "missing")
	if subject() == old || !strings.HasSuffix(old, "-{{AAD_Device_ID}}") {
		w.t.Fatal("the mark stayed")
	}
	marked := map[string]any{"@odata.type": "#microsoft.graph.windows81SCEPCertificateProfile", "id": "own", "displayName": "Private laptops", "version": 1, "lastModifiedDateTime": "2026-12-01T08:00:00Z",
		"certificateStore": "machine", "subjectNameFormat": "custom", "subjectNameFormatString": subject(), "subjectAlternativeNameType": "none", "customSubjectAlternativeNames": []any{}}
	service.Configurations("", []any{marked})
	service.Assign("own", "00000000-0000-4000-8000-0000000000f1")
	admin.must(200, "POST", path+"/intune-check", nil)
	state(admin.must(200, "GET", path, nil), "on")
	service.Assign("own", "00000000-0000-4000-8000-0000000000f2")
	admin.must(200, "POST", path+"/intune-check", nil)
	state(admin.must(200, "GET", path, nil), "confirm")
	if seen := viewer.must(200, "GET", path, nil); strings.Contains(fmt.Sprint(seen), "Private laptops") {
		w.t.Fatal("a viewer reads what Intune calls its profiles")
	}
	asked := func() map[string]any {
		return map[string]any{"revision": admin.must(200, "GET", path, nil)["deviceEnrollment"].(map[string]any)["assignmentsRevision"]}
	}
	before := asked()
	service.Assign("own", "00000000-0000-4000-8000-0000000000f3")
	admin.must(409, "POST", path+"/intune-assignments", before)
	state(admin.must(200, "GET", path, nil), "confirm")
	admin.must(409, "POST", path+"/intune-assignments", before)
	admin.must(400, "POST", path+"/intune-assignments", nil)
	state(admin.must(200, "POST", path+"/intune-assignments", asked()), "on")
	if strings.Contains(fmt.Sprint(admin.must(200, "GET", path, nil)), strings.TrimSuffix(strings.TrimPrefix(subject(), "CN="), "-{{AAD_Device_ID}}")) {
		w.t.Fatal("the profile has the mark")
	}
}

// A server wired like a release says that it leaves no names to Intune and
// refuses such a profile. One with a list works.
func TestSCEPAReleaseLeavesNoNamesToIntune(t *testing.T) {
	w := newWorldWith(t, worldOptions{asReleased: true})
	enableSCEP(w)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "SCEP Lab CA", "environment": "lab",
		"issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
	if out := admin.must(200, "GET", scepProfiles, nil); out["intuneNames"] != false {
		t.Fatalf("answer = %v", out)
	}
	body := scepBody(ca, "Laptops", "intune")
	body["names"] = map[string]any{"commonNames": []string{"Device-*"}, "intune": []string{"common_name"}}
	if out := admin.must(400, "POST", scepProfiles, body); !strings.Contains(fmt.Sprint(out), "this release cannot leave names to Intune") {
		t.Fatalf("answer = %v", out)
	}
	if out := admin.must(200, "GET", scepProfiles, nil); len(out["profiles"].([]any)) != 0 {
		t.Fatalf("answer = %v", out)
	}
	body["names"] = map[string]any{"commonNames": []string{"Device-*"}}
	admin.must(201, "POST", scepProfiles, body)
}

// What nobody can change about a profile with names managed by Intune does not
// keep it on when its CA becomes stricter.
func TestSCEPManagedNamesProfileIsTurnedOffUnderAStricterCA(t *testing.T) {
	w := newWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	enableSCEP(w)
	admin := w.admin()
	ca := id(w, admin.must(201, "POST", issuingCAsPath, map[string]any{"name": "SCEP Lab CA", "environment": "lab",
		"issuerUrl": "http://pki.example.test/scep.crt", "crlUrl": "http://pki.example.test/scep.crl"}))
	body := scepBody(ca, "Managed laptops", "intune")
	body["names"] = map[string]any{"dns": []string{"*.lab.example.test"}, "intune": []string{"common_name"}}
	body["intune"] = map[string]any{"tenantId": intunedouble.Tenant, "clientId": intunedouble.Client}
	created := admin.must(201, "POST", scepProfiles, body)
	path := scepProfiles + "/" + created["id"].(string)
	w.changePolicy(admin, ca, map[string]any{"allowedNamePatterns": []string{"*.lab.example.test"}})
	settings := map[string]any{"enabled": false}
	for _, key := range []string{"name", "protocol", "caId", "authorization", "names", "keyTypes", "keyUsages", "extendedKeyUsages", "validityDays", "allowRenewal", "renewalDays", "maxPerHour", "allowHttp", "intune"} {
		settings[key] = created[key]
	}
	if off := admin.must(200, "PUT", path, settings); off["enabled"] != false {
		t.Fatalf("profile = %v", off)
	}
	resp, err := w.srv.Client().Get(created["url"].(string) + "?operation=GetCACert")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("a profile that is turned off answers %d", resp.StatusCode)
	}
	settings["enabled"] = true
	admin.must(400, "PUT", path, settings)
}
