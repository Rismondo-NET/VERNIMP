package e2e_test

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	legoacme "github.com/go-acme/lego/v4/acme"
	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func caProfile(caID string) string { return "/api/v1/ca-profiles/" + caID }

func (w *world) labRoot(c *client, name string) string {
	w.t.Helper()
	return id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": name, "environment": "lab"}))
}

// holding wants exactly these items in the way of a retirement, by name, and a
// refused retirement that names them and changes nothing.
func (w *world) holding(c *client, caID string, want ...string) map[string]any {
	w.t.Helper()
	out := c.must(200, "GET", caProfile(caID)+"/retirement", nil)
	issuing := out["issuing"].(map[string]any)
	var got []string
	for _, h := range objects(issuing["holds"]) {
		name, _ := h["name"].(string)
		got = append(got, strings.TrimSpace(h["need"].(string)+" "+name))
	}
	if !slices.Equal(got, want) || out["ready"] != (len(want) == 0) {
		w.t.Fatalf("holds %q, want %q in %v", got, want, out)
	}
	if len(want) != 0 {
		msg := c.must(409, "POST", caProfile(caID)+"/retire", map[string]any{"confirmName": out["name"]})["error"].(string)
		for _, item := range want {
			if need, name, _ := strings.Cut(item, " "); need != "approval" && need != "job" && !strings.Contains(msg, strings.TrimSuffix(name, ".")) {
				w.t.Fatalf("%q does not name %s", msg, item)
			}
		}
		if w.count(`SELECT count(*) FROM ca_profiles WHERE id=? AND retired_ms IS NOT NULL`, caID)+
			w.count(`SELECT count(*) FROM audit_log WHERE action='ca_profile.retired' AND object_id=?`, caID) != 0 ||
			w.count(`SELECT count(*) FROM issuing_ca_generations WHERE ca_profile_id=? AND active=1`, caID) != 1 {
			w.t.Fatal("a refused retirement changed the CA")
		}
	}
	return issuing
}

// ownKey has the CA sign a request whose key VERNIMP never sees.
func (w *world) ownKey(c *client, caID, host string) string {
	w.t.Helper()
	request := c.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(w.t, host), "validityDays": 30})
	c.must(200, "POST", "/api/v1/csr-requests/"+request["certificateId"].(string)+"/sign", nil)
	return request["certificateId"].(string)
}

func (w *world) enableEnrollment() {
	protocol := acmeserver.New(w.app.Service.IssuingCA, w.app.Engine, acmeserver.Options{Origin: w.srv.URL,
		Validate: func(context.Context, acmeserver.Profile, acmeserver.Proof) error { return nil }})
	w.app.API.Enrollment, w.app.Service.Enrollment = protocol, protocol
}

// published fetches what other computers fetch, without a session.
func (w *world) published(name string, status int) []byte {
	w.t.Helper()
	resp, err := w.srv.Client().Get(w.srv.URL + "/pki/" + name)
	backupOK(w.t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	backupOK(w.t, err)
	if resp.StatusCode != status {
		w.t.Fatalf("%s answers %d, want %d", name, resp.StatusCode, status)
	}
	return data
}

// A production CA is retired with an approval that names it. It signs nothing
// more, and everything that its valid certificates need goes on until its own
// certificate ends.
func TestIssuingCAIsRetired(t *testing.T) {
	w := newWorld(t)
	w.enableEnrollment()
	c := w.admin()
	caID := id(w, c.must(201, "POST", issuingCAsPath, map[string]any{"name": "Example Servers CA", "environment": "production", "caValidityDays": 200, "leafValidityDays": 30}))
	path := issuingCAsPath + "/" + caID
	if msg := c.must(409, "GET", caProfile(caID)+"/retirement", nil)["error"].(string); !strings.Contains(msg, "Discard it instead") {
		t.Fatal(msg)
	}
	input, _ := approveRootActivation(w, c, caID, map[string]any{})
	c.must(200, "POST", path+"/activate", input)
	pending := c.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, "door.example.test"), "validityDays": 30})
	device := pending["certificateId"].(string)
	// A request that nobody signed yet is named, but holds nothing.
	unsigned := func() []map[string]any { return objects(w.holding(c, caID)["unsignedRequests"]) }
	if drafts := unsigned(); len(drafts) != 1 || drafts[0]["id"] != device || drafts[0]["name"] == "" {
		t.Fatalf("unsigned requests: %v", drafts)
	}
	w.approve(c, map[string]any{"kind": "single_use", "action": "issue", "objects": []map[string]any{{"type": "certificate", "id": device}}})
	c.must(200, "POST", "/api/v1/csr-requests/"+device+"/sign", nil)
	v, err := store.LatestVersion(w.ctx, w.app.DB.SQL(), device)
	backupOK(t, err)
	g, _, _ := issuingGeneration(w, caID+"-g1")

	if drafts := unsigned(); len(drafts) != 0 {
		t.Fatalf("a signed request still waits: %v", drafts)
	}
	found := w.holding(c, caID)
	w.expect(found, "restored", false)
	w.expect(found, "production", true)
	w.expect(found, "kind", "root")
	losing := found["withoutRenewal"].(map[string]any)
	if first := objects(losing["certificates"]); losing["count"] != 1.0 || len(first) != 1 || first[0]["id"] != device || first[0]["validUntil"] == nil {
		t.Fatalf("the valid certificate is not listed: %v", losing)
	}
	for _, role := range []string{"viewer", "operator", "scoped"} {
		w.user(role).must(403, "GET", caProfile(caID)+"/retirement", nil)
		w.user(role).must(403, "POST", caProfile(caID)+"/retire", map[string]any{"confirmName": "Example Servers CA"})
	}

	// The approval names this CA and nothing else, and holds nothing itself.
	body := map[string]any{"confirmName": "Example Servers CA"}
	c.must(409, "POST", caProfile(caID)+"/retire", map[string]any{"confirmName": "example servers ca"})
	c.must(403, "POST", caProfile(caID)+"/retire", body)
	need := c.must(200, "POST", "/api/v1/approvals/preview", map[string]any{"action": "ca_retire", "caProfileId": caID})
	w.expect(need, "required", "single_use")
	if named := objects(need["named"]); len(named) != 1 || named[0]["type"] != "ca_profile" || named[0]["id"] != caID {
		t.Fatalf("the approval names %v", named)
	}
	approval := func(objects any) map[string]any {
		return map[string]any{"kind": "single_use", "action": "ca_retire", "objects": objects, "password": adminPassword}
	}
	c.must(400, "POST", "/api/v1/approvals", approval([]map[string]any{{"type": "certificate", "id": device}}))
	other := w.labRoot(c, "Another CA")
	w.approve(c, approval([]map[string]any{{"type": "ca_profile", "id": other}}))
	c.must(403, "POST", caProfile(caID)+"/retire", body)
	given := w.approve(c, approval(need["named"]))
	w.holding(c, caID)
	// An alert that the CA expires has no way on any more. One about its list has.
	for _, condition := range []string{"issuing_ca_expiring", "crl_publication_failed"} {
		backupOK(t, w.app.Audit.RaiseAlert(w.ctx, w.app.DB.SQL(), "ca_profile", caID, condition, "test"))
	}
	c.must(204, "POST", caProfile(caID)+"/retire", body)
	w.expect(issuingAlert(w, caID, "issuing_ca_expiring"), "state", "closed")
	w.expect(issuingAlert(w, caID, "crl_publication_failed"), "state", "open")
	if w.count(`SELECT count(*) FROM approvals WHERE id=? AND state='used'`, given["id"]) != 1 ||
		w.count(`SELECT count(*) FROM audit_log WHERE action='ca_profile.retired' AND object_id=?`, caID) != 1 {
		t.Fatal("the retirement has no approval or no history")
	}
	if msg := c.must(409, "POST", caProfile(caID)+"/retire", body)["error"].(string); !strings.Contains(msg, "was retired on") {
		t.Fatal(msg)
	}
	if w.retiredNames(c, "/api/v1/ca-profiles") != "Example Servers CA" {
		t.Fatal("the CA is not among the retired ones")
	}
	info := w.user("viewer").must(200, "GET", path, nil)
	w.expect(info, "status", "retired")
	w.expect(info, "notAfter", g.NotAfter.UTC().Format(time.RFC3339))
	if info["retiredAt"] == nil || info["restored"] != nil || info["unpublished"] != nil || info["draft"] != nil || len(objects(info["generations"])) != 1 {
		t.Fatalf("retired CA = %v", info)
	}

	// Nothing brings it back.
	for _, try := range []struct {
		route string
		body  map[string]any
	}{{"/activate", input}, {"/prepare-activation", map[string]any{}}, {"/prepare-activation", map[string]any{"expectedGeneration": 1}},
		{"/renewal", map[string]any{"expectedGeneration": 1, "fingerprint": strings.Repeat("0", 64)}}} {
		if msg := c.must(409, "POST", path+try.route, try.body)["error"].(string); !strings.Contains(msg, "was retired on") {
			t.Errorf("%s: %s", try.route, msg)
		}
	}
	c.must(409, "POST", "/api/v1/approvals/preview", map[string]any{"action": "ca_activate", "caProfileId": caID})
	c.must(409, "POST", "/api/v1/approvals/preview", map[string]any{"action": "ca_retire", "caProfileId": caID})
	if w.count(`SELECT count(*) FROM issuing_ca_generations WHERE ca_profile_id=? AND active=1`, caID)+w.count(`SELECT count(*) FROM issuing_ca_root_drafts WHERE ca_profile_id=?`, caID) != 0 {
		t.Fatal("the CA got another certificate")
	}

	// Its certificate can still be revoked, and the list goes on being signed
	// long after the last certificate that VERNIMP knows has ended.
	c.must(403, "POST", path+"/revocations", w.revocationBody(v, 4))
	w.approve(c, map[string]any{"kind": "single_use", "action": "ca_revoke", "objects": []map[string]any{{"type": "version", "id": v.ID}}})
	c.must(202, "POST", path+"/revocations", w.revocationBody(v, 4))
	w.clk.Advance(time.Minute)
	w.drive()
	list, err := x509.ParseRevocationList(w.published(caID+"-g1.crl", 200))
	backupOK(t, err)
	if len(list.RevokedCertificateEntries) != 1 || list.Number.Int64() <= g.CRLNumber {
		t.Fatalf("the revocation is not published: %v", list.RevokedCertificateEntries)
	}
	for range 6 {
		w.clk.Advance(25 * 24 * time.Hour)
		w.drive()
	}
	late, err := x509.ParseRevocationList(w.published(caID+"-g1.crl", 200))
	backupOK(t, err)
	if !w.clk.Now().After(v.NotAfter) || !late.NextUpdate.After(w.clk.Now()) || late.Number.Cmp(list.Number) <= 0 {
		t.Fatalf("the list is not renewed: next update %v at %v", late.NextUpdate, w.clk.Now())
	}
	w.published(caID+"-g1.crt", 200)
	if n := w.count(`SELECT count(*) FROM alerts WHERE condition='issuing_ca_retired'`); n != 0 {
		t.Fatalf("%d alerts about what a person decided", n)
	}
	w.clk.Set(g.NotAfter.Add(time.Hour))
	w.published(caID+"-g1.crl", 404)
	w.published(caID+"-g1.crt", 404)
	w.expect(w.get(path), "status", "retired")
	w.requireSound()
}

// Everything that still needs the CA is named at once. Each item stops holding
// it when it has moved or ended.
func TestIssuingCAIsKeptWhileNeeded(t *testing.T) {
	w := newWorld(t)
	w.clk.StepBack(time.Hour) // the CMS library signs with the wall clock
	enableSCEP(w)
	w.enableEnrollment()
	c := w.admin()
	caID, next := w.labRoot(c, "Example Devices CA"), w.labRoot(c, "Example Devices CA 2")

	v, _ := issueFromCA(w, caID, "Intranet") // paused, and it can be resumed
	device := w.ownKey(c, caID, "camera.example.test")
	acmeProfile := id(w, c.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Linux servers", caID)))
	credential := c.must(201, "POST", "/api/v1/acme-profiles/"+acmeProfile+"/eab", map[string]any{"label": "web01"})
	phones := c.must(201, "POST", scepProfiles, scepBody(caID, "Phones", "manual"))
	phone := newSCEPDevice(w, phones["url"].(string))
	if reply := phone.enroll("phone.lab.example.test", ""); reply.PKIStatus != wire.PENDING {
		t.Fatal(reply.PKIStatus)
	}
	team := id(w, c.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Facilities", "allowedNamePatterns": []string{"*.example.test"},
		"caProfileIds": []string{caID}, "dnsProfileIds": []string{}, "memberSources": []map[string]any{}}))
	w.exec(`INSERT INTO system_setups(id,author_id,connection_profile_id,plan,state,created_ms,updated_ms) VALUES('set_1','usr','none',json_object('caProfileId',?),'draft',1,1)`, caID)
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES('job_1','issue','key_1','certificate','none','needs_attention',json_object('caProfileId',?),1,1,1)`, caID)
	approval := w.approve(c, map[string]any{"kind": "single_use", "action": "ca_template_logon", "objects": []map[string]any{{"type": "ca_profile", "id": caID}}})

	certificate, acmes, scep := "certificates Intranet", "acme Linux servers", "scep Phones"
	// Two jobs, a request and a rule hold it together. Each has its own link.
	w.exec(`INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,params,next_run_ms,created_ms,updated_ms) VALUES('job_2','issue','key_2','certificate',?,'queued',json_object('caProfileId',?),1,1,1)`, v.CertificateID, caID)
	w.exec(`INSERT INTO certificate_requests(id,requester_id,team_id,kind,state,environment,production,input,created_ms,updated_ms)
		SELECT 'req_1',u.id,?,'new_certificate','submitted','lab',0,json_object('name','Shop','caProfileId',?),1,1 FROM users u LIMIT 1`, team, caID)
	w.app.Service.RequestPolicy.Preauthorized = []lifecycle.RequestGrant{{CAProfileID: caID, DNSName: "kiosk.example.test"}}
	setup, open := "setup", "approval ca_template_logon"
	named, unnamed, request, rule := "job Intranet", "job", "request Shop", "rule kiosk.example.test"
	found := w.holding(c, caID, certificate, acmes, scep, "team Facilities", setup, unnamed, named, request, rule, open)
	ids := map[string]string{}
	for _, h := range objects(found["holds"]) {
		if h["need"] == "rule" && h["id"] != nil {
			t.Error("a rule has no page")
		}
		key, _ := h["id"].(string)
		ids[key], _ = h["need"].(string)
	}
	if ids["job_1"] != "job" || ids["job_2"] != "job" || ids["req_1"] != "request" {
		t.Fatalf("the links lead to %v", ids)
	}
	if losing := found["withoutRenewal"].(map[string]any); losing["count"] != 1.0 || objects(losing["certificates"])[0]["id"] != device {
		t.Fatalf("losing their renewal: %v", losing)
	}
	c.must(200, "POST", "/api/v1/approvals/"+id(w, approval)+"/revoke", w.approvalRevokeBody(id(w, approval)))
	w.exec(`DELETE FROM jobs WHERE id='job_1'`)
	w.holding(c, caID, certificate, acmes, scep, "team Facilities", setup, named, request, rule)
	w.exec(`UPDATE jobs SET state='succeeded' WHERE id='job_2'`)
	w.holding(c, caID, certificate, acmes, scep, "team Facilities", setup, request, rule)
	w.exec(`DELETE FROM certificate_requests WHERE id='req_1'`)
	w.holding(c, caID, certificate, acmes, scep, "team Facilities", setup, rule)
	w.app.Service.RequestPolicy.Preauthorized = nil
	w.exec(`UPDATE system_setups SET state='finished'`)
	w.exec(`DELETE FROM team_ca_profiles WHERE team_id=?`, team)
	w.holding(c, caID, certificate, acmes, scep)

	// A profile that is switched off holds the CA until its last request ended.
	off := scepBody(caID, "Phones", "manual")
	off["enabled"] = false
	profile := scepProfiles + "/" + id(w, phones)
	c.must(200, "PUT", profile, off)
	w.holding(c, caID, certificate, acmes, scep)
	request = objects(c.must(200, "GET", profile+"/requests", nil)["requests"])[0]["id"].(string)
	c.must(204, "POST", profile+"/requests/"+request+"/deny", nil)
	w.holding(c, caID, certificate, acmes)
	// So does a grant that somebody could still use.
	w.exec(`INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms) VALUES('grt_1','standing','active','scep_enroll','usr',1,?)`, store.Ms(w.clk.Now().Add(time.Hour)))
	w.exec(`UPDATE scep_profiles SET grant_id='grt_1' WHERE id=?`, id(w, phones))
	w.holding(c, caID, certificate, acmes, scep)
	w.exec(`UPDATE approvals SET state='revoked' WHERE id='grt_1'`)
	c.must(204, "DELETE", "/api/v1/acme-profiles/"+acmeProfile+"/eab/"+credential["id"].(string), nil)
	w.holding(c, caID, certificate)

	// A reissue holds both of its CAs.
	w.exec(`INSERT INTO ca_reissues(id,ca_profile_id,target_ca_profile_id,key_policy,state,actor,created_ms) VALUES('cri_1',?,?,'same','paused','usr',1)`, caID, next)
	w.holding(c, caID, certificate, "reissue Example Devices CA 2")
	w.holding(c, next, "reissue Example Devices CA")
	w.exec(`UPDATE ca_reissues SET state='finished'`)
	w.exec(`UPDATE certificates SET ca_profile_id=? WHERE id=?`, next, v.CertificateID)
	w.holding(c, caID)
	c.must(204, "POST", caProfile(caID)+"/retire", map[string]any{"confirmName": "Example Devices CA"})

	// The way back into use is closed: switching on, a new credential, a team.
	on := scepBody(caID, "Phones", "manual")
	on["enabled"] = true
	c.must(409, "PUT", profile, on)
	for _, try := range []struct {
		path string
		body map[string]any
	}{
		{"/api/v1/acme-profiles/" + acmeProfile + "/eab", map[string]any{"label": "again"}},
		{"/api/v1/acme-profiles", enrollmentProfileInput("More servers", caID)},
		{scepProfiles, scepBody(caID, "More phones", "static")},
		{"/api/v1/teams", map[string]any{"name": "Others", "allowedNamePatterns": []string{"*.example.test"}, "caProfileIds": []string{caID}, "dnsProfileIds": []string{}, "memberSources": []map[string]any{}}},
		{"/api/v1/certificates", map[string]any{"name": "New", "caProfileId": caID, "names": []string{"new.example.test"}, "keyPolicy": "ecdsa-p256"}},
		{"/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, "new.example.test"), "validityDays": 30}},
	} {
		if status, out := c.do("POST", try.path, try.body, nil); status != 409 || !strings.Contains(fmt.Sprint(out["error"]), "was retired on") {
			t.Errorf("%s with a retired CA answers %d %s", try.path, status, out["error"])
		}
	}
}

// A prepared renewal is discarded first: its key and its certificate belong to
// nothing after the retirement.
func TestPreparedRenewalHoldsTheCA(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	c := w.admin()
	root, _ := newTestCAChain(w, 1)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	w.restart()
	c = w.admin()
	sub, csr := createSubordinate(w, c, "lab")
	path := issuingCAsPath + "/" + sub
	signed := signTestCertificate(t, signedSubordinateTemplate(w, csr), root.cert, root.key, csr.PublicKey)
	bundle := uploadBundle(signed, root.cert)
	approveIssuingCA(w, c, sub, bundle)
	c.must(200, "PUT", path+"/signed-certificate", bundle)
	c.must(200, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1})
	name := c.must(200, "GET", path, nil)["name"].(string)
	next := downloadIssuingCSR(w, c, path)
	w.holding(c, sub, "renewal")
	c.must(204, "DELETE", caDraft(sub), confirmedDraft(w.draftNeed(c, sub, "")))
	w.holding(c, sub)
	c.must(204, "POST", caProfile(sub)+"/retire", map[string]any{"confirmName": name})
	late := uploadBundle(signTestCertificate(t, signedSubordinateTemplate(w, next), root.cert, root.key, next.PublicKey), root.cert)
	c.must(409, "PUT", path+"/signed-certificate", late)
	c.must(409, "PUT", path+"/signed-certificate", bundle)
	c.must(409, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1})
}

// subordinate gives a CA that a parent signed, valid for these days.
func (w *world) subordinate(c *client, root testCA, days int) (string, *x509.Certificate) {
	w.t.Helper()
	sub, csr := createSubordinate(w, c, "lab")
	return sub, w.parentSigns(c, sub, csr, root, days)
}

// parentSigns uploads what the parent signed for the request that waits.
func (w *world) parentSigns(c *client, sub string, csr *x509.CertificateRequest, root testCA, days int) *x509.Certificate {
	w.t.Helper()
	serial, err := pki.RandomSerial()
	backupOK(w.t, err)
	template := signedSubordinateTemplate(w, csr)
	template.SerialNumber, template.NotAfter = serial, w.clk.Now().Add(time.Duration(days)*24*time.Hour)
	signed := signTestCertificate(w.t, template, root.cert, root.key, csr.PublicKey)
	bundle := uploadBundle(signed, root.cert)
	approveIssuingCA(w, c, sub, bundle)
	c.must(200, "PUT", issuingCAsPath+"/"+sub+"/signed-certificate", bundle)
	return signed
}

func newLabWithParent(t *testing.T) (*world, testCA) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	root, _ := newTestCAChain(w, 1)
	w.cfg.IssuingCAAnchors.Lab = []string{pki.SPKIFingerprint(root.cert)}
	w.restart()
	return w, root
}

// A renewal can end before the certificate that it replaces. The CA publishes
// until the last of them ends, and the parent finds each by its serial number.
// The request that the parent signed last does not wait again.
func TestRetiredSubordinateNamesEveryCertificate(t *testing.T) {
	for name, renewed := range map[string]bool{"directly after activation": false, "after a shorter renewal": true} {
		t.Run(name, func(t *testing.T) {
			w, root := newLabWithParent(t)
			c := w.admin()
			sub, first := w.subordinate(c, root, 180)
			path, want := issuingCAsPath+"/"+sub, []*x509.Certificate{first}
			if renewed {
				c.must(200, "POST", path+"/renewal", map[string]any{"expectedGeneration": 1})
				want = append(want, w.parentSigns(c, sub, downloadIssuingCSR(w, c, path), root, 179))
			}
			until := first.NotAfter.UTC().Format(time.RFC3339)
			w.expect(w.holding(c, sub), "validUntil", until)
			c.must(204, "POST", caProfile(sub)+"/retire", map[string]any{"confirmName": c.must(200, "GET", path, nil)["name"]})
			info := c.must(200, "GET", path, nil)
			w.expect(info, "status", "retired")
			w.expect(info, "notAfter", until)
			if info["pendingGeneration"] != nil || info["activeGeneration"] != nil {
				t.Fatalf("a retired CA waits for generation %v", info["pendingGeneration"])
			}
			generations := objects(info["generations"])
			if len(generations) != len(want) {
				t.Fatalf("%d generations, want %d", len(generations), len(want))
			}
			for i, cert := range want {
				w.expect(generations[i], "serialNumber", cert.SerialNumber.Text(16))
				w.expect(generations[i], "notAfter", cert.NotAfter.UTC().Format(time.RFC3339))
			}
			listed := objects(c.must(200, "GET", "/api/v1/ca-profiles", nil)["retired"])
			if len(listed) != 1 {
				t.Fatalf("%d retired CAs are listed", len(listed))
			}
			w.expect(listed[0], "validUntil", until)
		})
	}
}

// A backup from before the last certificate says nothing about it. The answer
// says that something can be missing, before and after the retirement.
func TestRestoredCAKnowsThatCertificatesCanBeMissing(t *testing.T) {
	w, root := newLabWithParent(t)
	w.cfg.Listen = "127.0.0.1:0"
	c := w.admin()
	sub, _ := w.subordinate(c, root, 180)
	path := issuingCAsPath + "/" + sub
	last := func() any { return objects(c.must(200, "GET", path, nil)["generations"])[0]["lastLeafExpiresAt"] }
	w.expect(w.holding(c, sub), "restored", false)
	_, archive := w.copyBackup()
	w.enableEnrollment()
	w.ownKey(c, sub, "door.lab.example.test")
	if last() == nil {
		t.Fatal("the certificate is not recorded")
	}
	w.restoreFrom(archive)
	c = w.admin()
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	if last() != nil {
		t.Fatal("the backup knows the later certificate")
	}
	found := w.holding(c, sub)
	w.expect(found, "restored", true)
	c.must(204, "POST", caProfile(sub)+"/retire", map[string]any{"confirmName": c.must(200, "GET", path, nil)["name"]})
	w.expect(c.must(200, "GET", path, nil), "restored", true)

	// A CA that became active after the restore misses nothing.
	w.expect(w.holding(c, w.labRoot(c, "New CA")), "restored", false)
}

// The publication of an earlier certificate ends when VERNIMP knows nothing
// that needs it. The retirement starts it again, because it can't know that.
// An address that another CA certificate uses by now is not taken back.
func TestRetirementCoversEveryValidGeneration(t *testing.T) {
	w := newWorld(t)
	c := w.admin()
	lapsed := func(name string, addresses map[string]any) string {
		caID := w.labRoot(c, name)
		if addresses != nil {
			w.exec(`UPDATE issuing_ca_generations SET issuer_url=?,crl_url=? WHERE ca_profile_id=?`, addresses["issuerUrl"], addresses["crlUrl"], caID)
		}
		c.must(200, "POST", issuingCAsPath+"/"+caID+"/renewal", map[string]any{"expectedGeneration": 1})
		return caID
	}
	addresses := func(host, name string) map[string]any {
		return map[string]any{"issuerUrl": "http://" + host + "/" + name + ".crt", "crlUrl": "http://" + host + "/" + name + ".crl"}
	}
	// The other CA writes the same address in its own way. A path differs by case.
	variants := []struct{ name, host, path string }{{"same", "pki.example.test", "same"}, {"host", "PKI.example.test", "host"},
		{"port", "pki.example.test:80", "port"}, {"both", "PKI.Example.test:80", "both"}, {"path", "pki.example.test", "PATH"}}
	plain, custom := lapsed("Plain CA", nil), map[string]string{}
	for _, v := range variants {
		custom[v.name] = lapsed("CA "+v.name, addresses("pki.example.test", v.name))
	}
	w.clk.Advance(35 * 24 * time.Hour)
	w.drive()
	w.published(plain+"-g1.crl", 404)
	c = w.admin()
	other := map[string]string{}
	for _, v := range variants {
		body := addresses(v.host, v.path)
		body["name"], body["environment"] = "Other "+v.name, "lab"
		other[v.name] = id(w, c.must(201, "POST", issuingCAsPath, body))
	}
	// Nor does an activation take an address that is in use, however it is written.
	body := addresses("Pki.example.test:80", "port")
	body["name"], body["environment"] = "One too many", "lab"
	c.must(409, "POST", issuingCAsPath, body)

	if found := w.holding(c, plain); len(objects(found["unpublished"])) != 0 {
		t.Fatalf("not published: %v", found["unpublished"])
	}
	c.must(204, "POST", caProfile(plain)+"/retire", map[string]any{"confirmName": "Plain CA"})
	w.restart()
	c = w.admin()
	w.drive()
	for _, g := range []string{"-g1", "-g2"} {
		list, err := x509.ParseRevocationList(w.published(plain+g+".crl", 200))
		backupOK(t, err)
		if !list.NextUpdate.After(w.clk.Now()) {
			t.Fatalf("%s has a list that ended %v", g, list.NextUpdate)
		}
	}

	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			defer func(parent *testing.T) { w.t = parent }(w.t)
			w.t = t
			caID, written := custom[v.name], addresses("pki.example.test", v.name)
			free := v.name == "path"
			check := func(found map[string]any) {
				t.Helper()
				gone := objects(found["unpublished"])
				if free && len(gone) == 0 {
					return
				}
				if free || len(gone) != 1 || gone[0]["generation"] != 1.0 || gone[0]["issuerUrl"] != written["issuerUrl"] || gone[0]["crlUrl"] != written["crlUrl"] || gone[0]["serialNumber"] == "" {
					t.Errorf("not published: %v", gone)
				}
			}
			check(w.holding(c, caID))
			c.must(204, "POST", caProfile(caID)+"/retire", map[string]any{"confirmName": "CA " + v.name})
			w.drive()
			status := 404
			if free {
				status = 200
			}
			w.published(caID+"-g1.crl", status)
			w.published(caID+"-g2.crl", 200)
			w.published(other[v.name]+"-g1.crl", 200)
			check(c.must(200, "GET", issuingCAsPath+"/"+caID, nil))
		})
	}
}

// Every path to a certificate ends at the same check, also when something was
// left in use, for example by an older version.
func TestRetiredCASignsOnNoPath(t *testing.T) {
	w := newWorld(t)
	w.clk.StepBack(time.Hour)
	est := enableEST(w)
	w.enableEnrollment()
	c := w.admin()
	caID := w.labRoot(c, "Example Devices CA")

	managed := id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Intranet", "caProfileId": caID, "names": []string{"svc.lab.example.test"}, "keyPolicy": "ecdsa-p256", "renewBeforeDays": 10}))
	c.must(202, "POST", "/api/v1/certificates/"+managed+"/issue", nil)
	w.drive()
	waiting := c.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, "box.example.test"), "validityDays": 30})["certificateId"].(string)

	const host = "route-enrollment.example.test"
	profile := c.must(201, "POST", "/api/v1/acme-profiles", enrollmentProfileInput("Linux servers", caID))
	credential := c.must(201, "POST", "/api/v1/acme-profiles/"+id(w, profile)+"/eab", map[string]any{"label": "web01"})
	client := newACMERouteClient(t, w, profile["directory"].(string), credential)
	acmesFinalizeRouteOrder(t, w, client, host)

	printers := c.must(201, "POST", scepProfiles, scepBody(caID, "Printers", "static"))
	printer := newSCEPDevice(w, printers["url"].(string))
	known := printer.authority()
	if reply := printer.enroll("printer.lab.example.test", printers["challenge"].(string)); reply.PKIStatus != wire.SUCCESS {
		t.Fatal(reply.PKIStatus)
	}
	switches := c.must(201, "POST", scepProfiles, estBody(caID, "Switches"))
	secret := c.must(201, "POST", scepProfiles+"/"+id(w, switches)+"/challenges", map[string]any{"names": []string{}, "maxUses": 3})["challenge"].(string)
	sw := newESTDevice(w, est, switches["url"].(string), "switch.lab.example.test")
	status, cert := sw.send("simpleenroll", secret)
	if status != http.StatusOK {
		t.Fatal(status)
	}
	issued := w.versionCount()

	backupOK(t, w.app.DB.Tx(w.ctx, func(tx *sql.Tx) error { return store.RetireIssuingCA(w.ctx, tx, caID, w.clk.Now()) }))

	refused := func(what string, status int) {
		t.Helper()
		if status < 400 {
			t.Errorf("%s: %d", what, status)
		}
		if n := w.versionCount(); n != issued {
			t.Fatalf("%s: a retired CA signed %d certificates", what, n-issued)
		}
	}
	status, _ = c.do("POST", "/api/v1/certificates/"+managed+"/force-renew", nil, nil)
	refused("renew now", status)
	status, _ = c.do("POST", "/api/v1/csr-requests/"+waiting+"/sign", nil, nil)
	refused("sign a request", status)
	_, err := client.Orders.New([]string{host})
	var problem *legoacme.ProblemDetails
	if !errors.As(err, &problem) {
		t.Fatalf("the ACME order answers %v", err)
	}
	if problem.HTTPStatus != http.StatusForbidden || problem.Type != "urn:ietf:params:acme:error:unauthorized" || !strings.Contains(problem.Detail, "the issuing CA was retired") {
		t.Errorf("the ACME order answers %d %s: %s", problem.HTTPStatus, problem.Type, problem.Detail)
	}
	refused("ACME order", problem.HTTPStatus)
	other := newSCEPDevice(w, printers["url"].(string))
	if code, _ := other.call(http.MethodGet, "GetCACert", nil); code == http.StatusOK {
		if reply := other.askWith(known, wire.PKCSReq, other.key, printers["challenge"].(string), x509.CertificateRequest{DNSNames: []string{"other.lab.example.test"}}); reply.PKIStatus == wire.SUCCESS {
			t.Error("SCEP issues")
		}
	}
	refused("SCEP", 400)
	status, _ = newESTDevice(w, est, switches["url"].(string), "other.lab.example.test").send("simpleenroll", secret)
	refused("EST", status)
	sw.use(cert)
	w.clk.Advance(48 * time.Hour)
	status, _ = sw.send("simplereenroll", "")
	refused("EST renewal", status)
	// The scheduler reaches the time of the renewal, and past the end.
	for range 5 {
		w.clk.Advance(20 * 24 * time.Hour)
		w.drive()
	}
	refused("renewal by itself", 400)
}

// An order and the retirement at the same moment: the order is there first and
// holds the CA, or it finds a retired CA.
func TestRetirementRacesWithAnOrder(t *testing.T) {
	w := newWorld(t)
	w.enableEnrollment()
	c, person := w.admin(), w.admin()
	for i := range 6 {
		name := "CA " + string(rune('A'+i))
		caID := w.labRoot(c, name)
		waiting := c.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, "box.example.test"), "validityDays": 30})["certificateId"].(string)
		start := make(chan struct{})
		var retired, created, signed int
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			retired, _ = c.do("POST", caProfile(caID)+"/retire", map[string]any{"confirmName": name}, nil)
		})
		wg.Go(func() {
			<-start
			signed, _ = person.do("POST", "/api/v1/csr-requests/"+waiting+"/sign", nil, nil)
			created, _ = person.do("POST", "/api/v1/certificates", map[string]any{"name": "Order " + name, "caProfileId": caID, "names": []string{"a.example.test"}, "keyPolicy": "ecdsa-p256"}, nil)
		})
		close(start)
		wg.Wait()
		managed := w.count(`SELECT count(*) FROM certificates WHERE ca_profile_id=? AND name LIKE 'Order %'`, caID)
		if !(retired == 204 && created >= 400 && managed == 0 || retired == 409 && created == 201 && managed == 1) {
			t.Fatalf("%s: retired %d, created %d", name, retired, created)
		}
		if versions := w.count(`SELECT count(*) FROM versions WHERE certificate_id=?`, waiting); (signed == 200) != (versions == 1) {
			t.Fatalf("%s: signed %d with %d versions", name, signed, versions)
		}
	}
	// Both fixed orders: the retirement commits after everything the signature
	// read before its transaction, and the other way round.
	caID := w.labRoot(c, "Retired first")
	waiting := c.must(201, "POST", "/api/v1/csr-requests", map[string]any{"caId": caID, "pem": acmesCSRPem(t, "box.example.test"), "validityDays": 30})["certificateId"].(string)
	var status int
	w.between(func(tx *sql.Tx) {
		if err := store.RetireIssuingCA(w.ctx, tx, caID, w.clk.Now()); err != nil {
			t.Error(err)
		}
	}, func() { status, _ = person.do("POST", "/api/v1/csr-requests/"+waiting+"/sign", nil, nil) })
	if status < 400 || w.count(`SELECT count(*) FROM versions WHERE certificate_id=?`, waiting) != 0 {
		t.Fatalf("signed after the retirement: %d", status)
	}
	caID = w.labRoot(c, "Ordered first")
	w.between(func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO teams(id,name) VALUES('tea_1','Late team')`); err != nil {
			t.Error(err)
		}
		if _, err := tx.Exec(`INSERT INTO team_ca_profiles(team_id,ca_profile_id) VALUES('tea_1',?)`, caID); err != nil {
			t.Error(err)
		}
	}, func() {
		status, _ = c.do("POST", caProfile(caID)+"/retire", map[string]any{"confirmName": "Ordered first"}, nil)
	})
	if status != 409 {
		t.Fatalf("retired although something came first: %d", status)
	}
	w.holding(c, caID, "team Late team")
}

// After a restore nobody knows whether a prepared renewal was activated in the
// time that is gone. Preparing another one keeps its key and leads to Discard.
func TestRestoredRenewalKeepsItsKey(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.close()
	w.cfg.Listen = "127.0.0.1:0"
	backupOK(t, app.Init(w.ctx, w.cfg, app.InitOptions{Stdout: io.Discard,
		Log: logging.New(w.logs, slog.LevelDebug), Clock: w.clk, Version: "test", Euid: func() int { return 1000 }}))
	w.open()
	c := w.admin()
	caID := w.productionRoot(c, "Restored root")
	path := issuingCAsPath + "/" + caID
	input, _ := approveRootActivation(w, c, caID, map[string]any{})
	c.must(200, "POST", path+"/activate", input)
	newKey, sameKey := map[string]any{"expectedGeneration": 1}, map[string]any{"expectedGeneration": 1, "reuseKey": true}
	keys := func() int { return w.count(`SELECT count(*) FROM secrets WHERE object_id=?`, caID) }
	// Without a restore the server knows that the draft was never active.
	c.must(200, "POST", path+"/prepare-activation", newKey)
	c.must(200, "POST", path+"/prepare-activation", sameKey)
	if n := keys(); n != 1 {
		t.Fatalf("%d keys after the replacement", n)
	}
	prepared := c.must(200, "POST", path+"/prepare-activation", newKey)["fingerprint"]
	_, archive := w.copyBackup()
	w.restoreFrom(archive)
	c = w.admin()
	c.must(204, "POST", "/api/v1/restore/acknowledge", map[string]any{"inventoryReviewed": true, "revocationsReconciled": true})
	if msg := c.must(409, "POST", path+"/prepare-activation", sameKey)["error"].(string); !strings.Contains(msg, "Discard it first") {
		t.Fatal(msg)
	}
	if n := keys(); n != 2 {
		t.Fatalf("%d of 2 keys are left", n)
	}
	// The same renewal is still there, and can be activated.
	w.expect(c.must(200, "POST", path+"/prepare-activation", newKey), "fingerprint", prepared)
	found := w.draftNeed(c, caID, "")
	c.must(409, "DELETE", caDraft(caID), reviewed(found))
	c.must(204, "DELETE", caDraft(caID), confirmedDraft(found))
	c.must(200, "POST", path+"/prepare-activation", sameKey)
	// A draft that keeps the active key has none of its own to lose.
	c.must(200, "POST", path+"/prepare-activation", newKey)
	if n := keys(); n != 2 {
		t.Fatalf("%d keys, want the active one and the prepared one", n)
	}
}

// Each tenant retires its own CAs only, and learns nothing about others.
func TestTenantIssuingCARetirement(t *testing.T) {
	s := newTenantSite(t)
	alpha := cellLogin(t, s.a.API.Handler())
	beta := cellLogin(t, s.a.API.Handler()).enter(t, "/api/v1/session/switch", map[string]string{"tenantId": "beta"})
	mine := id(s.world, alpha.must(t, 201, "POST", issuingCAsPath, map[string]any{"name": "Alpha secret project", "environment": "lab"}))
	body := map[string]any{"confirmName": "Alpha secret project"}
	for _, call := range []struct {
		method, path string
		body         any
	}{{"GET", caProfile(mine) + "/retirement", nil}, {"POST", caProfile(mine) + "/retire", body}} {
		if code, out := beta.status(t, call.method, call.path, call.body); code != 404 || strings.Contains(strings.ToLower(out), "alpha") {
			t.Fatalf("%s from another tenant: %d %s", call.path, code, out)
		}
		for _, role := range []authz.Role{authz.Viewer, authz.Operator, authz.Requester} {
			person := s.person(call.method+string(role), map[string]authz.Role{"alpha": role, "beta": authz.Admin}, "alpha")
			if code, _ := person.status(t, call.method, call.path, call.body); code != 403 {
				t.Fatalf("%s as %s: %d", call.path, role, code)
			}
		}
	}
	if code, out := alpha.status(t, "POST", caProfile(mine)+"/retire", body); code != 204 {
		t.Fatalf("%d %s", code, out)
	}
	if s.count(s.cell("alpha"), `SELECT count(*) FROM audit_log WHERE action='ca_profile.retired' AND object_id=?`, mine) != 1 {
		t.Fatal("no entry in the history of the tenant")
	}
}
