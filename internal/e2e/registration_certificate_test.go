package e2e_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/fortios"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/fortiosdouble"
)

const keyStays = "devices enroll with this certificate"

func TestRegistrationIntentProtectsTheKeyBeforeAnyProfileExists(t *testing.T) {
	d := newDeviceCA(t, "lab")
	admin := d.admin()
	body := map[string]any{"name": "Registration", "names": []string{"scep.svc.lab.test"}, "caProfileId": d.ca,
		"environment": "lab", "keyPolicy": "rsa-3072", "registrationOnly": true}
	const certificates = "/api/v1/certificates"
	created := id(d.world, admin.must(201, "POST", certificates, body))
	path := certificates + "/" + created
	check := func(row map[string]any) {
		t.Helper()
		if row["registrationOnly"] != true || row["keyDeliveryRestricted"] != true || len(objects(row["registrationFor"])) != 0 {
			t.Fatal("expected a reserved certificate without a profile")
		}
	}
	check(admin.must(200, "GET", path, nil))
	admin.must(202, "POST", path+"/issue", nil)
	d.issueManaged(bothUses)
	check(admin.must(200, "GET", path, nil))
	list := objects(admin.must(200, "GET", certificates, nil)["certificates"])
	i := slices.IndexFunc(list, func(row map[string]any) bool { return row["id"] == created })
	if i < 0 {
		t.Fatal("reserved certificate missing from inventory")
	}
	check(list[i])
	v, err := store.LatestVersion(d.ctx, d.app.DB.SQL(), created)
	if err != nil {
		t.Fatal(err)
	}
	d.refused(400, "POST", "/api/v1/approvals/preview", map[string]any{"action": "export_key", "certificateId": created, "versionId": v.ID}, "key stays")
	d.refused(400, "POST", path+"/versions/"+v.ID+"/bundle", map[string]any{"format": "key", "typedName": "Registration", "password": adminPassword}, "key stays")
	body["keyPolicy"] = "ecdsa-p256"
	d.refused(400, "POST", certificates, body, "RSA")
}

// Two certificates for the same name: only what a profile refers to tells them
// apart, and only that one is kept from systems and downloads.
func TestRegistrationCertificateIsNamedByItsProfile(t *testing.T) {
	t.Parallel()
	d := newDeviceCA(t, "lab")
	const name = "scep.svc.lab.test"
	used := d.managed(d.ca, name, "rsa-3072", bothUses)
	d.exec("UPDATE certificates SET name='Devices' WHERE id=?", used)
	ordinary := d.managed(d.ca, name, "rsa-3072", bothUses)
	admin := d.admin()
	team := id(d.world, admin.must(201, "POST", "/api/v1/teams", map[string]any{"name": "Engineering", "allowedNamePatterns": []string{"*.svc.lab.test"}, "caProfileIds": []string{d.ca}}))
	member := d.user("scoped")
	admin.must(200, "PUT", "/api/v1/teams/"+team, map[string]any{"name": "Engineering", "allowedNamePatterns": []string{"*.svc.lab.test"}, "caProfileIds": []string{d.ca},
		"memberSources": []map[string]any{{"source": "local", "principal": d.userID("scoped-user"), "access": "manage"}}})
	for _, certificate := range []string{used, ordinary} {
		admin.must(204, "PUT", "/api/v1/certificates/"+certificate+"/owner-team", map[string]any{"teamId": team})
	}
	// of is what the page and the list say, which have to agree.
	of := func(c *client, certificate string) []map[string]any {
		t.Helper()
		page := objects(c.must(200, "GET", "/api/v1/certificates/"+certificate, nil)["registrationFor"])
		listed := objects(c.must(200, "GET", "/api/v1/certificates", nil)["certificates"])
		i := slices.IndexFunc(listed, func(row map[string]any) bool { return row["id"] == certificate })
		if i < 0 || store.JSONString(objects(listed[i]["registrationFor"])) != store.JSONString(page) {
			t.Fatalf("the page says %v, the list %v", page, listed)
		}
		return page
	}
	if got := of(admin, used); len(got) != 0 {
		t.Fatalf("without a profile: %v", got)
	}
	body := d.body("Laptops", "one_time")
	body["registrationCertificateId"] = used
	path, _ := d.profile(body)
	body["name"] = "Phones"
	d.profile(body)

	for role, c := range map[string]*client{"admin": admin, "viewer": d.user("viewer")} {
		got := of(c, used)
		if len(got) != 2 || got[0]["name"] != "Laptops" || got[1]["name"] != "Phones" || got[0]["protocol"] != "scep" || scepProfiles+"/"+got[0]["id"].(string) != path {
			t.Fatalf("%s reads %v", role, got)
		}
		if got := of(c, ordinary); len(got) != 0 {
			t.Fatalf("%s reads %v of the ordinary certificate", role, got)
		}
	}
	// A team member may not read the profiles, so none is named.
	if got := of(member, used); len(got) != 2 || got[0]["name"] != "" || got[0]["id"] != "" || got[0]["protocol"] != "scep" {
		t.Fatalf("a team member reads %v", got)
	}
	for _, at := range []string{"/api/v1/certificates", "/api/v1/certificates/" + used} {
		if text, err := json.Marshal(member.must(200, "GET", at, nil)); err != nil || strings.Contains(string(text), "Laptops") || strings.Contains(string(text), "Phones") {
			t.Fatalf("%s names a profile to a team member: %v", at, err)
		}
	}

	version := func(certificate string) string {
		v, err := store.LatestVersion(d.ctx, d.app.DB.SQL(), certificate)
		if err != nil {
			t.Fatal(err)
		}
		return v.ID
	}
	bundle := func(certificate string) string {
		return "/api/v1/certificates/" + certificate + "/versions/" + version(certificate) + "/bundle"
	}
	export := func(certificate string) map[string]any {
		return map[string]any{"action": "export_key", "certificateId": certificate, "versionId": version(certificate)}
	}
	for _, format := range []string{"key", "pfx"} {
		d.refused(400, "POST", bundle(used), map[string]any{"format": format, "typedName": "Devices", "password": adminPassword}, keyStays)
	}
	d.refused(400, "POST", "/api/v1/approvals/preview", export(used), keyStays)
	admin = d.admin()
	admin.must(200, "POST", bundle(used), map[string]any{"format": "fullchain"})
	admin.must(200, "POST", "/api/v1/approvals/preview", export(ordinary))

	// It is still renewed, and free again once no profile uses it.
	admin.must(202, "POST", "/api/v1/certificates/"+used+"/force-renew", nil)
	d.issueManaged(bothUses)
	for _, p := range objects(d.admin().must(200, "GET", scepProfiles, nil)["profiles"]) {
		next := d.body(p["name"].(string), "one_time")
		d.admin().must(200, "PUT", scepProfiles+"/"+p["id"].(string), next)
	}
	if got := of(d.admin(), used); len(got) != 0 {
		t.Fatalf("after the profiles let it go: %v", got)
	}
	d.admin().must(200, "POST", "/api/v1/approvals/preview", export(used))
}

// registers lets a profile use the certificate. The CA of these tests is no AD
// CS, so the row is written directly.
func (w *world) registers(certificate string) {
	w.t.Helper()
	w.exec(`INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('scp_reg','Laptops',?,'lab',?,'test',1,1)`,
		w.caID, store.JSONString(map[string]any{"protocol": "scep", "registrationCertificateId": certificate}))
}

func TestRegistrationCertificateGetsNoNewPlace(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	w.issue()
	w.drive()
	used := w.certID
	c := w.admin()
	names := []string{"fw.lab.example.test", "vpn.lab.example.test"}
	w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "Ordinary", "names": names, "caProfileId": w.caID, "dnsProfileId": w.dnsID, "environment": "lab", "keyPolicy": "ecdsa-p256"}))
	w.bind(nil)
	at := "/api/v1/consumers/" + w.consumerID + "/bindings"
	w.dev.AddSAMLEntry("portal", fortiosdouble.FactoryName)
	params := map[string]string{fortios.ParamEntry: "portal"}
	place := func(certificate string) map[string]any {
		return map[string]any{"certificateId": certificate, "kind": fortios.KindSAMLCert, "params": params, "endpoints": []any{}}
	}
	setup := w.setupBody(map[string]any{"places": []map[string]any{}, "names": names[:1]})
	offered := func() bool {
		return slices.ContainsFunc(objects(c.must(200, "POST", setups+"/check", setup)["existing"]), func(e map[string]any) bool { return e["id"] == used })
	}
	if !offered() {
		t.Fatal("the certificate is not offered before a profile uses it")
	}
	preview := c.must(200, "POST", at+"/"+w.bindingID+"/switch-preview", map[string]any{"certificateId": used})
	w.approvePair(c, used, w.consumerID, fortios.KindSAMLCert, params)
	w.registers(used)

	// An approval that was given before does not help.
	refused := func(method, path string, body map[string]any) {
		t.Helper()
		if text, _ := c.must(409, method, path, body)["error"].(string); !strings.Contains(text, keyStays) || strings.Contains(text, "Laptops") {
			t.Fatalf("%s %s answers %q", method, path, text)
		}
	}
	refused("POST", at, place(used))
	refused("POST", at+"/"+w.bindingID+"/switch-preview", map[string]any{"certificateId": used})
	refused("PUT", at+"/"+w.bindingID+"/certificate", map[string]any{"certificateId": used, "reviewToken": preview["reviewToken"]})
	refused("POST", approvals+"/preview", map[string]any{"action": "pair", "consumerId": w.consumerID, "certificateId": used, "bindingKind": fortios.KindSAMLCert, "bindingParams": params})
	if offered() {
		t.Fatal("the guided setup still offers it")
	}
	if n := len(objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"])); n != 1 {
		t.Fatalf("%d places", n)
	}
	w.approvePair(c, w.certID, w.consumerID, fortios.KindSAMLCert, params)
	c.must(201, "POST", at, place(w.certID))
}

// A place from before keeps its certificate, through renewals too.
func TestRegistrationCertificateKeepsItsPlace(t *testing.T) {
	w := newWorld(t)
	w.configure(options{})
	w.issue()
	w.drive()
	w.registers(w.certID)
	w.renew()
	w.drive()
	bindings := objects(w.get("/api/v1/consumers/" + w.consumerID)["bindings"])
	if len(bindings) != 1 || bindings[0]["id"] != w.bindingID || w.delivered(w.certID) != 2 {
		t.Fatalf("bindings %v, version %d delivered\n%s", bindings, w.delivered(w.certID), w.jobs())
	}
	if d := w.deployment(); d["state"] != "succeeded" || d["stage"] != "verified" {
		t.Fatalf("delivery = %v", d)
	}
}

// Both tenants have a certificate with the same ID. Only alpha has a profile
// that uses it, so beta reads neither the fact nor the name.
func TestRegistrationCertificateStaysWithItsTenant(t *testing.T) {
	w, open := splitAgents(t)
	beta := open()
	for _, tenant := range []string{"alpha", "beta"} {
		db := w.app.API.SessionCell(w.ctx, tenant).Service.DB.SQL()
		for _, q := range []string{
			`INSERT INTO ca_profiles(id,name,directory_url,environment,created_ms) VALUES('ca_same','Office CA','','lab',0)`,
			`INSERT INTO certificates(id,name,names,ca_profile_id,dns_profile_ids,key_policy,environment,created_ms) VALUES('crt_same','Devices','["pki.lab.example.test"]','ca_same','[]','rsa-3072','lab',0)`,
		} {
			_, err := db.ExecContext(w.ctx, q)
			cellOK(t, err)
		}
	}
	_, err := w.app.API.SessionCell(w.ctx, "alpha").Service.DB.SQL().ExecContext(w.ctx, `INSERT INTO scep_profiles(id,name,ca_id,environment,policy,created_by,created_ms,updated_ms) VALUES('scp_alpha','Laptops','ca_same','lab','{"protocol":"scep","registrationCertificateId":"crt_same"}','test',1,1)`)
	cellOK(t, err)
	named := func(c cellClient) int {
		t.Helper()
		page := objects(c.must(t, 200, "GET", "/api/v1/certificates/crt_same", nil)["registrationFor"])
		listed := objects(objects(c.must(t, 200, "GET", "/api/v1/certificates", nil)["certificates"])[0]["registrationFor"])
		if len(page) != len(listed) {
			t.Fatalf("the page says %v, the list %v", page, listed)
		}
		return len(page)
	}
	if n := named(beta); n != 0 {
		t.Fatalf("beta reads %d profiles of alpha", n)
	}
	if n := named(agentAdmin(t, beta, "alpha")); n != 1 {
		t.Fatalf("alpha reads %d of its profiles", n)
	}
}
