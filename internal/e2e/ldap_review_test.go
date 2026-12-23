package e2e_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/ldapdouble"
)

func TestLDAPBindCredentialScopeAndMandatoryCA(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	d, original := setUpLDAP(w, admin)
	other := ldapdouble.Start(t, w.clk, ldapdouble.Options{})
	for field, value := range map[string]any{
		"servers": []string{other.Address}, "transport": "starttls", "caPem": other.CAPEM, "baseDn": "dc=other,dc=test",
	} {
		in := ldapInput(d)
		delete(in, "serviceBindDn")
		delete(in, "serviceBindPassword")
		in["directory"].(map[string]any)[field] = value
		admin.must(400, "PUT", ldapPath+"/config", confirmed(in))
	}
	in := ldapInput(d)
	in["directory"].(map[string]any)["caPem"] = ""
	admin.must(400, "PUT", ldapPath+"/config", confirmed(in))
	if got := admin.must(200, "GET", ldapPath+"/config", nil); got["version"] != original["version"] || got["active"] != true {
		t.Fatalf("refused edit changed the active settings: %v", got)
	}
	if other.Connections.Load() != 0 {
		t.Fatal("refused edit contacted another LDAP server")
	}
	next := admin.must(200, "PUT", ldapPath+"/config", confirmed(ldapInput(other)))
	if next["active"] != false || next["testedAt"] != nil {
		t.Fatalf("replacing the credential did not reset activation: %v", next)
	}
}

func TestLDAPSettingsAuditRecordsPublicConfiguration(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	d, cfg := setUpLDAPWith(w, admin, func(d *ldapdouble.Server, in map[string]any) {
		in["directory"].(map[string]any)["servers"] = []string{" " + strings.ToUpper(d.Address) + " "}
	})
	admin.must(200, "POST", ldapPath+"/deactivate", confirmed(map[string]any{"version": cfg["version"]}))
	certs, err := pki.ParseCertificatesPEM([]byte(d.CAPEM))
	if err != nil {
		t.Fatal(err)
	}
	var last float64
	for i, action := range []string{"configured", "tested", "activated", "deactivated"} {
		var raw string
		if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT detail FROM audit_log WHERE action=? AND object_id='ldap'`, "sign_in."+action).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var detail map[string]any
		if err := json.Unmarshal([]byte(raw), &detail); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{
			"baseDn": ldapdouble.BaseDN, "mode": "search_bind", "transport": "ldaps", "userAttribute": "uid", "groupAttribute": "memberOf",
			"directorySessionMinutes": float64(60), "bindCredentialReplaced": i == 0,
		}
		for key, value := range want {
			if detail[key] != value {
				t.Errorf("%s %s = %v, want %v", action, key, detail[key], value)
			}
		}
		// Each change has a new version. A test belongs to the one that it tested.
		version, _ := detail["configVersion"].(float64)
		if action == "tested" && version != last || action != "tested" && version <= last {
			t.Errorf("%s has version %v after %v", action, version, last)
		}
		last = version
		for _, required := range []string{d.Address, pki.Fingerprint(certs[0]), ldapdouble.GroupDN, `"role":"admin"`} {
			if !strings.Contains(raw, required) {
				t.Errorf("%s audit is missing %q", action, required)
			}
		}
		for _, forbidden := range []string{ldapdouble.BindDN, ldapdouble.BindPassword, "BEGIN CERTIFICATE"} {
			if strings.Contains(raw, forbidden) {
				t.Error("audit contains LDAP credential or PEM text")
			}
		}
	}
}

func TestLDAPRateLimitAndAuditAggregation(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	w.app.API.Limits = httpapi.Limits{SignInBurst: 3, SignInEvery: 6 * time.Second}
	admin := w.admin()
	d, _ := setUpLDAP(w, admin)
	c := w.newClient()
	for range 3 {
		ldapLogin(c, 401, "deliberately wrong")
	}
	connections := d.Connections.Load()
	ldapLogin(c, 429, ldapdouble.Password)
	if d.Connections.Load() != connections {
		t.Fatal("rate-limited sign-in reached LDAP")
	}
	if err := w.app.Audit.Flush(w.ctx, true); err != nil {
		t.Fatal(err)
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='session.sign_in' AND outcome='denied' AND json_extract(detail,'$.username')='alice'`); n != 1 {
		t.Fatalf("got %d individual LDAP denial entries, want 1", n)
	}
	if n := w.count(`SELECT COUNT(*) FROM audit_log WHERE action='session.sign_in.repeated' AND json_extract(detail,'$.count')=2`); n != 1 {
		t.Fatal("LDAP denial summary did not account for the two repeats")
	}
}

func TestLDAPRoutesRequireAdmin(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	for _, role := range []string{"viewer", "operator"} {
		c := w.user(role)
		c.must(403, "GET", ldapPath+"/config", nil)
		c.must(403, "PUT", ldapPath+"/config", map[string]any{})
		for _, route := range []string{"/test", "/activate", "/deactivate"} {
			c.must(403, "POST", ldapPath+route, map[string]any{})
		}
	}
}

func TestLDAPRecreatedGroupGrantsNoRole(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	d, _ := setUpLDAP(w, admin)
	ldapLogin(w.newClient(), 200, ldapdouble.Password)
	d.GroupReplaced.Store(true)
	ldapLogin(w.newClient(), 401, ldapdouble.Password)
	result := admin.must(400, "POST", ldapPath+"/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
	if result["code"] != "ldap_group_identity" {
		t.Fatalf("testing a replaced group: %v", result)
	}
	in := ldapInput(d)
	in["directorySessionMinutes"] = 45
	delete(in, "serviceBindDn")
	delete(in, "serviceBindPassword")
	admin.must(200, "PUT", ldapPath+"/config", confirmed(in))
	admin.must(400, "POST", ldapPath+"/test", map[string]any{"username": ldapdouble.Login, "password": ldapdouble.Password})
}

func TestLDAPDemotionRefusesPrivilegedConfirmation(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	d, _ := setUpLDAPWith(w, admin, func(_ *ldapdouble.Server, in map[string]any) {
		dir := in["directory"].(map[string]any)
		dir["groups"] = append(dir["groups"].([]map[string]string),
			map[string]string{"group": ldapdouble.LowerGroupDN, "displayName": "Directory viewers", "role": "viewer"})
	})
	c := w.newClient()
	ldapLogin(c, 200, ldapdouble.Password)
	d.LowerMapped.Store(true)
	d.Mapped.Store(false)
	c.must(409, "POST", "/api/v1/users", map[string]any{"username": "denied", "password": adminPassword, "role": "viewer", "ownPassword": ldapdouble.Password})
	user := c.must(200, "GET", "/api/v1/session", nil)["user"].(map[string]any)
	if user["role"] != "viewer" || w.count(`SELECT COUNT(*) FROM users WHERE username='denied'`) != 0 {
		t.Fatalf("demotion did not persist or the privileged action went through: %v", user)
	}
}
