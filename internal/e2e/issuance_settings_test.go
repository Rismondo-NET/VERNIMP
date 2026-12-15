package e2e_test

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestIssuanceProfileDNSInFlight(t *testing.T) {
	w := dnsWorld(t)
	p := w.cfDNS("lab", "cf.example.test")
	w.serveZones("cf.example.test")
	admin := w.app.Service.As(lifecycle.Actor{ID: w.userID("admin"), Role: authz.Admin})
	results := make(chan [2]error, 1)
	w.cf.OnChange(func(_, _ string, present bool) {
		if present {
			results <- [2]error{
				admin.SetDNSZones(w.ctx, p, []string{"cf.example.test"}, []string{"new.test"}),
				admin.DeleteDNSProfile(w.ctx, p, "lab"),
			}
		}
	})
	c := w.admin()
	path := "/api/v1/dns-profiles/" + p
	c.must(200, "POST", path+"/test", map[string]any{})
	select {
	case results := <-results:
		for _, err := range results {
			if !errors.Is(err, lifecycle.ErrConflict) || !strings.Contains(err.Error(), "DNS test") {
				t.Fatalf("profile changed during test: %v", err)
			}
		}
	default:
		t.Fatal("test never published its record")
	}
	c.must(204, "DELETE", path, map[string]any{"confirmName": "lab"})
}

func TestIssuanceProfileCAProtection(t *testing.T) {
	w := dnsWorld(t)
	c := w.admin()
	path := "/api/v1/ca-profiles/" + w.caID
	confirm := map[string]any{"confirmName": "lab ca"}
	w.exec("INSERT INTO certificate_templates(id,ca_profile_id,name) VALUES ('tpl',?,'Example')", w.caID)
	c.must(409, "DELETE", path, confirm)
	w.exec("UPDATE ca_profiles SET account_url='https://issuer.example.test/account/1' WHERE id=?", w.caID)
	if out := c.must(409, "DELETE", path, confirm); !strings.Contains(out["error"].(string), "account") {
		t.Fatal("registered CA not protected")
	}
	for _, source := range []string{store.CASourceManual, store.CASourceVernimp} {
		if err := store.CreateCAProfile(w.ctx, w.app.DB.SQL(), store.CAProfile{ID: source, Source: source, Name: source, Environment: "lab", Created: w.clk.Now()}); err != nil {
			t.Fatal(err)
		}
		c.must(409, "DELETE", "/api/v1/ca-profiles/"+source, map[string]any{"confirmName": source})
	}
}

func TestUnusedIssuanceADCSProfile(t *testing.T) {
	w, _, _, _, settings, _ := newADCSWorld(t)
	c := w.admin()
	p := id(w, c.must(201, "POST", adcsPath, settings))
	c.must(204, "DELETE", "/api/v1/ca-profiles/"+p, map[string]any{"confirmName": settings["name"]})
	if _, err := store.GetADCSProfile(w.ctx, w.app.DB.SQL(), p); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("AD CS settings retained: %v", err)
	}
}

func TestUnusedIssuanceProfiles(t *testing.T) {
	w := dnsWorld(t)
	c := w.admin()
	p := w.labDNS("spare", "typo.example.test")
	path := "/api/v1/dns-profiles/" + p
	confirm := map[string]any{"confirmName": "spare"}
	change := map[string]any{"expectedZones": []string{"typo.example.test"}, "zones": []string{"EXAMPLE.test."}}
	for _, bad := range [][]string{{}, {"*.example.test"}, {"192.0.2.1"}, {"example.test.."}, {"example.test", "EXAMPLE.TEST."}} {
		c.must(400, "PUT", path+"/zones", map[string]any{"expectedZones": []string{"typo.example.test"}, "zones": bad})
	}
	before, err := store.GetDNSProfile(w.ctx, w.app.DB.SQL(), p)
	if err != nil {
		t.Fatal(err)
	}
	c.must(204, "PUT", path+"/zones", change)
	c.must(409, "PUT", path+"/zones", change)
	after, err := store.GetDNSProfile(w.ctx, w.app.DB.SQL(), p)
	if err != nil || after.CredentialSecretID != before.CredentialSecretID || after.Environment != "lab" || !slices.Equal(after.Zones, []string{"example.test"}) {
		t.Fatal("zone correction changed credential, environment or saved the wrong list")
	}
	c.must(409, "DELETE", path, map[string]any{"confirmName": "other"})
	w.exec(`CREATE TRIGGER reject_profile_audit BEFORE INSERT ON audit_log WHEN NEW.action IN ('dns_profile.deleted','ca_profile.deleted','dns_profile.zones_changed')
		BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	change["expectedZones"] = []string{"example.test"}
	change["zones"] = []string{"changed.test"}
	c.must(500, "PUT", path+"/zones", change)
	c.must(500, "DELETE", path, confirm)
	caPath := "/api/v1/ca-profiles/" + w.caID
	caName := map[string]any{"confirmName": "lab ca"}
	c.must(500, "DELETE", caPath, caName)
	w.exec("DROP TRIGGER reject_profile_audit")
	if profile, err := store.GetDNSProfile(w.ctx, w.app.DB.SQL(), p); err != nil || !slices.Equal(profile.Zones, after.Zones) {
		t.Fatal("failed audit changed zones")
	}
	if _, err := store.GetSecret(w.ctx, w.app.DB.SQL(), before.CredentialSecretID); err != nil {
		t.Fatal("failed audit lost the credential")
	}
	c.must(204, "DELETE", path, confirm)
	c.must(404, "DELETE", path, confirm)
	if _, err := store.GetSecret(w.ctx, w.app.DB.SQL(), before.CredentialSecretID); err != store.ErrNotFound {
		t.Fatal("deleted credential retained")
	}
	c.must(204, "DELETE", caPath, caName)
	c.must(404, "DELETE", caPath, caName)
	var n int
	if err := w.app.DB.SQL().QueryRowContext(w.ctx, `SELECT count(*) FROM audit_log WHERE action IN ('dns_profile.deleted','ca_profile.deleted','dns_profile.zones_changed')`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("audit count %d, %v", n, err)
	}
}

func TestIssuanceProfileDependencies(t *testing.T) {
	w := dnsWorld(t)
	c := w.admin()
	p := w.labDNS("assigned", "example.test")
	path := "/api/v1/dns-profiles/" + p
	ca := "/api/v1/ca-profiles/" + w.caID
	check := func(want string) {
		t.Helper()
		for _, out := range []map[string]any{
			c.must(409, "DELETE", path, map[string]any{"confirmName": "assigned"}),
			c.must(409, "PUT", path+"/zones", map[string]any{"expectedZones": []string{"example.test"}, "zones": []string{"new.test"}}),
			c.must(409, "DELETE", ca, map[string]any{"confirmName": "lab ca"}),
		} {
			if !strings.Contains(out["error"].(string), want) {
				t.Fatalf("missing dependency guidance: %v", out)
			}
		}
	}
	w.exec("INSERT INTO teams(id,name) VALUES ('team','Team')")
	w.exec("INSERT INTO team_dns_profiles VALUES ('team',?)", p)
	w.exec("INSERT INTO team_ca_profiles VALUES ('team',?)", w.caID)
	check("Teams")
	w.exec("DELETE FROM team_dns_profiles WHERE team_id='team'")
	w.exec("DELETE FROM team_ca_profiles WHERE team_id='team'")
	w.mustCert("assigned certificate", []string{"one.example.test"}, p)
	check("certificate")
}

func TestIssuanceProfileEnvironmentAndApproval(t *testing.T) {
	w := dnsWorldWith(t, worldOptions{productionDNS: true, stagingZones: []string{"stage.example.test"}})
	c := w.admin()
	for _, pair := range [][2]string{{"stage.example.test", "outside.example.test"}, {"outside.example.test", "stage.example.test"}} {
		status, out := w.cfDerived(pair[0], pair[0])
		if status != 201 {
			t.Fatal(status)
		}
		p := id(w, out)
		path := "/api/v1/dns-profiles/" + p
		update := map[string]any{"expectedZones": []string{pair[0]}, "zones": []string{pair[1]}}
		c.must(403, "PUT", path+"/zones", update)
		if pair[0] == "outside.example.test" {
			w.singleUse(c, "dns_test", [2]string{"dns_profile", p})
			update["zones"] = []string{"different.example.test"}
			c.must(409, "PUT", path+"/zones", update)
			c.must(409, "DELETE", path, map[string]any{"confirmName": pair[0]})
		}
	}
}

func TestIssuanceWritesRecheckAdministrator(t *testing.T) {
	w := dnsWorld(t)
	dns := w.labDNS("spare", "example.test")
	w.user("admin")
	user := w.userID("admin-user")
	actor := w.app.Service.As(lifecycle.Actor{ID: user, Role: authz.Admin})
	view, err := actor.IssuanceSettings(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	view.Current.GrantWarningDays = 21
	w.admin().must(200, "POST", users+"/"+user+"/role", confirmed(map[string]any{"role": "operator"}))
	for operation, err := range map[string]error{
		"settings": actor.SaveIssuanceSettings(w.ctx, view.Revision, view.Current),
		"zones":    actor.SetDNSZones(w.ctx, dns, []string{"example.test"}, []string{"other.test"}),
		"dns":      actor.DeleteDNSProfile(w.ctx, dns, "spare"),
		"ca":       actor.DeleteCAProfile(w.ctx, w.caID, "lab ca"),
	} {
		if !errors.Is(err, authz.ErrRole) {
			t.Errorf("%s after demotion: %v", operation, err)
		}
	}
	if w.get("/api/v1/settings/issuance")["revision"] != view.Revision ||
		w.count("SELECT count(*) FROM audit_log WHERE action IN ('issuance.settings_changed','dns_profile.zones_changed','dns_profile.deleted','ca_profile.deleted')") != 0 {
		t.Fatal("demoted administrator changed issuance state")
	}
}

func TestIssuanceConflictingZoneKeys(t *testing.T) {
	// Configuration errors must be reported before opening the database or key.
	for _, invalid := range []string{"Example.Test.", "example.test..", ".", "Key.example"} {
		cfg := app.Config{DNSZoneServers: map[string][]string{
			"example.test": {"10.0.1.1:53"}, invalid: {"10.0.1.2:53"},
		}}
		if _, err := app.New(t.Context(), cfg, app.Options{}); err == nil || !strings.Contains(err.Error(), "dns_zone_servers") {
			t.Fatalf("ambiguous zone key %q accepted or misdiagnosed: %v", invalid, err)
		}
	}
}

func TestIssuanceResolverDefaultsAfterHostEdit(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	const path = "/api/v1/settings/issuance"
	c := w.admin()
	view := c.must(200, "GET", path, nil)
	in := view["current"].(map[string]any)
	in["revision"], in["grantWarningDays"] = view["revision"], 21
	c.must(204, "PUT", path, in)

	w.cfg.DNSResolvers = []string{"192.0.2.2:53", "192.0.2.1:53", "192.0.2.2:53"}
	w.cfg.ACMEValidationResolvers = []string{"10.0.0.2:53", "10.0.0.1:53", "10.0.0.2:53"}
	w.cfg.DNSZoneServers = map[string][]string{"Example.Test.": {"10.0.1.2:53", "10.0.1.2:53", "10.0.1.1:53"}}
	w.restart()
	read := func() lifecycle.IssuanceSettings {
		t.Helper()
		view, err := w.app.Service.As(lifecycle.Actor{ID: w.userID("admin"), Role: authz.Admin}).IssuanceSettings(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		return view
	}
	edited := read()
	if !edited.InstallationChanged {
		t.Fatal("changed installation was not reported")
	}
	for _, selection := range []lifecycle.IssuanceSelection{edited.Installed, edited.Current} {
		if !slices.Equal(selection.Recursive, []string{"192.0.2.2:53", "192.0.2.1:53"}) ||
			!slices.Equal(selection.Validation, []string{"10.0.0.2:53", "10.0.0.1:53"}) ||
			!slices.Equal(selection.ZoneServers["example.test"], []string{"10.0.1.2:53", "10.0.1.1:53"}) ||
			selection.GrantWarningDays != 14 {
			t.Fatalf("incorrect defaults after host edit: %+v", selection)
		}
	}
	if !slices.Equal(w.app.Deployer.SelectPublicDNS(nil), edited.Current.Recursive) ||
		!slices.Equal(w.app.Issuer.Resolver.Recursive, edited.Current.Recursive) {
		t.Fatal("live defaults differ from the installed list")
	}
	// Editing only duplicate entries or zone spelling leaves the revision alone.
	w.cfg.DNSResolvers = edited.Installed.Recursive
	w.cfg.ACMEValidationResolvers = edited.Installed.Validation
	w.cfg.DNSZoneServers = edited.Installed.ZoneServers
	w.restart()
	if read().Revision != edited.Revision {
		t.Fatal("equivalent resolver settings changed the revision")
	}
}

func TestIssuanceResolverSelection(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true, configure: func(cfg *app.Config) {
		cfg.DNSResolvers = []string{"192.0.2.1:53", "192.0.2.2:53"}
		cfg.ACMEValidationResolvers = []string{"10.0.0.1:53", "10.0.0.2:53"}
		cfg.DNSZoneServers = map[string][]string{"Lab.TEST.": {"10.0.1.1:53", "10.0.1.2:53"}}
		cfg.StagingZones = []string{"stage.example.test"}
	}})
	const path = "/api/v1/settings/issuance"
	c := w.admin()
	view := c.must(200, "GET", path, nil)
	if !w.app.Issuer.Resolver.Pinned("lab.test") {
		t.Fatal("installed zone pin is unavailable")
	}
	in := map[string]any{"revision": view["revision"], "recursive": []string{"192.0.2.2:53"}, "validation": []string{"10.0.0.2:53"},
		"zoneServers": map[string][]string{"lab.test": {"10.0.1.2:53"}}, "grantWarningDays": 21}
	for _, invalid := range []struct {
		field string
		value any
	}{
		{"recursive", []string{"10.0.0.1:53"}},
		{"validation", []string{"192.0.2.2:53"}},
		{"zoneServers", map[string][]string{"lab.test": {"10.0.0.1:53"}}},
		{"grantWarningDays", 91},
		{"stagingZones", []string{"new.test"}},
		{"recursive", []string{"192.0.2.2:53", "192.0.2.2:53"}},
		{"validation", []string{"10.0.0.2:53", "10.0.0.2:53"}},
		{"zoneServers", map[string][]string{"lab.test": {"10.0.1.2:53", "10.0.1.2:53"}}},
		{"zoneServers", map[string][]string{"lab.test": {"10.0.1.2:53"}, "LAB.TEST.": {"10.0.1.1:53"}}},
	} {
		bad := maps.Clone(in)
		bad[invalid.field] = invalid.value
		c.must(400, "PUT", path, bad)
	}
	w.exec(`CREATE TRIGGER reject_settings_audit BEFORE INSERT ON audit_log WHEN NEW.action='issuance.settings_changed' BEGIN SELECT RAISE(ABORT,'audit storage unavailable'); END`)
	c.must(500, "PUT", path, in)
	if got := w.app.Deployer.SelectPublicDNS(nil); len(got) != 2 {
		t.Fatal("failed commit changed live settings")
	}
	w.exec("DROP TRIGGER reject_settings_audit")
	c.must(204, "PUT", path, in)
	c.must(409, "PUT", path, in)
	checkPin := func() {
		t.Helper()
		if !w.app.Issuer.Resolver.Pinned("lab.test") {
			t.Fatal("selected zone lost its pin")
		}
		servers, err := w.app.Issuer.Resolver.Nameservers(w.ctx, "LaB.TeSt.")
		if err != nil || len(servers) != 1 || servers[0].Address != "10.0.1.2:53" {
			t.Fatal("wrong authoritative selection")
		}
	}
	check := func() {
		t.Helper()
		checkPin()
		if !slices.Equal(w.app.Deployer.SelectPublicDNS(nil), []string{"192.0.2.2:53"}) {
			t.Fatal("wrong public resolver")
		}
		now := w.get(path)["current"].(map[string]any)
		if now["grantWarningDays"] != float64(21) || now["validation"].([]any)[0] != "10.0.0.2:53" {
			t.Fatal("wrong enrollment settings")
		}
	}
	check()
	w.restart()
	check()
	// A selection from before normalization may still use the host spelling.
	w.exec(`UPDATE issuance_settings SET selection=replace(selection,'"lab.test"','"Lab.TEST."') WHERE singleton=1`)
	w.cfg.DNSResolvers = []string{"192.0.2.3:53"}
	w.restart()
	checkPin()
	if w.get(path)["installationChanged"] != true || !slices.Equal(w.app.Deployer.SelectPublicDNS(nil), w.cfg.DNSResolvers) {
		t.Fatal("old override survived a new installation limit")
	}
	review := w.get(path)
	active := review["current"].(map[string]any)
	if len(active["validation"].([]any)) != 1 || active["validation"].([]any)[0] != "10.0.0.2:53" {
		t.Fatal("recursive server change widened the enrollment resolver selection")
	}
	reset := review["installed"].(map[string]any)
	reset["revision"] = review["revision"]
	w.admin().must(204, "PUT", path, reset)
	if w.get(path)["installationChanged"] != false {
		t.Fatal("defaults did not clear the installation notice")
	}
}
